use std::path::Path;

use nasone_core::audit::{self, LineKind, TailStatus};
use nasone_core::backend::WriteError;
use nasone_core::domain::Revision;
use nasone_core::error::{NasError, reason};
use nasone_core::invoke::AUDIT_FILE;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::fault::{Faults, Point};
use crate::state::{
    ChainedProfile, ChainedSchema, ChainedState, LoadError, ProfileState, State, StateV2,
    V2_SCHEMA_VERSION, v2::MAX_CANONICAL_COUNTER,
};

use super::{
    FileKind, LOCK_FILE, LockMode, STATE_FILE, acquire_lock, append_audit_bytes, ensure_directory,
    key, lock_existing, open_lock, path_metadata, persist_state, read_audit_bytes, read_token_key,
};

#[cfg(all(test, windows))]
#[path = "v2_tests.rs"]
mod tests;

pub(crate) fn init_v2(
    profile_dir: &Path,
    seed: &str,
    record: Map<String, Value>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    init_chained(profile_dir, || StateV2::seed(seed, record), faults)
}

pub(super) fn init_chained<S: Serialize>(
    profile_dir: &Path,
    seed: impl FnOnce() -> Result<ChainedState<S>, NasError>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    let before = WriteError::Uncommitted;
    if ensure_directory(profile_dir, false).map_err(before)? {
        check_uninitialized(profile_dir).map_err(before)?;
    }
    let state = seed().map_err(before)?;
    ensure_directory(profile_dir, true).map_err(before)?;
    let lock_path = profile_dir.join(LOCK_FILE);
    let lock = open_lock(&lock_path, true)
        .map_err(before)?
        .ok_or_else(|| before(NasError::backend("Failed to create the state lock.")))?;
    acquire_lock(&lock, &lock_path, LockMode::Exclusive, faults).map_err(before)?;
    check_uninitialized(profile_dir).map_err(before)?;
    publish_genesis(profile_dir, &state, faults)
}

fn check_uninitialized(profile_dir: &Path) -> Result<(), NasError> {
    if path_metadata(&profile_dir.join(STATE_FILE), FileKind::Regular)?.is_some() {
        return Err(NasError::already_exists(
            "The profile already has a state file.",
        ));
    }
    if path_metadata(&profile_dir.join(AUDIT_FILE), FileKind::Regular)?
        .is_some_and(|metadata| metadata.len() > 0)
    {
        return Err(
            NasError::precondition("State is missing but audit history exists.")
                .with_hint("Restore state.json or initialize a different profile."),
        );
    }
    check_no_existing_keys(profile_dir)
}

fn check_no_existing_keys(profile_dir: &Path) -> Result<(), NasError> {
    for name in [key::KEY_FILE, key::NEXT_KEY_FILE] {
        if path_metadata(&profile_dir.join(name), FileKind::Regular)?.is_some() {
            return Err(
                NasError::precondition("The profile already has a key file.")
                    .with_hint("Restore the matching state or use a different profile."),
            );
        }
    }
    Ok(())
}

pub(crate) fn migrate_v2(
    profile_dir: &Path,
    record: Map<String, Value>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    let before = WriteError::Uncommitted;
    let _lock = lock_existing(profile_dir, LockMode::Exclusive, faults).map_err(before)?;
    let state = ProfileState::load_supported(&profile_dir.join(STATE_FILE), V2_SCHEMA_VERSION)
        .map_err(|error| before(error.into_error()))?;
    match state {
        ProfileState::V1(legacy) => {
            Ok(migrate_v1_locked(profile_dir, legacy, record, faults)?.revision)
        }
        ProfileState::V2(state) => {
            let audit_path = profile_dir.join(AUDIT_FILE);
            let bytes = read_audit_bytes(&audit_path)
                .map_err(before)?
                .unwrap_or_default();
            finish_migration_audit(&audit_path, &state, &bytes, faults).map_err(before)?;
            read_token_key(profile_dir, state.key_generation, faults).map_err(before)?;
            Ok(state.revision)
        }
        ProfileState::V3(_) => Err(before(
            LoadError::NewerVersion {
                found: 3,
                supported: V2_SCHEMA_VERSION,
            }
            .into_error(),
        )),
    }
}

pub(super) fn migrate_v1_locked(
    profile_dir: &Path,
    legacy: State,
    record: Map<String, Value>,
    faults: Faults,
) -> Result<StateV2, WriteError> {
    let before = WriteError::Uncommitted;
    let bytes = read_audit_bytes(&profile_dir.join(AUDIT_FILE))
        .map_err(before)?
        .unwrap_or_default();
    check_no_existing_keys(profile_dir).map_err(before)?;
    let next = StateV2::from_v1(legacy, &bytes, record).map_err(before)?;
    publish_genesis(profile_dir, &next, faults)?;
    Ok(next)
}

fn publish_genesis<S: Serialize>(
    profile_dir: &Path,
    state: &ChainedState<S>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    persist_state(&profile_dir.join(STATE_FILE), state, faults).map_err(WriteError::Uncommitted)?;
    let audit = append_audit_bytes(
        &profile_dir.join(AUDIT_FILE),
        state.audit_head.unconfirmed.as_bytes(),
        true,
        faults,
    );
    // After replacement both follow-up steps are owed. Attempt initial key
    // creation even if the audit append failed, as a rerun can only repair
    // audit bytes and must never create a key.
    let key = faults
        .check(Point::KeyCreate)
        .and_then(|()| key::create_initial_key(profile_dir, state.key_generation));
    audit
        .and(key)
        .map_err(|source| committed(state.revision, source))?;
    Ok(state.revision)
}

fn finish_migration_audit(
    path: &Path,
    state: &StateV2,
    bytes: &[u8],
    faults: Faults,
) -> Result<(), NasError> {
    let tail = audit::classify_tail(bytes, &state.audit_anchor());
    if let Some(broken) = tail.broken {
        return Err(broken.to_error());
    }
    if tail.status == TailStatus::Valid {
        return Ok(());
    }
    if state.legacy_audit.is_some() && state.audit_head.seq == 1 && !tail.missing.is_empty() {
        return append_audit_bytes(path, &tail.missing, true, faults);
    }
    // Other pending tails belong to the ordinary audit repair flow.
    Err(NasError::precondition("The audit tail is pending.")
        .with_reason(reason::AUDIT_TAIL_PENDING)
        .with_hint("See `nas audit verify` and `nas audit repair`."))
}

pub(crate) fn rotate_key(
    profile_dir: &Path,
    record: Map<String, Value>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    rotate_key_for_schema(profile_dir, ChainedSchema::V2, record, faults)
}

pub(crate) fn rotate_key_for_schema(
    profile_dir: &Path,
    schema: ChainedSchema,
    record: Map<String, Value>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    let _lock =
        lock_existing(profile_dir, LockMode::Exclusive, faults).map_err(WriteError::Uncommitted)?;
    match schema
        .load(&profile_dir.join(STATE_FILE))
        .map_err(WriteError::Uncommitted)?
    {
        ChainedProfile::V2(state) => rotate_key_locked(profile_dir, *state, record, faults),
        ChainedProfile::V3(state) => rotate_key_locked(profile_dir, *state, record, faults),
    }
}

fn rotate_key_locked<S: Serialize>(
    profile_dir: &Path,
    mut state: ChainedState<S>,
    mut record: Map<String, Value>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    let before = WriteError::Uncommitted;
    let state_path = profile_dir.join(STATE_FILE);
    let audit_path = profile_dir.join(AUDIT_FILE);
    if let Some(staged) =
        key::resume_staged_key(profile_dir, state.key_generation).map_err(before)?
    {
        let after = |source| committed(state.revision, source);
        let bytes = read_audit_bytes(&audit_path)
            .map_err(after)?
            .unwrap_or_default();
        let tail = audit::classify_tail(&bytes, &state.audit_anchor());
        if let Some(broken) = tail.broken {
            return Err(after(broken.to_error()));
        }
        if tail.status == TailStatus::Pending {
            let error = NasError::precondition(
                "The committed key rotation has a pending audit tail.",
            )
            .with_reason(reason::AUDIT_TAIL_PENDING)
            .with_hint(
                "Run `nas audit repair`, then `nas key rotate` from a controlling terminal.",
            );
            return Err(after(error));
        }
        staged.activate().map_err(after)?;
        return Ok(state.revision);
    }

    let audit_bytes = read_audit_bytes(&audit_path)
        .map_err(before)?
        .unwrap_or_default();
    state.key_generation = next_counter(state.key_generation, "Key generation").map_err(before)?;
    state.revision = next_counter(state.revision, "State revision").map_err(before)?;
    state.consumed_nonces.clear();
    state.approvals.clear();
    record.insert("revision".into(), state.revision.into());
    let audit = audit::commit_append(&audit_bytes, &state.audit_anchor(), LineKind::Rekey, record)
        .map_err(|error| before(error.to_error()))?;
    state.set_audit_anchor(audit.head).map_err(before)?;
    faults.check(Point::KeyCreate).map_err(before)?;
    let staged = key::stage_key(profile_dir, state.key_generation).map_err(before)?;
    if let Err(source) = persist_state(&state_path, &state, faults) {
        let source = match staged.discard() {
            Ok(()) => source,
            Err(cleanup) => source.with_detail("staged_key_cleanup", cleanup.message),
        };
        return Err(before(source));
    }

    let audit = append_audit_bytes(&audit_path, &audit.append, true, faults);
    let activate = staged.activate();
    audit
        .and(activate)
        .map_err(|source| committed(state.revision, source))?;
    Ok(state.revision)
}

pub(crate) fn next_counter(value: u64, label: &str) -> Result<u64, NasError> {
    if value >= MAX_CANONICAL_COUNTER {
        return Err(NasError::precondition(format!("{label} is exhausted.")));
    }
    Ok(value + 1)
}

pub(crate) fn committed(revision: Revision, source: NasError) -> WriteError {
    WriteError::Committed {
        revision,
        source: source.with_retryable(false),
    }
}
