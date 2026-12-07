use std::path::Path;

use nasone_core::audit::{self, Anchor, LineKind, MigrateLine};
use nasone_core::backend::{MigrationError, V3_SCHEMA_VERSION, WriteError};
use nasone_core::domain::Revision;
use nasone_core::error::NasError;
use nasone_core::invoke::{AUDIT_FILE, Clock};
use serde_json::{Map, Value};

use crate::fault::Faults;
use crate::state::{LoadError, ProfileState, StateV2, StateV3, V2_SCHEMA_VERSION};

use super::v2::{init_chained, migrate_v1_locked};
use super::{
    LockMode, STATE_FILE, append_audit_bytes, lock_existing, next_counter, persist_state,
    read_audit_bytes, read_token_key,
};

#[cfg(all(test, windows))]
#[path = "v3_tests.rs"]
mod tests;

pub(crate) fn init_v3(
    profile_dir: &Path,
    seed: &str,
    record: Map<String, Value>,
    faults: Faults,
) -> Result<Revision, WriteError> {
    init_chained(profile_dir, || StateV3::seed(seed, record), faults)
}

pub(crate) fn migrate_v3(
    profile_dir: &Path,
    record_at: impl FnOnce(u64) -> Result<Map<String, Value>, NasError>,
    faults: Faults,
    clock: &dyn Clock,
) -> Result<Revision, MigrationError> {
    let before = MigrationError::Uncommitted;
    let _lock = lock_existing(profile_dir, LockMode::Exclusive, faults).map_err(before)?;
    let state_path = profile_dir.join(STATE_FILE);
    let state = ProfileState::load(&state_path).map_err(|error| before(error.into_error()))?;
    if let ProfileState::V3(state) = state {
        return finish_latest(profile_dir, &state, faults).map_err(before);
    }

    // Both schema steps share this lock and one wall-clock sample. A failure
    // after the v1 replacement must report v2, including when step two never
    // reaches its own replacement.
    let now_ms = clock.now_unix_ms();
    let record = record_at(now_ms).map_err(before)?;
    let (v2, preceding_commit) = match state {
        ProfileState::V1(legacy) => {
            let v2 = migrate_v1_locked(profile_dir, legacy, record.clone(), faults).map_err(
                |error| match error {
                    WriteError::Uncommitted(source) => before(source),
                    WriteError::Committed { revision, source } => {
                        committed(V2_SCHEMA_VERSION, revision, source)
                    }
                },
            )?;
            let revision = v2.revision;
            (v2, Some(revision))
        }
        ProfileState::V2(v2) => (*v2, None),
        ProfileState::V3(_) => {
            return Err(before(NasError::internal("Unexpected migration state.")));
        }
    };
    let before_v3 = |source| match preceding_commit {
        Some(revision) => committed(V2_SCHEMA_VERSION, revision, source),
        None => before(source),
    };

    let (v3, append, audit_missing) =
        prepare_v3(profile_dir, v2, record, now_ms / 1000).map_err(before_v3)?;
    persist_state(&state_path, &v3, faults).map_err(before_v3)?;
    let after = |source| committed(V3_SCHEMA_VERSION, v3.revision, source);
    append_audit_bytes(
        &profile_dir.join(AUDIT_FILE),
        &append,
        audit_missing,
        faults,
    )
    .map_err(after)?;
    // The v2 -> v3 state replacement and append never depend on key access.
    // This read is the final health check, and never creates or rotates a key.
    read_token_key(profile_dir, v3.key_generation, faults).map_err(after)?;
    Ok(v3.revision)
}

fn prepare_v3(
    profile_dir: &Path,
    v2: StateV2,
    mut record: Map<String, Value>,
    now_secs: u64,
) -> Result<(StateV3, Vec<u8>, bool), NasError> {
    let audit_bytes = read_audit_bytes(&profile_dir.join(AUDIT_FILE))?;
    let audit_missing = audit_bytes.is_none();
    let mut audit_bytes = audit_bytes.unwrap_or_default();
    let anchor = v2.audit_anchor();
    verified_missing(&mut audit_bytes, &anchor)?;

    let mut state = StateV3::from_v2(v2)?;
    state.revision = next_counter(state.revision, "State revision")?;
    state.time_floor = state.time_floor.max(now_secs);
    record.insert("revision".into(), state.revision.into());
    MigrateLine {
        from: u64::from(V2_SCHEMA_VERSION),
        to: u64::from(V3_SCHEMA_VERSION),
    }
    .insert_into(&mut record);
    let sealed = audit::commit_append(&audit_bytes, &anchor, LineKind::Migrate, record)
        .map_err(|error| error.to_error())?;
    state.set_audit_anchor(sealed.head)?;
    state
        .validate(&profile_dir.join(STATE_FILE))
        .map_err(LoadError::into_error)?;
    Ok((state, sealed.append, audit_missing))
}

fn finish_latest(
    profile_dir: &Path,
    state: &StateV3,
    faults: Faults,
) -> Result<Revision, NasError> {
    let path = profile_dir.join(AUDIT_FILE);
    let audit_bytes = read_audit_bytes(&path)?;
    let create = audit_bytes.is_none();
    let missing = verified_missing(&mut audit_bytes.unwrap_or_default(), &state.audit_anchor())?;
    if !missing.is_empty() {
        append_audit_bytes(&path, &missing, create, faults)?;
    }
    read_token_key(profile_dir, state.key_generation, faults)?;
    Ok(state.revision)
}

fn verified_missing(bytes: &mut Vec<u8>, anchor: &Anchor) -> Result<Vec<u8>, NasError> {
    let missing = audit::repair_bytes(bytes, anchor).map_err(|broken| broken.to_error())?;
    let on_disk = bytes.len();
    // Verify the history with the pending suffix in memory. It can contain
    // an already committed reanchor that acknowledges an earlier break.
    bytes.extend_from_slice(&missing);
    let report = audit::verify_chain(bytes, anchor);
    bytes.truncate(on_disk);
    if let Some(error) = report.break_error() {
        return Err(error);
    }
    Ok(missing)
}

fn committed(schema_version: u32, revision: Revision, source: NasError) -> MigrationError {
    MigrationError::Committed {
        schema_version,
        revision,
        source: source.with_retryable(false),
    }
}
