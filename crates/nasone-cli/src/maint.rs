//! Built-in maintenance commands (ADR-002 §4.5(b), §5, §6.2, §6.3, §7):
//! `nas approve <token>`, `nas migrate`, `nas key rotate`,
//! `nas audit repair`, `nas audit reanchor`, and the exit code of
//! `nas audit verify`. None of them is a capability: MCP cannot reach them.
//!
//! | command | terminal | writes |
//! |---|---|---|
//! | `approve <token>` | required (§4.5(a) conditions), type the target name | ledger record + `approval` line, `revision + 1` |
//! | `migrate` | no | v1 → v2 (backend) |
//! | `key rotate` | required, type the profile name | new key generation (backend) |
//! | `audit repair` | no | only missing committed audit bytes (backend) |
//! | `audit reanchor` | required, type the profile name | `reanchor` line (backend) |

use std::fmt::Write as _;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nasone_core::audit::{self, Anchor, VerifyReport, VerifyStatus};
use nasone_core::backend::{
    ApprovalRecord, AuditReanchorPreview, Backend, CommitKind, MigrationError, Txn, V2WriteAttempt,
    V2WriteDecision, V2WriteOutcome, View, WriteError,
};
use nasone_core::envelope::Envelope;
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{format_rfc3339_ms, os_user_from_env};
use nasone_core::policy::{
    PolicyRequest, ResolvedProfile, evaluate, load_profiles_config, resolve_profile,
};
use nasone_core::registry::{Registry, Risk};
use nasone_core::token::{self, TokenKey, TokenPayload};
use serde_json::{Map, Value, json};

use crate::compose::{MaintenanceRequest, RegistryEnv, RepairOutcome};
use crate::confirm::{describe_summary, expected_name};
use crate::json::{Json, obj};
use crate::terminal::Terminal;
use crate::{Output, Session};

/// Envelope capability of `nas approve`.
pub const CAP_APPROVE: &str = "cli.approve";
/// Envelope capability of `nas migrate`.
pub const CAP_MIGRATE: &str = "cli.migrate";
/// Envelope capability of `nas key rotate`.
pub const CAP_KEY_ROTATE: &str = "cli.key.rotate";
/// Envelope capability of `nas audit repair`.
pub const CAP_AUDIT_REPAIR: &str = "cli.audit.repair";
/// Envelope capability of `nas audit reanchor`.
pub const CAP_AUDIT_REANCHOR: &str = "cli.audit.reanchor";

// ---------------------------------------------------------------------------
// shared
// ---------------------------------------------------------------------------

/// Rejects the global flags a built-in does not take, resolves the profile
/// and requires a writable, valid configuration (like `nas init`).
pub(crate) fn prepare(
    s: &mut Session<'_, '_>,
    cap: &str,
    command: &str,
    err: &mut dyn Write,
) -> Result<(PathBuf, ResolvedProfile), NasError> {
    if s.globals.input.is_some() {
        return Err(
            NasError::usage(format!("`nas {command}` does not accept --input"))
                .with_detail("field", "--input"),
        );
    }
    if s.globals.dry_run {
        return Err(
            NasError::validation(format!("`nas {command}` does not support --dry-run"))
                .with_detail("field", "dry_run")
                .with_detail("reason", "dry_run_not_supported"),
        );
    }
    let (state_dir, resolved) = s.resolve()?;
    s.profile_name.clone_from(&resolved.profile.name);
    if let Some(cause) = &resolved.config_error {
        let _ = writeln!(err, "nas: warning: {}", cause.message);
        return Err(NasError::config(format!(
            "cannot run `nas {command}` while config.toml is invalid"
        ))
        .with_detail("cause", cause.message.as_str())
        .with_hint("fix config.toml; see `nas doctor`"));
    }
    if resolved.profile.max_risk < Risk::Write {
        return Err(NasError::permission_denied(format!(
            "profile `{}` is read-only; `nas {command}` writes state",
            resolved.profile.name
        ))
        .with_detail("profile", resolved.profile.name.as_str())
        .with_detail("max_risk", resolved.profile.max_risk.as_str())
        .with_detail("capability", cap));
    }
    Ok((state_dir, resolved))
}

/// `E_CONFIRMATION_REQUIRED` for a command that needs the controlled
/// terminal when none may be used.
fn terminal_required(command: &str, why: crate::NoTerminal) -> NasError {
    NasError::new(
        ErrorCode::ConfirmationRequired,
        format!("`nas {command}` must be confirmed by a person at a terminal"),
    )
    .with_detail("terminal", why.as_str())
    .with_reason(reason::APPROVAL_PENDING)
    .with_hint(
        "run it in an interactive terminal: the controlling console available, stdout and \
         stderr terminals, no --json",
    )
}

/// Shows `text` and returns whether the exact `expected` line was typed.
fn ask(term: &mut dyn Terminal, text: &str, expected: &str) -> bool {
    let answer = term
        .show(text)
        .and_then(|()| term.read_line())
        .ok()
        .flatten();
    let ok = answer.as_deref() == Some(expected);
    let _ = term.show(if ok {
        "confirmed.\n"
    } else {
        "not confirmed; nothing was changed.\n"
    });
    ok
}

fn not_confirmed(command: &str, expected: &str) -> NasError {
    NasError::new(
        ErrorCode::ConfirmationRequired,
        format!("`nas {command}` was not confirmed at the terminal; nothing was changed"),
    )
    .with_detail("terminal", "mismatch")
    .with_reason(reason::APPROVAL_PENDING)
    .with_hint(format!("type the name `{expected}` exactly"))
}

/// Maps a backend write error: before the commit point the original error,
/// after it `E_PARTIAL` (ADR-002 §6.2).
fn write_error(e: WriteError, request_id: &str, hint: &str) -> NasError {
    match e {
        WriteError::Uncommitted(e) => e,
        WriteError::Committed { revision, source } => NasError::partial(
            format!(
                "state committed at revision {revision}, then a follow-up step failed: {}",
                source.message
            ),
            revision,
            request_id,
        )
        .with_detail(
            "cause",
            serde_json::to_value(&source).unwrap_or(Value::Null),
        )
        .with_hint(hint.to_owned()),
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Effective time `max(clock, time_floor)` (ADR-002 §4.4 step 0).
fn effective_now(view: &dyn View) -> Result<u64, NasError> {
    Ok(now_secs().max(view.time_floor()?))
}

/// The protected key whose generation is the state's (§4.4 step 2).
fn checked_key(view: &dyn View) -> Result<TokenKey, NasError> {
    let key = view.token_key()?;
    let expected = view.key_generation()?;
    if key.generation() != expected {
        return Err(NasError::precondition(format!(
            "token.key has generation {} but the state expects {expected}",
            key.generation()
        ))
        .with_reason(reason::KEY_GENERATION_MISMATCH)
        .with_hint("run `nas key rotate` at a terminal"));
    }
    Ok(key)
}

fn maintenance(
    s: &Session<'_, '_>,
    state_dir: &std::path::Path,
    profile: &str,
    request_id: &str,
) -> Result<Box<dyn crate::compose::Maintenance>, NasError> {
    let request = MaintenanceRequest {
        request_id: request_id.to_owned(),
        actor: s.actor(),
    };
    s.rt.compose.maintenance(state_dir, profile, &request)
}

fn success(
    s: &Session<'_, '_>,
    cap: &str,
    request_id: String,
    data: Json,
    rev: Option<u64>,
) -> Output {
    Output::Envelope(Box::new(Envelope::success(
        cap,
        request_id,
        data,
        s.meta(rev),
    )))
}

fn failure(s: &Session<'_, '_>, cap: &str, request_id: String, e: NasError) -> Output {
    Output::Envelope(Box::new(Envelope::failure(
        cap,
        request_id,
        false,
        e,
        s.meta(None),
    )))
}

// ---------------------------------------------------------------------------
// nas approve <token>
// ---------------------------------------------------------------------------

/// What the read phase found.
struct Found {
    payload: TokenPayload,
    existing: Option<ApprovalRecord>,
    revision: u64,
}

/// The token checks shared by the read phase and the commit (ADR-002
/// §4.5(b)): key, signature, profile, expiry, nonce not consumed, policy
/// still allows the capability. Returns the payload, the effective time
/// and a matching existing approval.
fn check_token(
    view: &dyn View,
    token: &str,
    profile: &ResolvedProfile,
    registry: &Registry,
    backend_supported: &[&str],
) -> Result<(TokenPayload, u64, Option<ApprovalRecord>), NasError> {
    let now = effective_now(view)?;
    let key = checked_key(view)?;
    let payload = token::verify(&key, token)?;
    if payload.profile != profile.profile.name.to_ascii_lowercase() {
        return Err(NasError::new(
            ErrorCode::PlanInvalid,
            "plan token rejected: it was issued for another profile",
        )
        .with_reason(reason::SIGNATURE));
    }
    payload.check_expiry(now)?;
    if view.consumed_nonce(&payload.nonce)?.is_some() {
        return Err(NasError::new(
            ErrorCode::PlanInvalid,
            "plan token rejected: it was already used",
        )
        .with_reason(reason::REPLAYED));
    }
    let cap = registry.get(&payload.cap).ok_or_else(|| {
        NasError::new(
            ErrorCode::PlanInvalid,
            format!("plan token names an unknown capability `{}`", payload.cap),
        )
        .with_reason(reason::CAPABILITY)
    })?;
    evaluate(&PolicyRequest {
        capability: cap.id(),
        risk: cap.spec().risk,
        profile: &profile.profile,
        config_degraded: profile.config_error.is_some(),
        backend_supported,
        process_max_risk: Risk::Admin,
    })
    .into_result()?;
    let digest = token::token_digest(token);
    let existing = view
        .approval(&payload.nonce)?
        .filter(|r| r.matches_token(&digest, &payload.nonce, payload.kg, now))
        .cloned();
    Ok((payload, now, existing))
}

/// Whether `backend` has the v3 write contract, judged on a preview under
/// the exclusive lock (ADR-003 §5.1). `Ok(false)`: the backend has no v3
/// contract at all (it is a v2 backend: use `write_v2`). A v3-capable backend
/// refusing an older state answers `E_STATE_VERSION` (`older`), which is the
/// error to return; nothing is written either way.
fn writes_v3(backend: &dyn Backend) -> Result<bool, NasError> {
    let invoked = std::cell::Cell::new(false);
    let outcome = backend.write_v3(V2WriteAttempt::DryRun(&mut |_: &dyn View| {
        invoked.set(true);
        Ok(())
    }));
    match outcome {
        Ok(_) => Ok(true),
        Err(WriteError::Uncommitted(e)) if !invoked.get() && e.code == ErrorCode::Unsupported => {
            Ok(false)
        }
        Err(WriteError::Uncommitted(e) | WriteError::Committed { source: e, .. }) => Err(e),
    }
}

fn approval_data(
    payload: &TokenPayload,
    profile: &str,
    record: &ApprovalRecord,
    already: bool,
) -> Json {
    let mut data = obj([
        ("approved", Json::from(true)),
        ("already_approved", Json::from(already)),
        ("capability", Json::from(payload.cap.as_str())),
        ("profile", Json::from(profile)),
        (
            "affected",
            serde_json::to_value(&payload.summary.affected).unwrap_or(Value::Null),
        ),
        (
            "removes",
            serde_json::to_value(&payload.summary.removes).unwrap_or(Value::Null),
        ),
        (
            "data_loss",
            serde_json::to_value(payload.summary.data_loss).unwrap_or(Value::Null),
        ),
        (
            "caller",
            serde_json::to_value(&payload.caller).unwrap_or(Value::Null),
        ),
        ("approved_by", Json::from(record.approved_by.as_str())),
        (
            "approved_at",
            Json::from(format_rfc3339_ms(record.approved_at.saturating_mul(1000))),
        ),
        (
            "expires_at",
            Json::from(format_rfc3339_ms(record.exp.saturating_mul(1000))),
        ),
    ]);
    // The facts of the verified token, in order (ADR-003 §7.2); absent for
    // a capability without a basis, like in its token.
    if !payload.summary.facts.is_empty() {
        crate::json::insert(
            &mut data,
            "facts",
            serde_json::to_value(&payload.summary.facts).unwrap_or(Value::Null),
        );
    }
    data
}

/// `nas approve <token>` (ADR-002 §4.5(b)).
pub(crate) fn approve(s: &mut Session<'_, '_>, token: &str, err: &mut dyn Write) -> Output {
    let request_id = s.request_id();
    match approve_inner(s, token, &request_id, err) {
        Ok((data, rev)) => success(s, CAP_APPROVE, request_id, data, Some(rev)),
        Err(e) => failure(s, CAP_APPROVE, request_id, e),
    }
}

fn approve_inner(
    s: &mut Session<'_, '_>,
    token: &str,
    request_id: &str,
    err: &mut dyn Write,
) -> Result<(Json, u64), NasError> {
    let (state_dir, resolved) = prepare(s, CAP_APPROVE, "approve", err)?;
    let mut term = s
        .controlled_terminal()
        .map_err(|why| terminal_required("approve", why))?;
    token::parse(token)?;
    let backend: Arc<dyn Backend> = s.rt.compose.backend(&state_dir, &resolved.profile.name)?;
    let env = RegistryEnv {
        state_dir: state_dir.clone(),
        config_error: resolved.config_error.clone(),
    };
    let registry = s.rt.compose.registry(Some(&env))?;
    let supported = backend.info().supported;
    let profile_name = resolved.profile.name.clone();
    // ADR-003 §5.1: `nas approve` writes the approval line, so a v1/v2
    // state is `older` before anything is shown or asked.
    let v3 = writes_v3(&*backend)?;

    // 1. Verify and show (shared lock snapshot, no write).
    let mut found = None;
    backend.read_locked(&mut |view: &dyn View| {
        let (payload, _, existing) = check_token(view, token, &resolved, &registry, supported)?;
        found = Some(Found {
            payload,
            existing,
            revision: view.revision(),
        });
        Ok(())
    })?;
    let found =
        found.ok_or_else(|| NasError::internal("backend did not call the read callback"))?;
    if let Some(rec) = &found.existing {
        // Approving the same valid token again: the existing result, no
        // prompt, no write.
        return Ok((
            approval_data(&found.payload, &profile_name, rec, true),
            found.revision,
        ));
    }
    let p = &found.payload;
    let expected = expected_name(&p.cap, &p.summary.affected).to_owned();
    let mut t = String::new();
    let _ = writeln!(
        t,
        "\nApprove a plan for `{}` in profile `{profile_name}`:",
        p.cap
    );
    describe_summary(&mut t, &p.summary);
    let _ = writeln!(
        t,
        "  requested by:  {} via {}",
        p.caller.os_user,
        serde_json::to_value(p.caller.via)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    );
    let _ = writeln!(
        t,
        "  expires:       {}",
        format_rfc3339_ms(p.exp.saturating_mul(1000))
    );
    let _ = write!(
        t,
        "Type the name `{expected}` to approve (anything else cancels): "
    );
    if !ask(&mut *term, &t, &expected) {
        return Err(not_confirmed("approve", &expected));
    }

    // 2. Re-check everything under the exclusive lock and commit.
    let approved_by = os_user_from_env();
    let actor = s.actor();
    let mut result: Option<(TokenPayload, ApprovalRecord, bool)> = None;
    let mut commit = |txn: &mut dyn Txn| {
        // The policy is re-read for the commit (ADR-002 §4.4 step 1).
        let current = resolve_profile(&profile_name, load_profiles_config(&state_dir))?;
        let (payload, now, existing) = {
            let view: &dyn View = &*txn;
            check_token(view, token, &current, &registry, supported)?
        };
        if let Some(rec) = existing {
            result = Some((payload, rec, true));
            return Ok(V2WriteDecision::Unchanged);
        }
        let record = ApprovalRecord {
            token_digest: token::token_digest(token),
            nonce: payload.nonce.clone(),
            kg: payload.kg,
            approved_by: approved_by.clone(),
            approved_at: now,
            exp: payload.exp,
        };
        txn.record_approval(record.clone())?;
        txn.advance_time_floor(now)?;
        let risk = registry
            .get(&payload.cap)
            .map_or("", |c| c.spec().risk.as_str());
        let mut audit = Map::new();
        audit.insert("ts".into(), json!(format_rfc3339_ms(now_ms())));
        audit.insert("request_id".into(), json!(request_id));
        audit.insert("actor".into(), json!(actor));
        audit.insert("profile".into(), json!(profile_name));
        audit.insert("capability".into(), json!(payload.cap));
        audit.insert("risk".into(), json!(risk));
        audit.insert("caller".into(), json!(payload.caller));
        audit.insert(
            "approval".into(),
            json!({"source": "terminal", "by": approved_by, "exp": payload.exp,
                   "token_digest": record.token_digest}),
        );
        audit.insert("dry_run".into(), json!(false));
        audit.insert("result".into(), json!({"ok": true, "code": null}));
        result = Some((payload, record, false));
        Ok(V2WriteDecision::Commit {
            kind: CommitKind::Approval,
            audit,
        })
    };
    let attempt = V2WriteAttempt::Commit(&mut commit);
    let outcome = if v3 {
        backend.write_v3(attempt)
    } else {
        backend.write_v2(attempt)
    };
    let revision = match outcome {
        Ok(V2WriteOutcome::Committed(r) | V2WriteOutcome::Unchanged(r)) => r,
        Ok(V2WriteOutcome::Refused { error, .. }) => return Err(error),
        Ok(V2WriteOutcome::Planned(_)) => {
            return Err(NasError::internal("backend planned instead of committing"));
        }
        Err(e) => {
            return Err(write_error(
                e,
                request_id,
                "the approval is recorded; do not approve again. `nas audit repair` completes \
                 the audit tail",
            ));
        }
    };
    let (payload, record, already) =
        result.ok_or_else(|| NasError::internal("backend did not call the commit callback"))?;
    Ok((
        approval_data(&payload, &profile_name, &record, already),
        revision,
    ))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// nas migrate
// ---------------------------------------------------------------------------

/// `E_PARTIAL` of a migration that committed at least one schema step
/// (ADR-003 §5.2): `details.schema_version` is the version it stopped at,
/// `details.reason` is `key_missing` when only the key is absent.
fn migration_partial(
    schema_version: u32,
    revision: u64,
    source: &NasError,
    request_id: &str,
) -> NasError {
    let mut e = NasError::partial(
        format!(
            "the profile is at schema v{schema_version} (revision {revision}); a follow-up step              failed: {}",
            source.message
        ),
        revision,
        request_id,
    )
    .with_detail("schema_version", schema_version)
    .with_detail(
        "cause",
        serde_json::to_value(source).unwrap_or(Value::Null),
    );
    e = if source.reason() == Some(reason::KEY_MISSING) {
        e.with_reason(reason::KEY_MISSING).with_hint(
            "the state is migrated but the key is missing: a person runs `nas key rotate` at a              terminal; `nas migrate` never creates a key from v2 on",
        )
    } else if schema_version < 3 {
        e.with_hint(
            "the committed steps stay; run `nas migrate` again to complete the audit tail and              continue to v3",
        )
    } else {
        e.with_hint(
            "the profile is v3; run `nas migrate` again (or `nas audit repair`) to complete the              audit tail",
        )
    };
    e
}

/// `nas migrate` (ADR-003 §5.2): no terminal, adds data only. One call
/// advances through every schema step, each with its own commit point; an
/// `E_PARTIAL` stops at the committed version.
pub(crate) fn migrate(s: &mut Session<'_, '_>, err: &mut dyn Write) -> Output {
    let request_id = s.request_id();
    let mut run = || -> Result<(Json, u64), NasError> {
        let (state_dir, resolved) = prepare(s, CAP_MIGRATE, "migrate", err)?;
        let m = maintenance(s, &state_dir, &resolved.profile.name, &request_id)?;
        let (revision, schema_version) = match m.migrate_v3() {
            Ok(revision) => (revision, 3),
            // A backend without the v3 contract: the v1 -> v2 step only.
            Err(MigrationError::Uncommitted(e)) if e.code == ErrorCode::Unsupported => {
                let revision = m.migrate().map_err(|e| {
                    write_error(
                        e,
                        &request_id,
                        "the profile is v2 now; run `nas migrate` again to complete the audit                          tail, and `nas key rotate` at a terminal if the key is missing",
                    )
                })?;
                (revision, 2)
            }
            Err(MigrationError::Uncommitted(e)) => return Err(e),
            Err(MigrationError::Committed {
                schema_version,
                revision,
                source,
            }) => {
                return Err(migration_partial(
                    schema_version,
                    revision,
                    &source,
                    &request_id,
                ));
            }
        };
        Ok((
            obj([
                ("profile", Json::from(resolved.profile.name.as_str())),
                ("schema_version", Json::from(schema_version)),
                ("revision", Json::from(revision)),
            ]),
            revision,
        ))
    };
    match run() {
        Ok((data, rev)) => success(s, CAP_MIGRATE, request_id, data, Some(rev)),
        Err(e) => failure(s, CAP_MIGRATE, request_id, e),
    }
}

// ---------------------------------------------------------------------------
// nas key rotate
// ---------------------------------------------------------------------------

/// `nas key rotate` (ADR-002 §5): terminal, type the profile name.
pub(crate) fn rotate_key(s: &mut Session<'_, '_>, err: &mut dyn Write) -> Output {
    let request_id = s.request_id();
    match rotate_inner(s, &request_id, err) {
        Ok((data, rev)) => success(s, CAP_KEY_ROTATE, request_id, data, Some(rev)),
        Err(e) => failure(s, CAP_KEY_ROTATE, request_id, e),
    }
}

fn rotate_inner(
    s: &mut Session<'_, '_>,
    request_id: &str,
    err: &mut dyn Write,
) -> Result<(Json, u64), NasError> {
    let (state_dir, resolved) = prepare(s, CAP_KEY_ROTATE, "key rotate", err)?;
    let mut term = s
        .controlled_terminal()
        .map_err(|why| terminal_required("key rotate", why))?;
    let profile = resolved.profile.name.clone();
    let backend = s.rt.compose.backend(&state_dir, &profile)?;
    // ADR-003 §5.1: a v1/v2 profile is `older` before anything is asked;
    // the rotation itself rechecks the version under the exclusive lock.
    writes_v3(&*backend)?;
    let mut generation = None;
    backend.read_locked(&mut |view: &dyn View| {
        generation = Some(view.key_generation()?);
        Ok(())
    })?;
    let generation =
        generation.ok_or_else(|| NasError::internal("backend did not call the read callback"))?;
    let mut t = String::new();
    let _ = writeln!(
        t,
        "\nRotate the plan-token key of profile `{profile}` (generation {generation} -> {}).",
        generation + 1
    );
    let _ = writeln!(
        t,
        "Every pending plan token and every recorded approval stops working."
    );
    let _ = write!(
        t,
        "Type the profile name `{profile}` to rotate (anything else cancels): "
    );
    if !ask(&mut *term, &t, &profile) {
        return Err(not_confirmed("key rotate", &profile));
    }
    let m = maintenance(s, &state_dir, &profile, request_id)?;
    let revision = m.rotate_key().map_err(|e| {
        write_error(
            e,
            request_id,
            "the new key generation is committed; run `nas key rotate` again to finish \
             installing the key",
        )
    })?;
    Ok((
        obj([
            ("profile", Json::from(profile.as_str())),
            ("key_generation", Json::from(generation + 1)),
            ("revision", Json::from(revision)),
        ]),
        revision,
    ))
}

// ---------------------------------------------------------------------------
// nas audit repair / reanchor
// ---------------------------------------------------------------------------

/// `nas audit repair` (ADR-002 §6.2(b)): no terminal; only re-appends
/// committed bytes.
pub(crate) fn repair(s: &mut Session<'_, '_>, err: &mut dyn Write) -> Output {
    let request_id = s.request_id();
    let mut run = || -> Result<Json, NasError> {
        let (state_dir, resolved) = prepare(s, CAP_AUDIT_REPAIR, "audit repair", err)?;
        let m = maintenance(s, &state_dir, &resolved.profile.name, &request_id)?;
        let outcome = m
            .repair_audit()
            .map_err(|e| write_error(e, &request_id, "run `nas audit verify`"))?;
        let (repaired, bytes) = match outcome {
            RepairOutcome::Unchanged => (false, 0),
            RepairOutcome::Repaired { bytes } => (true, bytes),
        };
        Ok(obj([
            ("profile", Json::from(resolved.profile.name.as_str())),
            ("repaired", Json::from(repaired)),
            ("appended_bytes", Json::from(bytes)),
        ]))
    };
    match run() {
        Ok(data) => success(s, CAP_AUDIT_REPAIR, request_id, data, None),
        Err(e) => failure(s, CAP_AUDIT_REPAIR, request_id, e),
    }
}

fn anchor_of(head: &nasone_core::backend::AuditHead) -> Anchor {
    Anchor {
        seq: head.seq,
        hash: head.hash.clone(),
        offset: head.offset,
        unconfirmed: head.unconfirmed.clone().into_bytes(),
    }
}

/// `nas audit reanchor` (ADR-002 §6.2): terminal, type the profile name;
/// only for a broken chain.
pub(crate) fn reanchor(s: &mut Session<'_, '_>, err: &mut dyn Write) -> Output {
    let request_id = s.request_id();
    match reanchor_inner(s, &request_id, err) {
        Ok(data) => success(s, CAP_AUDIT_REANCHOR, request_id, data, None),
        Err(e) => failure(s, CAP_AUDIT_REANCHOR, request_id, e),
    }
}

fn reanchor_inner(
    s: &mut Session<'_, '_>,
    request_id: &str,
    err: &mut dyn Write,
) -> Result<Json, NasError> {
    let (state_dir, resolved) = prepare(s, CAP_AUDIT_REANCHOR, "audit reanchor", err)?;
    let mut term = s
        .controlled_terminal()
        .map_err(|why| terminal_required("audit reanchor", why))?;
    let profile = resolved.profile.name.clone();
    let backend = s.rt.compose.backend(&state_dir, &profile)?;
    let mut report: Option<VerifyReport> = None;
    let mut preview: Option<AuditReanchorPreview> = None;
    backend.read_locked(&mut |view: &dyn View| {
        let head = view.audit_head()?.clone();
        // A missing audit file is verified as empty history (the anchor
        // then reports the break); other read errors pass through.
        let bytes = match view.audit_bytes() {
            Ok(bytes) => Some(bytes),
            Err(e) if e.code == ErrorCode::NotFound => None,
            Err(e) => return Err(e),
        };
        report = Some(audit::verify_chain(
            bytes.as_deref().unwrap_or_default(),
            &anchor_of(&head),
        ));
        // The snapshot the person is about to confirm (ADR-003 §5.1): the
        // backend revalidates it under the exclusive lock. It works for a
        // broken v2 chain too, which stays v2.
        preview = Some(AuditReanchorPreview::new(
            view.schema_version(),
            &head,
            bytes.as_deref(),
        ));
        Ok(())
    })?;
    let report =
        report.ok_or_else(|| NasError::internal("backend did not call the read callback"))?;
    let preview =
        preview.ok_or_else(|| NasError::internal("backend did not call the read callback"))?;
    let status = serde_json::to_value(report.status).unwrap_or(Value::Null);
    let Some(brk) = report
        .first_break
        .as_ref()
        .filter(|_| report.status == VerifyStatus::Broken)
    else {
        // Nothing to acknowledge: a pending tail is completed by
        // `nas audit repair`, a complete chain needs nothing.
        return Ok(obj([
            ("profile", Json::from(profile.as_str())),
            ("reanchored", Json::from(false)),
            ("status", status),
        ]));
    };
    let mut t = String::new();
    let _ = writeln!(
        t,
        "\nThe audit chain of profile `{profile}` is broken: {} at line {} (seq {}).",
        brk.code.as_str(),
        brk.line.map_or_else(|| "?".to_owned(), |l| l.to_string()),
        brk.seq.map_or_else(|| "?".to_owned(), |l| l.to_string()),
    );
    let _ = writeln!(
        t,
        "Reanchoring records the break and hashes the current file; it does not restore \
         anything."
    );
    let _ = write!(
        t,
        "Type the profile name `{profile}` to reanchor (anything else cancels): "
    );
    if !ask(&mut *term, &t, &profile) {
        return Err(not_confirmed("audit reanchor", &profile));
    }
    let m = maintenance(s, &state_dir, &profile, request_id)?;
    // A backend without `reanchor_audit_checked` (no v3 contract) gets the
    // plain call, which rechecks the chain under its own lock.
    let outcome = match m.reanchor_audit_checked(&preview) {
        Err(WriteError::Uncommitted(e)) if e.code == ErrorCode::Unsupported => m.reanchor_audit(),
        other => other,
    }
    .map_err(|e| write_error(e, request_id, "run `nas audit verify`"))?;
    // The backend re-verifies under its lock, so the break it records can
    // differ from the one shown before the confirmation. `break` is the one
    // in the written `reanchor` line, read back under the shared state lock;
    // `preview_break` is the one the person confirmed. `AuditReanchor` only
    // carries the new `seq`, so the read-back is the only source of the
    // recorded break. If it fails after the commit, `break` is null and
    // `break_read_error` says why: never a break that was not read.
    let mut data = vec![
        ("profile", Json::from(profile.as_str())),
        ("reanchored", Json::from(true)),
        ("seq", Json::from(outcome.seq)),
        (
            "preview_break",
            serde_json::to_value(brk).unwrap_or(Value::Null),
        ),
    ];
    match written_break(&*backend, outcome.seq) {
        Ok(written) => data.push(("break", written)),
        Err(e) => {
            data.push(("break", Value::Null));
            data.push((
                "break_read_error",
                serde_json::to_value(&e).unwrap_or(Value::Null),
            ));
        }
    }
    Ok(obj(data))
}

/// The `break` field of the `reanchor` line with sequence `seq`, read back
/// from the audit log under the shared state lock (`read_locked`).
fn written_break(backend: &dyn Backend, seq: u64) -> Result<Json, NasError> {
    let mut found = None;
    backend.read_locked(&mut |view: &dyn View| {
        let bytes = view.audit_bytes()?;
        found = bytes
            .split(|b| *b == b'\n')
            .rev()
            .filter_map(|line| serde_json::from_slice::<Json>(line).ok())
            .find(|line| {
                line.get("kind").and_then(Value::as_str) == Some("reanchor")
                    && line.get("seq").and_then(Value::as_u64) == Some(seq)
            })
            .and_then(|line| line.get("break").cloned());
        Ok(())
    })?;
    found.ok_or_else(|| {
        NasError::internal(format!(
            "the audit log has no `reanchor` line with seq {seq} and a `break`"
        ))
    })
}

// ---------------------------------------------------------------------------
// nas audit verify
// ---------------------------------------------------------------------------

/// `nas audit verify`: a report with a break becomes `E_PRECONDITION`
/// (`audit_chain_broken`, exit 7) whose details carry the first break and
/// the whole report (ADR-002 §6.3). Other envelopes pass unchanged.
pub(crate) fn verify_exit(env: Envelope) -> Envelope {
    let broken = env.ok
        && env
            .data
            .as_ref()
            .and_then(|d| d.get("status"))
            .and_then(Value::as_str)
            == Some("broken");
    if !broken {
        return env;
    }
    let data = env.data.clone().unwrap_or(Value::Null);
    let Some(error) = serde_json::from_value::<VerifyReport>(data.clone())
        .ok()
        .and_then(|r| r.break_error())
    else {
        return env;
    };
    let error = error.with_detail("report", data);
    Envelope::failure(env.capability, env.request_id, false, error, env.meta)
        .with_warnings(env.warnings)
}
