//! One shared-lock snapshot of a v2 profile for the checks that need more
//! than `Backend::probe` (ADR-002 §6.3, ADR-001 `audit.gap` convention).
//!
//! The doctor try-locks `state.lock` shared and keeps the guard while the
//! backend takes its own `read_locked` snapshot: a writer holding the
//! exclusive lock makes the try-lock fail (the check skips), a missing lock
//! file means no consistent snapshot exists (the check skips), and nothing is
//! ever created or waited for.

use std::fs::File;
use std::io::ErrorKind;

use nasone_core::backend::{StateProbe, View};
use nasone_core::error::{ErrorCode, NasError};
use serde_json::{Value, json};

use crate::check::DoctorCtx;

/// Why no snapshot could be taken, or what it holds.
pub(crate) enum Taken<T> {
    /// The closure's result, computed inside the locked snapshot.
    Data(T),
    /// No lock file: another process may be initialising right now.
    NoLock { file: String },
    /// An exclusive holder (a write in progress), or the lock is unusable.
    Locked {
        reason: &'static str,
        error: Option<String>,
    },
    /// The state is not healthy (missing, corrupt, newer, unsupported).
    NotHealthy(StateProbe),
    /// A healthy v1 profile: no audit chain, key or time floor yet.
    V1,
    /// The backend has no v2 snapshot (or the state is another schema).
    NoSnapshot(NasError),
    /// The backend failed to take the snapshot.
    Failed(NasError),
}

fn is_older(e: &NasError) -> bool {
    e.code == ErrorCode::StateVersion
        && e.details.get("direction").and_then(Value::as_str) == Some("older")
}

/// Schema version from a plain (unlocked) read, if the backend gives one.
fn plain_schema(cx: &DoctorCtx<'_>) -> Option<u32> {
    let mut schema = None;
    let _ = cx.backend().read(&mut |v| {
        schema = Some(v.schema_version());
        Ok(())
    });
    schema
}

/// Runs `f` on a healthy v2 view inside a shared-lock snapshot.
pub(crate) fn with_snapshot<T>(cx: &DoctorCtx<'_>, mut f: impl FnMut(&dyn View) -> T) -> Taken<T> {
    let lock_path = cx.profile_dir().join("state.lock");
    let file_name = lock_path.display().to_string();
    let guard = match File::open(&lock_path) {
        Ok(file) => match file.try_lock_shared() {
            Ok(()) => file,
            Err(std::fs::TryLockError::WouldBlock) => {
                return Taken::Locked {
                    reason: "write in progress",
                    error: None,
                };
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Taken::Locked {
                    reason: "cannot lock state.lock",
                    error: Some(e.to_string()),
                };
            }
        },
        Err(e) if e.kind() == ErrorKind::NotFound => return Taken::NoLock { file: file_name },
        Err(e) => {
            return Taken::Locked {
                reason: "cannot open state.lock",
                error: Some(e.to_string()),
            };
        }
    };
    // Fresh probe under the lock; never the cached one.
    let probe = cx.backend().probe();
    if !matches!(probe, StateProbe::Healthy { .. }) {
        return Taken::NotHealthy(probe);
    }
    let mut out = None;
    let mut other_schema = None;
    let result = cx.backend().read_locked(&mut |view| {
        let version = view.schema_version();
        if version != 2 {
            other_schema = Some(version);
            return Ok(());
        }
        out = Some(f(view));
        Ok(())
    });
    drop(guard);
    match (result, other_schema, out) {
        (Ok(()), Some(1), _) => Taken::V1,
        (Ok(()), Some(v), _) => Taken::NoSnapshot(NasError::unsupported(format!(
            "state schema version {v} is not understood"
        ))),
        (Ok(()), None, Some(data)) => Taken::Data(data),
        (Ok(()), None, None) => Taken::Failed(NasError::internal(
            "the backend did not call the snapshot reader",
        )),
        (Err(e), _, _) if is_older(&e) => Taken::V1,
        // A backend without v2 snapshots: a plain read still tells v1 apart.
        (Err(e), _, _) if e.code == ErrorCode::Unsupported => {
            if plain_schema(cx) == Some(1) {
                Taken::V1
            } else {
                Taken::NoSnapshot(e)
            }
        }
        (Err(e), _, _) => Taken::Failed(e),
    }
}

/// Why a check skips (title, evidence) when there is no usable snapshot;
/// `None` for `Data` and for outcomes each check words on its own.
pub(crate) fn skip_reason<T>(taken: &Taken<T>) -> Option<(&'static str, Value)> {
    Some(match taken {
        Taken::Data(_) => return None,
        Taken::NoLock { file } => (
            // Without the lock a snapshot is impossible (ADR-002 §6.3).
            "No state.lock to snapshot the state",
            json!({ "reason": "no lock file", "file": file }),
        ),
        Taken::Locked { reason, error } => (
            "Cannot take a consistent snapshot",
            json!({ "reason": reason, "error": error }),
        ),
        Taken::NotHealthy(probe) => (
            "No healthy state to inspect",
            json!({ "reason": "state not healthy", "state": probe }),
        ),
        Taken::V1 => (
            "State schema v1: not available before `nas migrate`",
            json!({ "reason": "state_v1", "schema_version": 1 }),
        ),
        Taken::NoSnapshot(e) => (
            "The backend cannot provide a v2 snapshot",
            json!({ "reason": "no v2 snapshot", "code": e.code.as_str(), "message": e.message }),
        ),
        Taken::Failed(e) => (
            "Cannot take a consistent snapshot",
            json!({
                "reason": "snapshot failed",
                "code": e.code.as_str(),
                "message": e.message,
                "details": e.details,
            }),
        ),
    })
}
