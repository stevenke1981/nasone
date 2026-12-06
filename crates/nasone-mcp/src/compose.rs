//! Composition root of the `nas-mcp` binary: which backend and which
//! capabilities this process serves.
//!
//! The mock backend (C-01, `nasone-backend-mock`), the first-batch ops
//! (C-02, `nasone-ops`) and `doctor.run` (L-03, `nasone-doctor`) have not
//! landed yet. Until they do, [`open_backend`] returns [`PendingBackend`] and
//! [`build_registry`] returns an empty registry. Each place to wire is marked
//! `// WIRE:`; nothing outside this module needs to change.

use std::path::Path;
use std::sync::Arc;

use nasone_core::backend::{
    Backend, BackendInfo, StateProbe, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::Revision;
use nasone_core::error::NasError;
use nasone_core::registry::{Registry, RegistryError};

/// Opens the backend for `profile` under `state_dir`. Must not create or
/// modify any file (only `nas init` creates state).
pub fn open_backend(state_dir: &Path, profile: &str) -> Arc<dyn Backend> {
    // WIRE: C-01 — replace with the mock backend, e.g.
    // `Arc::new(nasone_backend_mock::MockBackend::open(state_dir, profile))`.
    let _ = (state_dir, profile);
    Arc::new(PendingBackend)
}

/// Builds the registry of every capability this process serves.
pub fn build_registry() -> Result<Registry, RegistryError> {
    #[allow(unused_mut)]
    let mut registry = Registry::new();
    // WIRE: C-02 — `nasone_ops::register_all(&mut registry)?;`
    // WIRE: L-03 — `nasone_doctor::register(&mut registry)?;` (exposes `nas_doctor_run`)
    Ok(registry)
}

/// Placeholder backend used until C-01 lands: supports no capability and
/// refuses every state access with `E_UNSUPPORTED`. Touches no files.
#[derive(Debug, Clone, Copy, Default)]
pub struct PendingBackend;

const PENDING_REASON: &str = "no backend is wired into this build yet (pending C-01)";

impl Backend for PendingBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "none",
            simulated: true,
            supported: &[],
        }
    }

    fn probe(&self) -> StateProbe {
        StateProbe::Unsupported {
            reason: PENDING_REASON.to_owned(),
        }
    }

    fn init(&self, _seed: &str) -> Result<Revision, NasError> {
        Err(NasError::unsupported(PENDING_REASON))
    }

    fn read(&self, _f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        Err(NasError::unsupported(PENDING_REASON))
    }

    fn write(&self, _attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        Err(WriteError::Uncommitted(NasError::unsupported(
            PENDING_REASON,
        )))
    }
}
