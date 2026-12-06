//! Composition root: which registry and which backend the `nas` binary uses.
//!
//! WIRE: C-01/C-02. `nasone-backend-mock` and `nasone-ops` have not published
//! their public API yet. Until they do, [`open_backend`] reports
//! `E_NOT_INITIALIZED` and [`build_registry`] returns an empty registry.
//! Wiring is meant to be a few lines in this file only:
//!
//! ```text
//! open_backend:   Ok(Arc::new(nasone_backend_mock::MockBackend::open(state_dir, profile)?))
//! build_registry: nasone_ops::register_all(&mut r)?; nasone_doctor::register(&mut r)?;
//! BACKEND_INFO:   the mock's static BackendInfo
//! ```

use std::path::Path;
use std::sync::Arc;

use nasone_core::backend::{Backend, BackendInfo};
use nasone_core::error::NasError;
use nasone_core::registry::Registry;

/// Static backend description used for envelopes produced before (or
/// without) opening a backend. WIRE: C-01.
pub const BACKEND_INFO: BackendInfo = BackendInfo {
    kind: "mock",
    simulated: true,
    supported: &[],
};

/// Opens the backend for `profile` under `state_dir`. Must not create or
/// modify any file (only `Backend::init` may). WIRE: C-01.
pub fn open_backend(state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError> {
    Err(NasError::not_initialized(format!(
        "no backend is available yet for profile `{profile}` in {}",
        state_dir.display()
    ))
    .with_detail("state_dir", state_dir.display().to_string())
    .with_detail("profile", profile)
    .with_hint("the mock backend (C-01) is not wired into `nas` yet"))
}

/// Builds the capability registry. WIRE: C-02 (`nasone_ops::register_all`)
/// and L-03 (`doctor.run`).
pub fn build_registry() -> Result<Registry, NasError> {
    Ok(Registry::new())
}

/// How the CLI obtains its registry and backend. The binary uses
/// [`Production`]; tests inject their own.
pub trait Compose {
    /// Static backend description (kind, simulated) for CLI-built envelopes.
    fn backend_info(&self) -> BackendInfo;
    /// Capability registry. An error leaves built-in commands working.
    fn registry(&self) -> Result<Registry, NasError>;
    /// Opens (never creates) the backend for `profile`.
    fn backend(&self, state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError>;
}

/// The composition used by the `nas` binary.
#[derive(Debug, Clone, Copy, Default)]
pub struct Production;

impl Compose for Production {
    fn backend_info(&self) -> BackendInfo {
        BACKEND_INFO
    }

    fn registry(&self) -> Result<Registry, NasError> {
        build_registry()
    }

    fn backend(&self, state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError> {
        open_backend(state_dir, profile)
    }
}
