//! Composition root of the `nas-mcp` binary: which backend and which
//! capabilities this process serves.
//!
//! - Backend: the file-backed mock (`nasone-backend-mock`, C-01).
//! - Capabilities: `system.info`, `share.list`, `share.create`
//!   (`nasone_ops::register_all`, C-02).
//! - `doctor.run` (L-03) is still to be wired; see the `WIRE: L-03` note in
//!   [`build_registry`].

use std::path::Path;
use std::sync::Arc;

use nasone_backend_mock::MockBackend;
use nasone_core::backend::Backend;
use nasone_core::error::NasError;
use nasone_core::registry::{Registry, RegistryError};

/// Opens the mock backend for `profile` under `state_dir`. Creates and
/// modifies nothing (only `nas init` creates state).
pub fn open_backend(state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError> {
    Ok(Arc::new(MockBackend::new(state_dir, profile)?))
}

/// Builds the registry of every capability this process serves.
pub fn build_registry() -> Result<Registry, RegistryError> {
    let mut registry = Registry::new();
    nasone_ops::register_all(&mut registry)?;
    // WIRE: L-03 — once `nasone-doctor` lands (origin/claude/doctor):
    //   nasone_doctor::register(
    //       &mut registry,
    //       DoctorEnv::new(state_dir).with_config_error(invoker.config_error().cloned()),
    //   )?;
    // then set the env's registry handle once the `Arc<Registry>` exists.
    // `main` builds the registry before the invoker, so pass
    // `resolved.config_error.clone()` (the same value the invoker reports)
    // and thread `state_dir` into this function.
    Ok(registry)
}
