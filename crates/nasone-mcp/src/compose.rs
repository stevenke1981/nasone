//! Composition root of the `nas-mcp` binary: which backend and which
//! capabilities this process serves.
//!
//! - Backend: the file-backed mock (`nasone-backend-mock`, C-01).
//! - Capabilities: `system.info`, `share.list`, `share.create`
//!   (`nasone_ops::register_all`, C-02).
//! - `doctor.run` (L-03, `nasone-doctor`), read-only.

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
///
/// Returns the registry together with the doctor's registry handle; call
/// [`share_registry`] once the registry is wrapped in an `Arc` so that
/// doctor's `registry.selfcheck` can inspect it.
pub fn build_registry(
    state_dir: &Path,
    config_error: Option<NasError>,
) -> Result<(Registry, nasone_doctor::RegistryHandle), RegistryError> {
    let mut registry = Registry::new();
    nasone_ops::register_all(&mut registry)?;
    let env = nasone_doctor::DoctorEnv::new(state_dir).with_config_error(config_error);
    let handle = Arc::clone(&env.registry);
    nasone_doctor::register(&mut registry, env)?;
    Ok((registry, handle))
}

/// Hands the finished registry to doctor (ignored if already set).
pub fn share_registry(handle: &nasone_doctor::RegistryHandle, registry: &Arc<Registry>) {
    let _ = handle.set(Arc::clone(registry));
}

/// Seam for `Backend::fault_injection_active` (C2-02): not on `main` yet, so
/// `false`. When C2-02 lands it becomes `backend.fault_injection_active()`.
pub fn fault_injection_active(_backend: &dyn Backend) -> bool {
    false
}
