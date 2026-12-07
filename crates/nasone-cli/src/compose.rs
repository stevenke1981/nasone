//! Composition root: which registry and which backend the `nas` binary uses.
//!
//! The registry is built twice per run: once without runtime context to
//! build the clap tree (specs only), and once with the resolved state dir and
//! config error for the invoker (the doctor needs both). Neither build opens
//! the backend or touches the filesystem, so help and doctor keep working
//! with broken config or state (ADR-001 G6).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nasone_backend_mock::MockBackend;
use nasone_core::backend::{Backend, BackendInfo};
use nasone_core::error::NasError;
use nasone_core::registry::Registry;

/// Static description of the mock backend, for envelopes produced before
/// (or without) opening it. Kept equal to `MockBackend::info()` by a test.
pub const BACKEND_INFO: BackendInfo = BackendInfo {
    kind: "mock",
    simulated: true,
    supported: &[
        "system.info",
        "share.list",
        "share.create",
        "doctor.run",
        "audit.verify",
    ],
};

/// Runtime context for building the invoker's registry.
#[derive(Debug, Clone, Default)]
pub struct RegistryEnv {
    /// Resolved state dir.
    pub state_dir: PathBuf,
    /// Config error that forced the read-only fallback, if any.
    pub config_error: Option<NasError>,
}

/// Opens the mock backend for `profile` under `state_dir`. Creates nothing
/// (only `Backend::init` does).
pub fn open_backend(state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError> {
    let backend = MockBackend::new(state_dir, profile)?;
    Ok(Arc::new(backend))
}

/// Builds the capability registry (ops plus `doctor.run`) and returns the
/// doctor's registry handle, which the caller sets to the final shared
/// registry.
pub fn build_registry_with_handle(
    env: Option<&RegistryEnv>,
) -> Result<(Registry, nasone_doctor::RegistryHandle), NasError> {
    let bug = |e: &dyn std::fmt::Display| {
        NasError::internal(format!("capability registration failed: {e}"))
            .with_hint("this is a bug; see `nas doctor`")
    };
    let mut registry = Registry::new();
    nasone_ops::register_all(&mut registry).map_err(|e| bug(&e))?;
    let denv = nasone_doctor::DoctorEnv::new(env.map(|e| e.state_dir.clone()).unwrap_or_default())
        .with_config_error(env.and_then(|e| e.config_error.clone()));
    let handle = denv.registry.clone();
    nasone_doctor::register(&mut registry, denv).map_err(|e| bug(&e))?;
    Ok((registry, handle))
}

/// Builds the capability registry; see [`build_registry_with_handle`].
pub fn build_registry(env: Option<&RegistryEnv>) -> Result<Registry, NasError> {
    build_registry_with_handle(env).map(|(r, _)| r)
}

/// How the CLI obtains its registry and backend. The binary uses
/// [`Production`]; tests inject their own.
pub trait Compose {
    /// Static backend description (kind, simulated) for CLI-built envelopes.
    fn backend_info(&self) -> BackendInfo;
    /// Capability registry; `env` is `None` when only the command tree is
    /// needed. An error leaves built-in commands working.
    fn registry(&self, env: Option<&RegistryEnv>) -> Result<Registry, NasError>;
    /// Called once with the shared registry handed to the invoker.
    fn registry_shared(&self, _registry: &Arc<Registry>) {}
    /// Opens (never creates) the backend for `profile`.
    fn backend(&self, state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError>;
}

/// The composition used by the `nas` binary.
#[derive(Debug, Default)]
pub struct Production {
    doctor_handle: std::sync::Mutex<Option<nasone_doctor::RegistryHandle>>,
}

impl Compose for Production {
    fn backend_info(&self) -> BackendInfo {
        BACKEND_INFO
    }

    fn registry(&self, env: Option<&RegistryEnv>) -> Result<Registry, NasError> {
        let (registry, handle) = build_registry_with_handle(env)?;
        if let Ok(mut slot) = self.doctor_handle.lock() {
            *slot = Some(handle);
        }
        Ok(registry)
    }

    fn registry_shared(&self, registry: &Arc<Registry>) {
        let handle = self.doctor_handle.lock().ok().and_then(|mut s| s.take());
        if let Some(h) = handle {
            let _ = h.set(Arc::clone(registry));
        }
    }

    fn backend(&self, state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError> {
        open_backend(state_dir, profile)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_info_matches_the_mock() {
        let dir = std::env::temp_dir().join(format!("nasone-cli-info-{}", std::process::id()));
        let backend = open_backend(&dir, "default").expect("open");
        assert_eq!(backend.info(), BACKEND_INFO);
        assert!(!dir.exists(), "opening creates nothing");
    }

    #[test]
    fn registry_has_the_ops_and_doctor() {
        let r = build_registry(None).expect("registry");
        assert!(r.get("doctor.run").is_some_and(|c| c.is_executable()));
        for id in ["system.info", "share.list", "share.create"] {
            assert!(r.get(id).is_some_and(|c| c.is_executable()), "{id}");
            assert!(BACKEND_INFO.supported.contains(&id));
        }
    }
}
