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
use nasone_core::backend::{Backend, BackendInfo, WriteError};
use nasone_core::domain::Revision;
use nasone_core::error::NasError;
use nasone_core::invoke::Actor;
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
    /// Whether the backend opened by [`Compose::backend`] injects faults
    /// (`NASONE_MOCK_FAULT`, ADR-002 §9). `false` until a backend has been
    /// opened successfully; when `true`, [`crate::run`] adds
    /// `W_FAULT_INJECTION_ACTIVE` to every envelope it emits.
    fn fault_injection_active(&self) -> bool {
        false
    }

    /// Called once with the shared registry handed to the invoker.
    fn registry_shared(&self, _registry: &Arc<Registry>) {}
    /// Opens (never creates) the backend for `profile`.
    fn backend(&self, state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError>;

    /// The backend-side maintenance entry points for `profile`, built for
    /// one CLI command whose request ID and actor go into the audit line
    /// the backend writes (`nas init`, `nas migrate`, `nas key rotate`,
    /// `nas audit repair`, `nas audit reanchor`).
    fn maintenance(
        &self,
        state_dir: &Path,
        profile: &str,
        request: &MaintenanceRequest,
    ) -> Result<Box<dyn Maintenance>, NasError> {
        let _ = request;
        Ok(Box::new(BackendMaintenance(
            self.backend(state_dir, profile)?,
        )))
    }
}

/// Identity of one maintenance command, recorded by the backend in the
/// audit line it writes (the envelope's request ID and the CLI actor).
#[derive(Debug, Clone)]
pub struct MaintenanceRequest {
    /// The envelope's `request_id`.
    pub request_id: String,
    /// The CLI actor.
    pub actor: Actor,
}

/// Result of `nas audit repair` (ADR-002 §6.2(b)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RepairOutcome {
    /// The tail was `valid`: nothing was written.
    Unchanged,
    /// The tail was `pending`: the missing committed bytes were appended.
    Repaired {
        /// Number of bytes appended.
        bytes: u64,
    },
}

/// Result of `nas audit reanchor` (ADR-002 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReanchorOutcome {
    /// `seq` of the appended `reanchor` line (the new anchor).
    pub seq: u64,
}

/// Backend maintenance entry points used by the built-in commands. Each runs
/// under the backend's exclusive state lock and reports a failure after the
/// state replacement as [`WriteError::Committed`] (→ `E_PARTIAL`).
///
/// This is the composer seam of L2-02: [`BackendMaintenance`] forwards to the
/// `Backend` methods that exist today and answers `E_UNSUPPORTED` (with
/// `details.pending`) for the entry points C2-01/C2-02 have not delivered.
pub trait Maintenance {
    /// v2 `nas init`: revision 0, `chain_start`, then the key (ADR-002 §7).
    fn init_v2(&self, seed: &str) -> Result<Revision, WriteError>;
    /// `nas migrate` (ADR-002 §7).
    fn migrate(&self) -> Result<Revision, WriteError>;
    /// `nas key rotate` (ADR-002 §5).
    fn rotate_key(&self) -> Result<Revision, WriteError>;
    /// `nas audit repair` (ADR-002 §6.2(b)).
    fn repair_audit(&self) -> Result<RepairOutcome, WriteError>;
    /// `nas audit reanchor` (ADR-002 §6.2).
    fn reanchor_audit(&self) -> Result<ReanchorOutcome, WriteError>;
}

/// [`Maintenance`] over a `dyn Backend`.
pub struct BackendMaintenance(pub Arc<dyn Backend>);

/// `E_UNSUPPORTED` for an entry point the backend task has not delivered.
fn pending(entry: &str, task: &str) -> WriteError {
    WriteError::Uncommitted(
        NasError::unsupported(format!(
            "this backend does not provide `{entry}` yet ({task})"
        ))
        .with_detail("entry", entry)
        .with_detail("pending", task),
    )
}

impl Maintenance for BackendMaintenance {
    fn init_v2(&self, seed: &str) -> Result<Revision, WriteError> {
        self.0.init_v2(seed)
    }

    fn migrate(&self) -> Result<Revision, WriteError> {
        self.0.migrate()
    }

    fn rotate_key(&self) -> Result<Revision, WriteError> {
        self.0.rotate_key()
    }

    fn repair_audit(&self) -> Result<RepairOutcome, WriteError> {
        Err(pending("Backend::repair_audit", "C2-02"))
    }

    fn reanchor_audit(&self) -> Result<ReanchorOutcome, WriteError> {
        Err(pending("Backend::reanchor_audit", "C2-02"))
    }
}

/// The mock's maintenance entry points, except that `nas init` keeps
/// creating a v1 profile for now: on a v2 profile the mock cannot run any
/// write yet (`share.create` answers `E_STATE_VERSION` newer until the
/// C2-02 commit path and the C2-03 v2 handlers are wired), so a v2 `init`
/// would leave the profile unwritable. `init_v2` answers `E_UNSUPPORTED`
/// and `nas init` falls back to the first-batch initializer; `nas migrate`
/// upgrades the profile. Remove this wrapper when v2 writes work.
struct MockMaintenance(BackendMaintenance);

impl Maintenance for MockMaintenance {
    fn init_v2(&self, _seed: &str) -> Result<Revision, WriteError> {
        Err(pending(
            "v2 init through `nas init`",
            "C2-02 write_v2 and C2-03 v2 share writes on the mock",
        ))
    }
    fn migrate(&self) -> Result<Revision, WriteError> {
        self.0.migrate()
    }
    fn rotate_key(&self) -> Result<Revision, WriteError> {
        self.0.rotate_key()
    }
    fn repair_audit(&self) -> Result<RepairOutcome, WriteError> {
        self.0.repair_audit()
    }
    fn reanchor_audit(&self) -> Result<ReanchorOutcome, WriteError> {
        self.0.reanchor_audit()
    }
}

/// The composition used by the `nas` binary.
#[derive(Debug, Default)]
pub struct Production {
    doctor_handle: std::sync::Mutex<Option<nasone_doctor::RegistryHandle>>,
    fault_active: std::sync::atomic::AtomicBool,
}

/// Seam for `Backend::fault_injection_active` (C2-02): the method is not on
/// `main` yet, so this reports `false`. When C2-02 lands it becomes
/// `backend.fault_injection_active()`.
fn backend_reports_fault(_backend: &dyn Backend) -> bool {
    false
}

impl Production {
    /// Records that a successfully opened backend injects faults.
    fn note_backend(&self, backend: &dyn Backend) {
        if backend_reports_fault(backend) {
            self.fault_active
                .store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }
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
        let backend = open_backend(state_dir, profile)?;
        self.note_backend(&*backend);
        Ok(backend)
    }

    fn fault_injection_active(&self) -> bool {
        self.fault_active.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The mock opened for one maintenance command, carrying its envelope
    /// request ID and CLI actor into the audit line it writes (C2-01).
    fn maintenance(
        &self,
        state_dir: &Path,
        profile: &str,
        request: &MaintenanceRequest,
    ) -> Result<Box<dyn Maintenance>, NasError> {
        let backend = MockBackend::new(state_dir, profile)?
            .with_maintenance_request(request.request_id.clone(), request.actor.clone());
        self.note_backend(&backend);
        Ok(Box::new(MockMaintenance(BackendMaintenance(Arc::new(
            backend,
        )))))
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
