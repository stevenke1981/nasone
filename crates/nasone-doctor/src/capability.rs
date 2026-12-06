use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, ProbeCapability, Registry, RegistryError, Risk, Stability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::{DoctorCtx, DoctorFilter, DoctorReport, run_checks};
use crate::checks::default_checks;

/// Capability id of the doctor.
pub const DOCTOR_RUN_ID: &str = "doctor.run";

/// Filled by the compose layer once the registry is complete and shared, so
/// `registry.selfcheck` can inspect the final registry.
pub type RegistryHandle = Arc<OnceLock<Arc<Registry>>>;

/// Process data doctor needs besides the backend and profile in `Ctx`.
#[derive(Debug, Clone)]
pub struct DoctorEnv {
    /// Resolved state root (ADR-001 §6).
    pub state_dir: PathBuf,
    /// Error from loading `config.toml`, if any (`LocalInvoker::config_error`).
    pub config_error: Option<NasError>,
    /// Set this with the final `Arc<Registry>`; unset means selfcheck skips.
    pub registry: RegistryHandle,
}

impl DoctorEnv {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            config_error: None,
            registry: Arc::new(OnceLock::new()),
        }
    }

    #[must_use]
    pub fn with_config_error(mut self, error: Option<NasError>) -> Self {
        self.config_error = error;
        self
    }
}

/// Input of `doctor.run`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DoctorRunInput {
    /// Only run checks of this category (`env`, `config`, `state`, `backend`,
    /// `registry`, `audit`).
    pub category: Option<String>,
    /// Only run this check id, e.g. `state.file`.
    pub check: Option<String>,
}

/// The `doctor.run` probe capability.
pub struct DoctorRun {
    env: DoctorEnv,
}

impl ProbeCapability for DoctorRun {
    type Input = DoctorRunInput;
    type Output = DoctorReport;
    const SPEC: CapabilitySpec = CapabilitySpec {
        id: DOCTOR_RUN_ID,
        summary: "Run read-only diagnostics and report ok, warn, fail or skip per check.",
        description: "Checks platform, config, state directory, state file, lock, backend mode, \
            registry consistency and audit continuity. Never writes or repairs anything and still \
            runs when config or state is broken. The CLI exits 20 on warnings and 21 on failures.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Stable,
        errors: &[ErrorCode::Validation],
        examples: &[
            Example {
                title: "Run every check",
                args: "{}",
                note: "",
            },
            Example {
                title: "Run one check",
                args: r#"{"check":"state.file"}"#,
                note: "",
            },
        ],
        positional: &[],
        tags: &["doctor", "diagnostics"],
    };

    fn run(&self, cx: &Ctx<'_>, input: DoctorRunInput) -> Result<DoctorReport, NasError> {
        let registry = self.env.registry.get();
        let dcx = DoctorCtx::new(cx.backend, &self.env.state_dir, &cx.profile.name)
            .with_config_error(self.env.config_error.as_ref())
            .with_registry(registry.map(|r| r.as_ref()));
        let filter = DoctorFilter {
            category: input.category,
            check: input.check,
        };
        run_checks(&dcx, &default_checks(), &filter)
    }
}

/// Registers `doctor.run` as a probe capability.
pub fn register(registry: &mut Registry, env: DoctorEnv) -> Result<(), RegistryError> {
    registry.register_probe(DoctorRun { env })
}
