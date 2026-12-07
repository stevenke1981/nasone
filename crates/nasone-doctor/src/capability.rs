use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use nasone_core::backend::{StateProbe, v1_migration_required};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::AUDIT_FILE;
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, ProbeCapability, Registry, RegistryError, Risk, Stability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::{DoctorCtx, DoctorFilter, DoctorReport, run_checks};
use crate::checks::default_checks;
use crate::snapshot::{Taken, with_snapshot};
use crate::verify::{AuditVerifyReport, ChainData, verify_bytes};

/// Capability id of the doctor.
pub const DOCTOR_RUN_ID: &str = "doctor.run";

/// Capability id of the audit chain verification.
pub const AUDIT_VERIFY_ID: &str = "audit.verify";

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
    /// `registry`, `audit`, `token`, `clock`, `storage`, `share`, `job`).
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

/// Input of `audit.verify` (none).
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditVerifyInput {}

/// The `audit.verify` probe capability (ADR-002 §6.3).
pub struct AuditVerify {
    env: DoctorEnv,
}

impl ProbeCapability for AuditVerify {
    type Input = AuditVerifyInput;
    type Output = AuditVerifyReport;
    const SPEC: CapabilitySpec = CapabilitySpec {
        id: AUDIT_VERIFY_ID,
        summary: "Verify the audit hash chain line by line against the state's anchor.",
        description: "Reads state and audit.jsonl in one shared-lock snapshot and checks every             line: seq continuity, prev hashes, kinds, torn lines and the anchored tail. `status`             is `complete`, `pending_tail` (committed bytes still to be completed; run `nas audit             repair`) or `broken` (`first_break` names the line and seq). Bytes before the chain             start are only hashed and reported as not verified. It cannot detect someone who             rewrites state.json and recomputes the whole chain, refusal lines cut off after the             anchor, or state and audit restored together to an older snapshot. Needs a v2 profile             (`nas migrate`). Never writes.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Stable,
        errors: &[
            ErrorCode::NotInitialized,
            ErrorCode::StateCorrupt,
            ErrorCode::StateVersion,
            ErrorCode::Unsupported,
            ErrorCode::Backend,
            ErrorCode::Busy,
        ],
        examples: &[Example {
            title: "Verify the whole chain",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: &["audit", "diagnostics"],
    };

    fn run(&self, cx: &Ctx<'_>, _input: AuditVerifyInput) -> Result<AuditVerifyReport, NasError> {
        let dcx = DoctorCtx::new(cx.backend, &self.env.state_dir, &cx.profile.name);
        let taken = with_snapshot(&dcx, ChainData::of);
        let data = match taken {
            Taken::Data(d) => d,
            other => return Err(unavailable(&dcx, other)),
        };
        // Anything unreadable is an error: never a report that looks complete.
        let head = data.head?;
        let bytes = data.audit?;
        let legacy = data.legacy?;
        let file = dcx.profile_dir().join(AUDIT_FILE).display().to_string();
        Ok(verify_bytes(
            data.revision,
            file,
            &head,
            &bytes,
            legacy.as_ref(),
        ))
    }
}

/// The error for a snapshot that could not be taken.
fn unavailable(dcx: &DoctorCtx<'_>, taken: Taken<ChainData>) -> NasError {
    match taken {
        Taken::Data(_) => NasError::internal("unreachable: snapshot data"),
        Taken::NoLock { file } => match dcx.backend().probe() {
            StateProbe::Missing => NasError::not_initialized("No state: run `nas init` first.")
                .with_detail("file", file),
            _ => NasError::backend("state.lock is missing, so no consistent snapshot is possible.")
                .with_detail("file", file),
        },
        Taken::Locked { reason, error } => {
            if reason == "write in progress" {
                NasError::busy("A write holds the state lock; retry shortly.")
            } else {
                NasError::backend(format!("Cannot take a consistent snapshot: {reason}."))
                    .with_detail("error", error)
            }
        }
        Taken::NotHealthy(StateProbe::Missing) => {
            NasError::not_initialized("No state: run `nas init` first.")
        }
        Taken::NotHealthy(StateProbe::Corrupt { reason }) => {
            NasError::state_corrupt(format!("The state file is corrupt: {reason}"))
        }
        Taken::NotHealthy(StateProbe::NewerVersion { found, supported }) => {
            NasError::state_version("The state was written by a newer nasone version.")
                .with_detail("direction", "newer")
                .with_detail("found", found)
                .with_detail("supported", supported)
        }
        Taken::NotHealthy(StateProbe::Unsupported { reason }) => {
            NasError::unsupported(format!("The state is not supported here: {reason}"))
        }
        Taken::NotHealthy(StateProbe::Healthy { .. }) => {
            NasError::internal("unreachable: healthy state")
        }
        Taken::V1 | Taken::Older(_) => v1_migration_required(),
        Taken::NoSnapshot(e) | Taken::Failed(e) => e,
    }
}

/// Registers `doctor.run` and `audit.verify` as probe capabilities.
pub fn register(registry: &mut Registry, env: DoctorEnv) -> Result<(), RegistryError> {
    registry.register_probe(DoctorRun { env: env.clone() })?;
    registry.register_probe(AuditVerify { env })
}
