//! `nasone-doctor`: read-only diagnostics (ADR-001 §4.3).
//!
//! The doctor is data driven. A [`Check`] inspects a [`DoctorCtx`] and returns
//! a [`CheckResult`]; [`default_checks`] is the single ordered check registry;
//! [`run_checks`] produces the [`DoctorReport`] that is the `data` of the
//! `doctor.run` capability, registered by [`register`].
//!
//! Doctor never writes. Checks reach state only through `Backend::probe` and
//! the paths below `state_dir`; `state.json` is never read here.

mod audit;
mod capability;
mod check;
mod checks;
mod checks_v2;
mod checks_v3;
mod snapshot;
mod verify;

pub use capability::{
    AUDIT_VERIFY_ID, AuditVerify, AuditVerifyInput, DOCTOR_RUN_ID, DoctorEnv, DoctorRun,
    DoctorRunInput, RegistryHandle, register,
};
pub use check::{
    Check, CheckResult, CheckStatus, DoctorCtx, DoctorFilter, DoctorReport, Suggestion, Summary,
    run_checks,
};
pub use checks::{LockProbe, default_checks, probe_lock};
pub use verify::{AuditVerifyReport, InvalidLegacyLine, PreChainGaps, RevisionRange};
