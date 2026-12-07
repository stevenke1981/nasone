use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::Path;

use nasone_core::backend::StateProbe;
use nasone_core::invoke::AUDIT_FILE;
use nasone_core::registry::{CapabilityDescriptor, Registry};
use serde_json::{Value, json};

use crate::audit::analyze;
use crate::check::{Check, CheckResult, CheckStatus, DoctorCtx};
use crate::checks_v2::{AuditChain, ClockRegression, TokenKey};
use crate::checks_v3::{
    AuditSize, DiskHealthCheck, JobUnsettled, PoolHealth, ShareVolume, VolumeUsage,
};

/// The check registry: every check, in report order. Single owner: this crate.
pub fn default_checks() -> Vec<Box<dyn Check>> {
    vec![
        Box::new(EnvPlatform),
        Box::new(ConfigParse),
        Box::new(StateDir),
        Box::new(StateFile),
        Box::new(StateLock),
        Box::new(BackendMode),
        Box::new(RegistrySelfcheck),
        Box::new(AuditGap),
        Box::new(AuditChain),
        Box::new(AuditSize),
        Box::new(TokenKey),
        Box::new(ClockRegression),
        Box::new(DiskHealthCheck),
        Box::new(PoolHealth),
        Box::new(VolumeUsage),
        Box::new(ShareVolume),
        Box::new(JobUnsettled),
    ]
}

/// State of the OS lock behind `<profile_dir>/state.lock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockProbe {
    /// No lock file (nothing initialised yet).
    NoFile,
    /// The lock could be taken and was released again.
    Free,
    /// Another handle or process holds an exclusive lock.
    Held,
    /// The lock file could not be inspected.
    Error(String),
}

/// Probes the OS lock without blocking and without creating the file. The
/// file is opened read-only; a shared try-lock only conflicts with an
/// exclusive holder, and is released on drop.
pub fn probe_lock(path: &Path) -> LockProbe {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return LockProbe::NoFile,
        Err(e) => return LockProbe::Error(e.to_string()),
    };
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            LockProbe::Free
        }
        Err(std::fs::TryLockError::WouldBlock) => LockProbe::Held,
        Err(std::fs::TryLockError::Error(e)) => LockProbe::Error(e.to_string()),
    }
}

fn path_str(p: &Path) -> String {
    p.display().to_string()
}

struct EnvPlatform;
impl Check for EnvPlatform {
    fn id(&self) -> &'static str {
        "env.platform"
    }
    fn category(&self) -> &'static str {
        "env"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let info = cx.backend().info();
        CheckResult::new(
            self.id(),
            self.category(),
            CheckStatus::Ok,
            "Platform and backend",
        )
        .evidence(json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "version": env!("CARGO_PKG_VERSION"),
            "backend": info.kind,
        }))
    }
}

struct ConfigParse;
impl Check for ConfigParse {
    fn id(&self) -> &'static str {
        "config.parse"
    }
    fn category(&self) -> &'static str {
        "config"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let path = cx.config_path();
        let file = path_str(&path);
        if let Some(err) = cx.config_error() {
            return CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Fail,
                "config.toml cannot be loaded",
            )
            .evidence(json!({
                "file": file,
                "code": err.code.as_str(),
                "message": err.message,
                "details": err.details,
            }))
            .suggest(
                "Fix or remove config.toml. Until then the read-only built-in profile is in effect.",
                &[],
            );
        }
        let present = path.is_file();
        CheckResult::new(
            self.id(),
            self.category(),
            CheckStatus::Ok,
            if present {
                "config.toml parsed"
            } else {
                "No config.toml (built-in defaults)"
            },
        )
        .evidence(json!({ "file": file, "present": present }))
    }
}

struct StateDir;
impl Check for StateDir {
    fn id(&self) -> &'static str {
        "state.dir"
    }
    fn category(&self) -> &'static str {
        "state"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let state_dir = cx.state_dir();
        let profile_dir = cx.profile_dir();
        let evidence = json!({
            "state_dir": path_str(state_dir),
            "state_dir_exists": state_dir.is_dir(),
            "profile": cx.profile(),
            "profile_dir": path_str(&profile_dir),
            "profile_dir_exists": profile_dir.is_dir(),
        });
        let make = |status, title: &str| {
            CheckResult::new(self.id(), self.category(), status, title).evidence(evidence.clone())
        };
        if state_dir.exists() && !state_dir.is_dir() {
            return make(CheckStatus::Fail, "state_dir is not a directory")
                .suggest("Point --state-dir or NASONE_STATE_DIR at a directory.", &[]);
        }
        if !state_dir.is_dir() || !profile_dir.is_dir() {
            return make(
                CheckStatus::Warn,
                "Not initialized: state directory is missing",
            )
            .suggest("Create the initial state.", &["nas init --seed empty"]);
        }
        make(CheckStatus::Ok, "State directory exists")
    }
}

struct StateFile;
impl Check for StateFile {
    fn id(&self) -> &'static str {
        "state.file"
    }
    fn category(&self) -> &'static str {
        "state"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let probe = cx.probe();
        let evidence = serde_json::to_value(probe).unwrap_or(Value::Null);
        let make = |status, title: &str| {
            CheckResult::new(self.id(), self.category(), status, title).evidence(evidence.clone())
        };
        match probe {
            StateProbe::Healthy { revision } => {
                // The schema version comes from a plain read; any failure just
                // leaves the first-batch answer.
                let mut schema = None;
                let _ = cx.backend().read(&mut |v| {
                    schema = Some(v.schema_version());
                    Ok(())
                });
                let mut evidence = evidence.clone();
                if let Some(v) = schema {
                    evidence["schema_version"] = json!(v);
                }
                if schema == Some(1) {
                    evidence["upgrade_to"] = json!(2);
                }
                let r = |status, title: &str| {
                    CheckResult::new(self.id(), self.category(), status, title)
                        .evidence(evidence.clone())
                };
                if schema == Some(1) {
                    return r(
                        CheckStatus::Warn,
                        &format!("State is schema v1 (revision {revision}); upgrade pending"),
                    )
                    .suggest(
                        "Upgrade the profile; this only adds data (users, groups, permissions, audit chain, key) and keeps every byte of the audit log. Until then user, group, permission and audit.verify queries and all writes return E_STATE_VERSION.",
                        &["nas migrate"],
                    );
                }
                r(CheckStatus::Ok, &format!("State is healthy (revision {revision})"))
            }
            StateProbe::Missing => make(CheckStatus::Warn, "Not initialized: no state file")
                .suggest("Create the initial state.", &["nas init --seed empty"]),
            StateProbe::Corrupt { .. } => make(CheckStatus::Fail, "State file is corrupt")
                .suggest(
                    "The file is left untouched. Restore it from a backup or move it aside, then re-run `nas init`.",
                    &[],
                ),
            StateProbe::NewerVersion { .. } => make(
                CheckStatus::Fail,
                "State was written by a newer nasone version",
            )
            .suggest("Upgrade nasone; do not modify the state file.", &[]),
            StateProbe::Unsupported { .. } => {
                make(CheckStatus::Fail, "State is not supported on this platform")
            }
        }
    }
}

struct StateLock;
impl Check for StateLock {
    fn id(&self) -> &'static str {
        "state.lock"
    }
    fn category(&self) -> &'static str {
        "state"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let path = cx.profile_dir().join("state.lock");
        let file = path_str(&path);
        let make = |status, title: &str, extra: Value| {
            CheckResult::new(self.id(), self.category(), status, title)
                .evidence(json!({ "file": file, "detail": extra }))
        };
        match probe_lock(&path) {
            LockProbe::NoFile => make(
                CheckStatus::Skip,
                "No lock file yet",
                json!("state.lock does not exist"),
            ),
            LockProbe::Free => make(CheckStatus::Ok, "Lock is free", Value::Null),
            LockProbe::Held => make(
                CheckStatus::Warn,
                "Another process holds the state lock",
                Value::Null,
            )
            .suggest(
                "A write may be in progress. Retry shortly; if it persists, find and stop the other nasone process.",
                &[],
            ),
            LockProbe::Error(e) => make(
                CheckStatus::Warn,
                "Cannot inspect the state lock",
                json!(e),
            ),
        }
    }
}

struct BackendMode;
impl Check for BackendMode {
    fn id(&self) -> &'static str {
        "backend.mode"
    }
    fn category(&self) -> &'static str {
        "backend"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let info = cx.backend().info();
        let evidence = json!({ "backend": info.kind, "simulated": info.simulated });
        if info.simulated {
            CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Warn,
                "Simulated backend: not a real NAS",
            )
            .evidence(evidence)
            .suggest("Results describe simulated state only.", &[])
        } else {
            CheckResult::new(self.id(), self.category(), CheckStatus::Ok, "Real backend")
                .evidence(evidence)
        }
    }
}

fn accept_any(_: &Value) -> Result<(), String> {
    Ok(())
}

struct RegistrySelfcheck;
impl Check for RegistrySelfcheck {
    fn id(&self) -> &'static str {
        "registry.selfcheck"
    }
    fn category(&self) -> &'static str {
        "registry"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let Some(registry) = cx.registry() else {
            return CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Skip,
                "No registry available to check",
            );
        };
        // Replays every registration check, in id order, on a scratch registry.
        let mut scratch = Registry::new();
        let mut errors = Vec::new();
        let mut count = 0usize;
        for cap in registry.iter() {
            count += 1;
            let d = CapabilityDescriptor {
                spec: *cap.spec(),
                kind: cap.kind(),
                input_schema: cap.input_schema().clone(),
                output_schema: cap.output_schema().clone(),
                validator: accept_any,
            };
            if let Err(e) = scratch.register_descriptor(d) {
                errors.push(json!({ "capability": cap.id(), "error": e.to_string() }));
            }
        }
        if errors.is_empty() {
            CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Ok,
                "Capability registry is consistent",
            )
            .evidence(json!({ "capabilities": count }))
        } else {
            CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Fail,
                "Capability registry has registration errors (this is a bug)",
            )
            .evidence(json!({ "capabilities": count, "errors": errors }))
            .suggest("Report this as a nasone bug.", &[])
        }
    }
}

struct AuditGap;
impl Check for AuditGap {
    fn id(&self) -> &'static str {
        "audit.gap"
    }
    fn category(&self) -> &'static str {
        "audit"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let skip = |why: &str| CheckResult::new(self.id(), self.category(), CheckStatus::Skip, why);
        let lock_path = cx.profile_dir().join("state.lock");
        // Hold a shared OS lock so the revision and the audit file come from one
        // snapshot: writers hold the exclusive lock from commit through the audit
        // append. The try-lock never blocks, so it cannot deadlock a writer.
        let guard = match File::open(&lock_path) {
            Ok(file) => match file.try_lock_shared() {
                Ok(()) => file,
                Err(std::fs::TryLockError::WouldBlock) => {
                    return skip("write in progress").evidence(json!({
                        "reason": "write in progress",
                        "file": path_str(&lock_path),
                    }));
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return skip("Cannot lock state.lock to snapshot the audit log")
                        .evidence(json!({ "file": path_str(&lock_path), "error": e.to_string() }));
                }
            },
            // No lock file means no consistent snapshot is possible: another
            // process may be initialising and committing right now, so reading
            // the state and the audit log separately could report a false gap.
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return skip("No state.lock to snapshot the audit log").evidence(json!({
                    "reason": "no lock file",
                    "file": path_str(&lock_path),
                }));
            }
            Err(e) => {
                return skip("Cannot open state.lock to snapshot the audit log")
                    .evidence(json!({ "file": path_str(&lock_path), "error": e.to_string() }));
            }
        };
        // Fresh probe under the lock; never the cached one.
        let StateProbe::Healthy { revision } = cx.backend().probe() else {
            return skip("No healthy state to compare the audit log with");
        };
        let path = cx.profile_dir().join(AUDIT_FILE);
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
            Err(e) => {
                return CheckResult::new(
                    self.id(),
                    self.category(),
                    CheckStatus::Warn,
                    "Cannot read the audit log",
                )
                .evidence(json!({ "file": path_str(&path), "error": e.to_string() }));
            }
        };
        drop(guard);
        let analysis = analyze(&data, revision);
        let mut evidence = analysis.evidence(revision);
        evidence["file"] = json!(path_str(&path));
        evidence["file_present"] = json!(path.is_file());
        if analysis.is_clean() {
            return CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Ok,
                "Audit log matches the state revision",
            )
            .evidence(evidence);
        }
        CheckResult::new(
            self.id(),
            self.category(),
            CheckStatus::Warn,
            "Audit log does not match the state revision",
        )
        .evidence(evidence)
        .suggest(
            "The state is not changed by doctor. Compare the current shares with the audit log to see which change lacks an entry.",
            &["nas share list"],
        )
    }
}
