//! Second-batch checks: `audit.chain`, `token.key`, `clock.regression`
//! (ADR-002 §4.4, §5, §6.3). They read one shared-lock snapshot through
//! `Backend::read_locked`, skip when a write is in progress or the lock file
//! is missing, and never print key bytes (only generations and reasons).

use nasone_core::audit::{Severity, VerifyStatus};
use nasone_core::backend::AuditHead;
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::AUDIT_FILE;
use serde_json::{Value, json};

use crate::check::{Check, CheckResult, CheckStatus, DoctorCtx};
use crate::snapshot::{Taken, skip_reason, with_snapshot};
use crate::verify::{ChainData, LegacyHash, verify_bytes};

/// Findings listed in a check's evidence (the `audit.verify` capability
/// lists up to the core's cap).
const EVIDENCE_FINDINGS: usize = 20;

fn skip_for<T>(check: &dyn Check, taken: &Taken<T>) -> Option<CheckResult> {
    let (title, evidence) = skip_reason(taken)?;
    let status = match taken {
        // A snapshot that failed for a reason other than "not available"
        // is worth a look.
        Taken::Failed(_) => CheckStatus::Warn,
        _ => CheckStatus::Skip,
    };
    Some(CheckResult::new(check.id(), check.category(), status, title).evidence(evidence))
}

fn error_evidence(e: &NasError) -> Value {
    json!({
        "code": e.code.as_str(),
        "reason": e.reason(),
        "message": e.message,
    })
}

pub(crate) struct AuditChain;
impl Check for AuditChain {
    fn id(&self) -> &'static str {
        "audit.chain"
    }
    fn category(&self) -> &'static str {
        "audit"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let taken = with_snapshot(cx, ChainData::of);
        if let Some(r) = skip_for(self, &taken) {
            return r;
        }
        let Taken::Data(data) = taken else {
            unreachable!("skip_for handles every other outcome")
        };
        let file = cx.profile_dir().join(AUDIT_FILE).display().to_string();
        let make = |status, title: &str, evidence: Value| {
            CheckResult::new(self.id(), self.category(), status, title).evidence(evidence)
        };
        let head: AuditHead = match data.head {
            Ok(h) => h,
            Err(e) => {
                return make(
                    CheckStatus::Warn,
                    "Cannot read the audit anchor",
                    json!({ "file": file, "state_revision": data.revision, "error": error_evidence(&e) }),
                );
            }
        };
        let bytes = match data.audit {
            Ok(b) => b,
            Err(e) if e.code == ErrorCode::NotFound => {
                return make(
                    CheckStatus::Fail,
                    "The audit log is missing although the state has an audit anchor",
                    json!({
                        "file": file,
                        "state_revision": data.revision,
                        "anchor_seq": head.seq,
                        "error": error_evidence(&e),
                    }),
                )
                .suggest(
                    "Not complete: history was removed. Investigate before using `nas audit reanchor`.",
                    &["nas audit verify"],
                );
            }
            Err(e) => {
                return make(
                    CheckStatus::Warn,
                    "Cannot read the audit log, so the chain is not verified",
                    json!({ "file": file, "state_revision": data.revision, "error": error_evidence(&e) }),
                );
            }
        };
        let legacy = match data.legacy {
            Ok(l) => l,
            Err(e) => {
                return make(
                    CheckStatus::Warn,
                    "Cannot read the migration record, so the chain is not verified",
                    json!({ "file": file, "state_revision": data.revision, "error": error_evidence(&e) }),
                );
            }
        };
        let out = verify_bytes(data.revision, file, &head, &bytes, legacy.as_ref());
        let mut evidence = serde_json::to_value(&out).unwrap_or(Value::Null);
        if let Some(list) = evidence.get_mut("findings").and_then(Value::as_array_mut) {
            list.truncate(EVIDENCE_FINDINGS);
        }
        let report = &out.report;
        // Legacy bytes that no longer match the migration record are a note
        // even when the chain itself verifies (e.g. after a reanchor).
        let legacy_mismatch = out
            .pre_chain_gaps
            .as_ref()
            .is_some_and(|g| g.current.hash == LegacyHash::Mismatch);
        let warns = report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Warn)
            .count()
            + usize::from(legacy_mismatch);
        match report.status {
            VerifyStatus::Complete if warns == 0 => make(
                CheckStatus::Ok,
                &format!("Audit chain is complete ({} lines)", report.chained_lines),
                evidence,
            ),
            VerifyStatus::Complete => make(
                CheckStatus::Warn,
                "Audit chain is complete with notes (see findings)",
                evidence,
            )
            .suggest("Notes are informational; the chain verifies.", &["nas audit verify"]),
            VerifyStatus::PendingTail => make(
                CheckStatus::Warn,
                "Audit chain has a pending tail (not complete)",
                evidence,
            )
            .suggest(
                report.hint.clone().unwrap_or_default(),
                &["nas audit verify", "nas audit repair"],
            ),
            VerifyStatus::Broken => make(CheckStatus::Fail, "Audit chain is broken", evidence)
                .suggest(
                    "Writes that change state are refused until the chain is re-anchored. Find the first break, then decide.",
                    &["nas audit verify", "nas audit reanchor"],
                ),
        }
    }
}

struct KeyData {
    state_generation: Result<u64, NasError>,
    /// Generation of the key the backend released; key bytes are dropped
    /// inside the snapshot.
    key_generation: Result<u64, NasError>,
}

pub(crate) struct TokenKey;
impl Check for TokenKey {
    fn id(&self) -> &'static str {
        "token.key"
    }
    fn category(&self) -> &'static str {
        "token"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let taken = with_snapshot(cx, |v| KeyData {
            state_generation: v.key_generation(),
            key_generation: v.token_key().map(|k| k.generation()),
        });
        if let Some(r) = skip_for(self, &taken) {
            return r;
        }
        let Taken::Data(data) = taken else {
            unreachable!("skip_for handles every other outcome")
        };
        let path = cx.profile_dir().join("token.key");
        let file_present = path.is_file();
        let state_generation = data.state_generation.as_ref().ok().copied();
        let mut evidence = json!({
            "file": path.display().to_string(),
            "file_present": file_present,
            "state_key_generation": state_generation,
        });
        let make = |status, title: &str, evidence: Value| {
            CheckResult::new(self.id(), self.category(), status, title).evidence(evidence)
        };
        let recover = |r: CheckResult| {
            r.suggest(
                "High-risk operations stay closed; read and write operations are unaffected. A person recovers with `nas key rotate` in a terminal.",
                &["nas key rotate"],
            )
        };
        match data.key_generation {
            Ok(g) if Some(g) == state_generation => {
                evidence["key_generation"] = json!(g);
                evidence["generation_match"] = json!(true);
                evidence["protection"] = json!("ok");
                make(
                    CheckStatus::Ok,
                    &format!("Token key present, protected, generation {g}"),
                    evidence,
                )
            }
            Ok(g) => {
                evidence["key_generation"] = json!(g);
                evidence["generation_match"] = json!(false);
                evidence["protection"] = json!("ok");
                recover(make(
                    CheckStatus::Fail,
                    "Token key generation does not match the state",
                    evidence,
                ))
            }
            Err(e) => {
                evidence["generation_match"] = Value::Null;
                evidence["reason"] = json!(e.reason());
                evidence["code"] = json!(e.code.as_str());
                let (status, title, protection) = match e.reason() {
                    Some(reason::KEY_MISSING) => {
                        (CheckStatus::Fail, "Token key is missing", "not_checked")
                    }
                    Some(reason::KEY_UNPROTECTED) => (
                        CheckStatus::Fail,
                        "Token key failed the protection check",
                        "failed",
                    ),
                    Some(reason::KEY_GENERATION_MISMATCH) => (
                        CheckStatus::Fail,
                        "Token key generation does not match the state",
                        "not_reported",
                    ),
                    Some(reason::PLATFORM_NOT_VERIFIED) => (
                        CheckStatus::Warn,
                        "Token key protection is not verified on this platform",
                        "not_verified",
                    ),
                    _ => (
                        CheckStatus::Warn,
                        "Cannot check the token key",
                        "not_checked",
                    ),
                };
                evidence["protection"] = json!(protection);
                let r = make(status, title, evidence);
                if status == CheckStatus::Fail {
                    recover(r)
                } else {
                    r
                }
            }
        }
    }
}

pub(crate) struct ClockRegression;
impl Check for ClockRegression {
    fn id(&self) -> &'static str {
        "clock.regression"
    }
    fn category(&self) -> &'static str {
        "clock"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let taken = with_snapshot(cx, |v| v.time_floor());
        if let Some(r) = skip_for(self, &taken) {
            return r;
        }
        let Taken::Data(floor) = taken else {
            unreachable!("skip_for handles every other outcome")
        };
        let make = |status, title: &str, evidence: Value| {
            CheckResult::new(self.id(), self.category(), status, title).evidence(evidence)
        };
        let floor = match floor {
            Ok(f) => f,
            Err(e) => {
                return make(
                    CheckStatus::Warn,
                    "Cannot read the state time floor",
                    json!({ "error": error_evidence(&e) }),
                );
            }
        };
        let now = cx.unix_time();
        let evidence = json!({
            "system_time": now,
            "time_floor": floor,
            "behind_secs": floor.saturating_sub(now),
        });
        if now < floor {
            make(
                CheckStatus::Warn,
                "The system clock is earlier than the state's time floor",
                evidence,
            )
            .suggest(
                "Plan tokens use the later of the two times, so none revives, but expiry is measured against the floor. Check the system clock or time synchronisation.",
                &[],
            )
        } else {
            make(
                CheckStatus::Ok,
                "System clock is not behind the state's time floor",
                evidence,
            )
        }
    }
}
