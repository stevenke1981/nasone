//! Third-batch rows (ADR-003 §9): `storage.disk.health`, `storage.pool.health`,
//! `storage.volume.usage`, `share.volume`, `job.unsettled`, `audit.size`.
//!
//! All six read the one cached v3 snapshot of the run (same revision, same
//! observation time). They only compute from a validated healthy v3 state;
//! otherwise they `skip` and `state.file` reports the cause. Nothing is
//! created, settled or repaired here.

use std::fs::File;
use std::io::Read;

use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobPhase, Pool, PoolStatus, Uid, VolumeStatus, names_equal,
};
use nasone_core::error::NasError;
use serde_json::{Value, json};

use crate::check::{Check, CheckResult, CheckStatus, DoctorCtx};
use crate::snapshot::{AuditLen, Taken, V3Data, skip_reason, v3_snapshot};

/// Usage warn/fail thresholds, in percent.
const USAGE_WARN_PCT: u128 = 80;
const USAGE_FAIL_PCT: u128 = 90;
/// `audit.size` thresholds.
pub(crate) const AUDIT_MAX_BYTES: u64 = 64 * 1024 * 1024;
pub(crate) const AUDIT_MAX_LINES: u64 = 100_000;
/// Commands listed in one suggestion.
const MAX_COMMANDS: usize = 10;

/// The snapshot data, or the finished `skip`/`warn` result.
fn data<'c>(check: &dyn Check, cx: &'c DoctorCtx<'_>) -> Result<&'c V3Data, Box<CheckResult>> {
    let make = |status, title: &str, evidence: Value| {
        CheckResult::new(check.id(), check.category(), status, title).evidence(evidence)
    };
    let taken = v3_snapshot(cx);
    match taken {
        Taken::Data(Ok(d)) => Ok(d),
        Taken::Data(Err(e)) => Err(Box::new(make(
            CheckStatus::Warn,
            "Cannot read the storage snapshot",
            json!({ "code": e.code.as_str(), "message": e.message, "details": e.details }),
        ))),
        other => {
            let (title, evidence) = skip_reason(other).expect("not Data");
            let status = if matches!(other, Taken::Failed(_)) {
                CheckStatus::Warn
            } else {
                CheckStatus::Skip
            };
            let r = make(status, title, evidence);
            Err(Box::new(if matches!(other, Taken::V1 | Taken::Older(_)) {
                r.suggest(
                    "Storage and Job rows need state schema v3. Upgrade the profile first.",
                    &["nas migrate"],
                )
            } else {
                r
            }))
        }
    }
}

fn error_result(check: &dyn Check, e: &NasError, revision: u64) -> CheckResult {
    CheckResult::new(
        check.id(),
        check.category(),
        CheckStatus::Warn,
        "The stored state is inconsistent",
    )
    .evidence(json!({
        "state_revision": revision,
        "code": e.code.as_str(),
        "message": e.message,
    }))
}

fn worst(a: CheckStatus, b: CheckStatus) -> CheckStatus {
    let rank = |s| match s {
        CheckStatus::Ok | CheckStatus::Skip => 0,
        CheckStatus::Warn => 1,
        CheckStatus::Fail => 2,
    };
    if rank(b) > rank(a) { b } else { a }
}

fn running(job: &Job) -> bool {
    job.phase == JobPhase::Running
}

fn claimed(d: &V3Data, uid: Uid) -> bool {
    d.jobs.iter().any(|j| running(j) && j.claims.contains(&uid))
}

pub(crate) struct DiskHealthCheck;
impl Check for DiskHealthCheck {
    fn id(&self) -> &'static str {
        "storage.disk.health"
    }
    fn category(&self) -> &'static str {
        "storage"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let d = match data(self, cx) {
            Ok(d) => d,
            Err(r) => return *r,
        };
        let mut status = CheckStatus::Ok;
        let mut bad = Vec::new();
        for disk in &d.disks {
            let s = match (disk.status, disk.health) {
                (DiskStatus::Failed, _) | (_, DiskHealth::Failing) => CheckStatus::Fail,
                (_, DiskHealth::Warning) => CheckStatus::Warn,
                _ => CheckStatus::Ok,
            };
            if s != CheckStatus::Ok {
                bad.push(json!({
                    "disk": disk.id,
                    "slot": disk.slot,
                    "status": disk.status,
                    "health": disk.health,
                    "level": s,
                }));
            }
            status = worst(status, s);
        }
        let evidence = json!({
            "state_revision": d.revision,
            "disks": d.disks.len(),
            "unhealthy": bad,
        });
        let title = match status {
            CheckStatus::Ok => format!("All {} disks are healthy", d.disks.len()),
            CheckStatus::Warn => "A disk reports a SMART warning".to_owned(),
            _ => "A disk is failing or failed".to_owned(),
        };
        CheckResult::new(self.id(), self.category(), status, title).evidence(evidence)
    }
}

/// A disk that could replace a failed member of `pool` right now.
fn replacement_candidates<'a>(d: &'a V3Data, pool: &Pool, slot: usize) -> Vec<&'a Disk> {
    let by_uid = |uid: Uid| d.disks.iter().find(|x| x.uid == uid);
    let mut sizes = Vec::with_capacity(pool.disks.len());
    for uid in &pool.disks {
        match by_uid(*uid) {
            Some(m) => sizes.push(m.size_bytes),
            None => return Vec::new(),
        }
    }
    d.disks
        .iter()
        .filter(|c| {
            c.status == DiskStatus::Unused
                && c.pool.is_none()
                && c.health != DiskHealth::Failing
                && !claimed(d, c.uid)
        })
        .filter(|c| {
            let mut with = sizes.clone();
            with[slot] = c.size_bytes;
            pool.raid.supports_capacity(&with, pool.size_bytes) == Ok(true)
        })
        .collect()
}

/// Whether `storage.pool.repair` could start on `pool` (claims only; the
/// replacement is checked per candidate).
fn pool_free(d: &V3Data, pool: &Pool) -> bool {
    !claimed(d, pool.uid)
        && !pool.disks.iter().any(|u| claimed(d, *u))
        && !d
            .volumes
            .iter()
            .any(|v| v.pool == pool.uid && claimed(d, v.uid))
}

pub(crate) struct PoolHealth;
impl Check for PoolHealth {
    fn id(&self) -> &'static str {
        "storage.pool.health"
    }
    fn category(&self) -> &'static str {
        "storage"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let d = match data(self, cx) {
            Ok(d) => d,
            Err(r) => return *r,
        };
        let repair_registered = cx
            .registry()
            .is_some_and(|r| r.get("storage.pool.repair").is_some());
        let mut status = CheckStatus::Ok;
        let mut bad = Vec::new();
        let mut commands: Vec<String> = Vec::new();
        for pool in &d.pools {
            let s = match pool.status {
                PoolStatus::Healthy => continue,
                PoolStatus::Repairing => CheckStatus::Warn,
                PoolStatus::Degraded | PoolStatus::Failed => CheckStatus::Fail,
            };
            status = worst(status, s);
            let job_id = (pool.status == PoolStatus::Repairing)
                .then(|| {
                    d.jobs
                        .iter()
                        .filter(|j| running(j) && j.claims.contains(&pool.uid))
                        .map(|j| j.id)
                        .min()
                })
                .flatten();
            let mut candidates: Vec<String> = Vec::new();
            if repair_registered && pool.status == PoolStatus::Degraded && pool_free(d, pool) {
                let failed_slot = pool.disks.iter().position(|u| {
                    d.disks
                        .iter()
                        .any(|x| x.uid == *u && x.status == DiskStatus::Failed)
                });
                if let Some(slot) = failed_slot {
                    candidates = replacement_candidates(d, pool, slot)
                        .iter()
                        .map(|c| c.id.clone())
                        .collect();
                    if let Some(first) = candidates.first() {
                        commands.push(format!(
                            "nas storage pool repair {} --disk {first} --dry-run",
                            pool.name.as_str()
                        ));
                    }
                }
            }
            bad.push(json!({
                "pool": pool.name.as_str(),
                "status": pool.status,
                "job_id": job_id,
                "replacement_candidates": candidates,
            }));
        }
        let evidence = json!({
            "state_revision": d.revision,
            "pools": d.pools.len(),
            "unhealthy": bad,
        });
        let title = match status {
            CheckStatus::Ok => format!("All {} pools are healthy", d.pools.len()),
            CheckStatus::Warn => "A pool is repairing".to_owned(),
            _ => "A pool is degraded or failed".to_owned(),
        };
        let r = CheckResult::new(self.id(), self.category(), status, title).evidence(evidence);
        match status {
            CheckStatus::Ok => r,
            _ if !commands.is_empty() => {
                let refs: Vec<&str> = commands.iter().map(String::as_str).collect();
                r.suggest(
                    "Run the dry-run first; the repair itself needs human approval.",
                    &refs,
                )
            }
            CheckStatus::Fail => r.suggest(
                "A replacement disk (unused, not failing, large enough, not in use) is needed before a pool can be repaired.",
                &[],
            ),
            _ => r.suggest("Wait for the repair Job; track it with `nas job get <id>`.", &[]),
        }
    }
}

pub(crate) struct VolumeUsage;
impl Check for VolumeUsage {
    fn id(&self) -> &'static str {
        "storage.volume.usage"
    }
    fn category(&self) -> &'static str {
        "storage"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let d = match data(self, cx) {
            Ok(d) => d,
            Err(r) => return *r,
        };
        let mut status = CheckStatus::Ok;
        let mut bad = Vec::new();
        for v in &d.volumes {
            let used = u128::from(v.used_bytes) * 100;
            let size = u128::from(v.size_bytes);
            if size == 0 && used == 0 {
                continue;
            }
            let s = if used >= size * USAGE_FAIL_PCT {
                CheckStatus::Fail
            } else if used >= size * USAGE_WARN_PCT {
                CheckStatus::Warn
            } else {
                continue;
            };
            status = worst(status, s);
            bad.push(json!({
                "volume": v.name.as_str(),
                "used_bytes": v.used_bytes,
                "size_bytes": v.size_bytes,
                "used_pct": used.checked_div(size),
                "level": s,
            }));
        }
        let title = match status {
            CheckStatus::Ok => format!("{} volumes are below 80% used", d.volumes.len()),
            CheckStatus::Warn => "A volume is at least 80% used".to_owned(),
            _ => "A volume is at least 90% used".to_owned(),
        };
        let r = CheckResult::new(self.id(), self.category(), status, title).evidence(json!({
            "state_revision": d.revision,
            "volumes": d.volumes.len(),
            "over_threshold": bad,
        }));
        if status == CheckStatus::Ok {
            r
        } else {
            r.suggest("Free space or plan more capacity.", &[])
        }
    }
}

pub(crate) struct ShareVolume;
impl Check for ShareVolume {
    fn id(&self) -> &'static str {
        "share.volume"
    }
    fn category(&self) -> &'static str {
        "share"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let d = match data(self, cx) {
            Ok(d) => d,
            Err(r) => return *r,
        };
        let mut unusable = Vec::new();
        for share in &d.shares {
            let Some(volume) = d
                .volumes
                .iter()
                .find(|v| names_equal(v.name.as_str(), &share.volume))
            else {
                unusable.push(json!({
                    "share": share.name.as_str(),
                    "volume": share.volume,
                    "reason": "volume_missing",
                }));
                continue;
            };
            let Some(pool) = d.pools.iter().find(|p| p.uid == volume.pool) else {
                unusable.push(json!({
                    "share": share.name.as_str(),
                    "volume": share.volume,
                    "reason": "pool_missing",
                }));
                continue;
            };
            if VolumeStatus::from(pool.status) == VolumeStatus::Crashed {
                unusable.push(json!({
                    "share": share.name.as_str(),
                    "volume": volume.name.as_str(),
                    "reason": "crashed",
                }));
            }
        }
        let evidence = json!({
            "state_revision": d.revision,
            "shares": d.shares.len(),
            "unusable": unusable,
        });
        if unusable.is_empty() {
            CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Ok,
                format!("All {} shares are on usable volumes", d.shares.len()),
            )
            .evidence(evidence)
        } else {
            CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Fail,
                "Shares are on crashed volumes",
            )
            .evidence(evidence)
            .suggest(
                "These shares cannot be used until the pool is out of the failed state.",
                &[],
            )
        }
    }
}

pub(crate) struct JobUnsettled;
impl Check for JobUnsettled {
    fn id(&self) -> &'static str {
        "job.unsettled"
    }
    fn category(&self) -> &'static str {
        "job"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let d = match data(self, cx) {
            Ok(d) => d,
            Err(r) => return *r,
        };
        let mut due = Vec::new();
        for job in d.jobs.iter().filter(|j| running(j)) {
            match d.time.is_due(job.started_at, job.duration_secs) {
                Ok(true) => due.push(job),
                Ok(false) => {}
                Err(e) => return error_result(self, &e, d.revision),
            }
        }
        due.sort_by_key(|j| j.id);
        let evidence = json!({
            "state_revision": d.revision,
            "observed_at": d.time.now_eff,
            "running": d.jobs.iter().filter(|j| running(j)).count(),
            "due": due.iter().map(|j| json!({
                "id": j.id,
                "capability": j.capability,
                "started_at": j.started_at,
                "duration_secs": j.duration_secs,
            })).collect::<Vec<_>>(),
        });
        if due.is_empty() {
            return CheckResult::new(
                self.id(),
                self.category(),
                CheckStatus::Ok,
                "No Job is waiting to be settled",
            )
            .evidence(evidence);
        }
        let commands: Vec<String> = due
            .iter()
            .take(MAX_COMMANDS)
            .map(|j| format!("nas job settle {}", j.id))
            .collect();
        let refs: Vec<&str> = commands.iter().map(String::as_str).collect();
        CheckResult::new(
            self.id(),
            self.category(),
            CheckStatus::Warn,
            format!("{} Job(s) are due but not settled", due.len()),
        )
        .evidence(evidence)
        .suggest(
            "A due Job keeps its resources claimed until it is settled.",
            &refs,
        )
    }
}

/// Counts LF bytes in the first `len` bytes of `file`, stopping at `limit`.
fn count_lines(file: File, len: u64, limit: u64) -> std::io::Result<u64> {
    let mut reader = file.take(len);
    let mut buf = vec![0u8; 64 * 1024];
    let mut lines = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(lines);
        }
        lines += buf[..n].iter().filter(|b| **b == b'\n').count() as u64;
        if lines >= limit {
            return Ok(limit);
        }
    }
}

pub(crate) struct AuditSize;
impl Check for AuditSize {
    fn id(&self) -> &'static str {
        "audit.size"
    }
    fn category(&self) -> &'static str {
        "audit"
    }
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult {
        let d = match data(self, cx) {
            Ok(d) => d,
            Err(r) => return *r,
        };
        let path = cx.profile_dir().join(nasone_core::invoke::AUDIT_FILE);
        let file = path.display().to_string();
        let make = |status, title: String, evidence: Value| {
            CheckResult::new(self.id(), self.category(), status, title).evidence(evidence)
        };
        let len = match &d.audit_len {
            AuditLen::Missing => {
                return make(
                    CheckStatus::Ok,
                    "No audit file yet".to_owned(),
                    json!({ "state_revision": d.revision, "file": file, "bytes": 0, "lines": 0 }),
                );
            }
            AuditLen::Error(e) => {
                return make(
                    CheckStatus::Warn,
                    "Cannot read the audit file size".to_owned(),
                    json!({ "state_revision": d.revision, "file": file, "error": e }),
                );
            }
            AuditLen::Bytes(n) => *n,
        };
        let advice = |r: CheckResult| {
            r.suggest(
                "The audit log is never rotated or capped in this release. Keep a copy before it grows further; `nas audit verify` cost grows with its size.",
                &["nas audit verify"],
            )
        };
        // Byte threshold first: no scan at all.
        if len >= AUDIT_MAX_BYTES {
            return advice(make(
                CheckStatus::Warn,
                format!("The audit file is {len} bytes (64 MiB or more)"),
                json!({ "state_revision": d.revision, "file": file, "bytes": len, "lines": null,
                        "max_bytes": AUDIT_MAX_BYTES, "max_lines": AUDIT_MAX_LINES }),
            ));
        }
        // Outside the lock: the file only grows, so [0, len) is stable.
        let counted = File::open(&path).and_then(|f| count_lines(f, len, AUDIT_MAX_LINES));
        match counted {
            Ok(lines) if lines >= AUDIT_MAX_LINES => advice(make(
                CheckStatus::Warn,
                format!("The audit file has {AUDIT_MAX_LINES} lines or more"),
                json!({ "state_revision": d.revision, "file": file, "bytes": len, "lines": lines,
                        "lines_capped": true, "max_bytes": AUDIT_MAX_BYTES, "max_lines": AUDIT_MAX_LINES }),
            )),
            Ok(lines) => make(
                CheckStatus::Ok,
                format!("The audit file has {lines} lines ({len} bytes)"),
                json!({ "state_revision": d.revision, "file": file, "bytes": len, "lines": lines,
                        "max_bytes": AUDIT_MAX_BYTES, "max_lines": AUDIT_MAX_LINES }),
            ),
            Err(e) => make(
                CheckStatus::Warn,
                "Cannot count the audit lines".to_owned(),
                json!({ "state_revision": d.revision, "file": file, "bytes": len, "error": e.to_string() }),
            ),
        }
    }
}
