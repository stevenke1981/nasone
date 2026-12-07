use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Revision, Uid};
use crate::error::NasError;
use crate::invoke::{Approval, ApprovalSource};
use crate::token::Caller;

/// A persisted Job. Time-dependent observations are computed separately.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Job {
    /// Job ID allocated from the same profile counter as resource UIDs.
    pub id: Uid,
    pub capability: String,
    /// Redacted capability input without transport fields.
    pub input: Value,
    pub target: Uid,
    /// Running jobs claim these resources until a terminal commit. Terminal
    /// jobs retain the UIDs as history, even after the resources are removed.
    pub claims: Vec<Uid>,
    pub phase: JobPhase,
    /// Effective Unix seconds of the start commit.
    pub started_at: u64,
    pub duration_secs: u64,
    pub started_by: Caller,
    pub start_request_id: String,
    pub started_rev: Revision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval: Option<JobApproval>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub repair: Option<JobRepair>,
    /// Effective Unix seconds of the terminal commit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_rev: Option<Revision>,
    /// Progress frozen at the terminal commit. A running Job has none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub progress_pct: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<NasError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum JobPhase {
    Running,
    Succeeded,
    Failed,
    Cancelled,
}

impl JobPhase {
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// Historical approval provenance from the start commit.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobApproval {
    pub source: ApprovalSource,
    pub by: String,
}

impl From<&Approval> for JobApproval {
    fn from(approval: &Approval) -> Self {
        Self {
            source: approval.source(),
            by: approval.by().to_owned(),
        }
    }
}

/// The members and sizes selected when starting a pool repair.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobRepair {
    pub pool: Uid,
    /// The failed member's index in the pool's ordered disk list.
    pub slot: u32,
    pub failed_disk: Uid,
    pub replacement: Uid,
    pub pool_size_bytes: u64,
    pub replacement_size_bytes: u64,
}

/// Observation from a locked snapshot and its effective time sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct JobObservation {
    pub progress_pct: u8,
    pub due: bool,
    pub eta_secs: u64,
    pub observed_at: u64,
}

/// The inclusive Job deadline. An unrepresentable deadline is corrupt state.
pub fn job_due_at(started_at: u64, duration_secs: u64) -> Result<u64, NasError> {
    started_at.checked_add(duration_secs).ok_or_else(|| {
        NasError::state_corrupt(format!(
            "job started_at {started_at} plus duration_secs {duration_secs} overflows"
        ))
    })
}

/// Whether the supplied effective time is at or beyond the deadline.
pub fn job_is_due(started_at: u64, duration_secs: u64, now_eff: u64) -> Result<bool, NasError> {
    Ok(job_eta_secs(started_at, duration_secs, now_eff)? == 0)
}

/// Seconds remaining until the deadline, saturating at zero once due.
pub fn job_eta_secs(started_at: u64, duration_secs: u64, now_eff: u64) -> Result<u64, NasError> {
    Ok(job_due_at(started_at, duration_secs)?.saturating_sub(now_eff))
}

fn progress_at(started_at: u64, duration_secs: u64, now_eff: u64) -> u8 {
    if duration_secs == 0 {
        return 100;
    }
    let elapsed = now_eff.saturating_sub(started_at).min(duration_secs);
    // Use a wide intermediate for the product. The ratio is in 0..=100.
    (u128::from(elapsed) * 100 / u128::from(duration_secs)) as u8
}

impl Job {
    /// Computes an observation using the effective time of this lock. For a
    /// terminal Job the progress comes from the record. Deadline fields are
    /// relative to the same original deadline for all phases.
    pub fn observe(&self, now_eff: u64) -> Result<JobObservation, NasError> {
        let eta_secs = job_eta_secs(self.started_at, self.duration_secs, now_eff)?;
        let progress_pct = match (self.phase, self.progress_pct) {
            (JobPhase::Running, None) => progress_at(self.started_at, self.duration_secs, now_eff),
            (JobPhase::Succeeded, Some(100)) => 100,
            (JobPhase::Failed | JobPhase::Cancelled, Some(progress @ 0..=99)) => progress,
            _ => {
                return Err(NasError::state_corrupt(format!(
                    "Job {} has invalid persisted progress_pct for phase {:?}.",
                    self.id, self.phase
                )));
            }
        };
        Ok(JobObservation {
            progress_pct,
            due: eta_secs == 0,
            eta_secs,
            observed_at: now_eff,
        })
    }

    /// Computes the progress to save for a terminal transition at this lock's
    /// effective time. Authorization and transition order are checked by the
    /// caller before it stages the terminal record.
    pub fn terminal_progress(&self, phase: JobPhase, now_eff: u64) -> Result<u8, NasError> {
        job_due_at(self.started_at, self.duration_secs)?;
        match phase {
            JobPhase::Succeeded => Ok(100),
            JobPhase::Failed | JobPhase::Cancelled => {
                Ok(progress_at(self.started_at, self.duration_secs, now_eff).min(99))
            }
            JobPhase::Running => Err(NasError::internal(
                "A running Job has no terminal progress.",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::error::ErrorCode;
    use crate::invoke::Via;

    fn job(started_at: u64, duration_secs: u64) -> Job {
        Job {
            id: 25,
            capability: "storage.pool.repair".into(),
            input: json!({"name": "Pool-A", "disk": "disk4"}),
            target: 20,
            claims: vec![20, 21, 22],
            phase: JobPhase::Running,
            started_at,
            duration_secs,
            started_by: Caller {
                via: Via::Cli,
                os_user: "operator".into(),
            },
            start_request_id: "request-1".into(),
            started_rev: 5,
            approval: Some(JobApproval::from(&Approval::terminal("operator"))),
            repair: Some(JobRepair {
                pool: 20,
                slot: 1,
                failed_disk: 21,
                replacement: 22,
                pool_size_bytes: 200,
                replacement_size_bytes: 110,
            }),
            finished_at: None,
            finished_rev: None,
            progress_pct: None,
            error: None,
        }
    }

    #[test]
    fn job_observes_explicit_time_and_inclusive_deadline() {
        let record = job(100, 3);
        // A later lock sample can be earlier while the persisted Job is still running.
        for (sample, progress, due, eta) in [
            (100, 0, false, 3),
            (102, 66, false, 1),
            (103, 100, true, 0),
            (101, 33, false, 2),
            (104, 100, true, 0),
        ] {
            assert_eq!(
                record.observe(sample).unwrap(),
                JobObservation {
                    progress_pct: progress,
                    due,
                    eta_secs: eta,
                    observed_at: sample
                }
            );
            assert_eq!(job_is_due(100, 3, sample), Ok(due));
            assert_eq!(job_eta_secs(100, 3, sample), Ok(eta));
        }
        assert_eq!(record.phase, JobPhase::Running);
        assert_eq!(record.progress_pct, None);

        let immediate = job(100, 0).observe(100).unwrap();
        assert_eq!(immediate.progress_pct, 100);
        assert!(immediate.due);
        assert_eq!(immediate.eta_secs, 0);
    }

    #[test]
    fn job_timing_rejects_deadline_overflow_and_handles_wide_progress() {
        const LATEST: u64 = u64::MAX;
        assert_eq!(job_due_at(LATEST - 1, 1), Ok(LATEST));
        let invalid = job(LATEST, 1);
        let error = job_due_at(LATEST, 1).unwrap_err();
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert_eq!(job_is_due(LATEST, 1, LATEST), Err(error.clone()));
        assert_eq!(job_eta_secs(LATEST, 1, LATEST), Err(error.clone()));
        assert_eq!(invalid.observe(LATEST), Err(error.clone()));
        assert_eq!(
            invalid.terminal_progress(JobPhase::Succeeded, LATEST),
            Err(error)
        );

        let long = job(0, LATEST);
        assert_eq!(long.observe(LATEST - 1).unwrap().progress_pct, 99);
        assert_eq!(long.observe(LATEST).unwrap().progress_pct, 100);
    }

    #[test]
    fn terminal_progress_is_committed_and_capped_for_failure_or_cancellation() {
        let mut record = job(100, 3);
        assert_eq!(record.terminal_progress(JobPhase::Succeeded, 103), Ok(100));
        assert_eq!(record.terminal_progress(JobPhase::Failed, 103), Ok(99));
        assert_eq!(record.terminal_progress(JobPhase::Cancelled, 105), Ok(99));
        assert_eq!(job(100, 0).terminal_progress(JobPhase::Failed, 100), Ok(99));
        assert_eq!(
            record
                .terminal_progress(JobPhase::Running, 102)
                .unwrap_err()
                .code,
            ErrorCode::Internal
        );
        record.phase = JobPhase::Cancelled;
        record.progress_pct = Some(record.terminal_progress(record.phase, 102).unwrap());
        record.finished_at = Some(102);
        record.finished_rev = Some(7);
        assert!(record.phase.is_terminal());
        assert_eq!(record.observe(102).unwrap().progress_pct, 66);
        assert_eq!(record.observe(900).unwrap().progress_pct, 66);
        assert_eq!(record.finished_at, Some(102));

        record.progress_pct = None;
        assert_eq!(
            record.observe(900).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
    }

    #[test]
    fn job_wire_preserves_provenance_and_excludes_observations() {
        let record = job(100, 5);
        assert!(record.observe(104).is_ok());
        let mut wire = json!({
            "id": 25, "capability": "storage.pool.repair", "input": {"name": "Pool-A", "disk": "disk4"},
            "target": 20, "claims": [20, 21, 22], "phase": "running",
            "started_at": 100, "duration_secs": 5, "started_by": {"via": "cli", "os_user": "operator"},
            "start_request_id": "request-1", "started_rev": 5,
            "approval": {"source": "terminal", "by": "operator"}, "repair": {
                "pool": 20, "slot": 1, "failed_disk": 21, "replacement": 22,
                "pool_size_bytes": 200, "replacement_size_bytes": 110
            }
        });
        assert_eq!(serde_json::to_value(&record).unwrap(), wire);
        assert_eq!(serde_json::from_value::<Job>(wire.clone()).unwrap(), record);
        wire["observed"] = serde_json::to_value(record.observe(104).unwrap()).unwrap();
        assert!(serde_json::from_value::<Job>(wire).is_err());
    }
}
