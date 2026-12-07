use nasone_core::audit::{AuditJob, JobEvent};
use nasone_core::backend::CommitKind;
use nasone_core::domain::{Job, JobPhase};
use nasone_core::error::{NasError, reason};
use serde_json::{Map, Value};

const TERMINAL_JOB_LIMIT: usize = 256;

#[derive(Clone, Copy)]
pub(crate) struct StagedJobEvent {
    pub(crate) audit: AuditJob,
    pub(crate) time: u64,
}

pub(crate) fn verify_job_commit(
    staged: Option<StagedJobEvent>,
    kind: CommitKind,
    record: &Map<String, Value>,
    time_floor: u64,
) -> Result<(), NasError> {
    let audit_job = AuditJob::from_line(record).map_err(NasError::precondition)?;
    if staged.map(|job| job.audit) != audit_job || (staged.is_some() && kind != CommitKind::Change)
    {
        return Err(NasError::precondition(
            "The audit Job event must match the staged Job transition.",
        ));
    }
    if staged.is_some_and(|job| job.time != time_floor) {
        return Err(NasError::precondition(
            "The Job transition time must equal the committed time floor.",
        ));
    }
    Ok(())
}

pub(crate) fn terminal_event(
    job: &Job,
    phase: JobPhase,
    finished_at: u64,
) -> Result<JobEvent, NasError> {
    if job.phase.is_terminal() {
        return Err(NasError::precondition("The Job is already terminal.")
            .with_reason(reason::JOB_FINISHED)
            .with_detail("id", job.id));
    }
    let observation = job.observe(finished_at)?;
    match phase {
        JobPhase::Running => Err(NasError::precondition(
            "The Job can only transition to a terminal phase.",
        )),
        JobPhase::Cancelled if observation.due => Err(NasError::precondition(
            "The Job is due and must be settled.",
        )
        .with_reason(reason::JOB_FINISHED)
        .with_detail("id", job.id)),
        JobPhase::Cancelled => Ok(JobEvent::Cancelled),
        JobPhase::Succeeded | JobPhase::Failed if !observation.due => {
            Err(NasError::precondition("The Job is still running.")
                .with_reason(reason::JOB_RUNNING)
                .with_detail("id", job.id)
                .with_detail("eta_secs", observation.eta_secs))
        }
        JobPhase::Succeeded => Ok(JobEvent::Succeeded),
        JobPhase::Failed => Ok(JobEvent::Failed),
    }
}

pub(crate) fn trim_terminal_jobs(jobs: &mut Vec<Job>) {
    let revisions = jobs.iter().filter_map(|job| job.finished_rev);
    if revisions.clone().count() <= TERMINAL_JOB_LIMIT {
        return;
    }
    let mut revisions: Vec<_> = revisions.collect();
    let oldest_retained = revisions.len() - TERMINAL_JOB_LIMIT;
    let (_, first, _) = revisions.select_nth_unstable(oldest_retained);
    let first = *first;
    jobs.retain(|job| job.finished_rev.is_none_or(|revision| revision >= first));
}
