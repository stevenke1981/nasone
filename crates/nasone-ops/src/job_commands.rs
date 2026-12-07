use nasone_core::backend::{JobKind, JobSettlement, Txn, View};
use nasone_core::canon;
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobPhase, SmartTest, SmartTestKind, SmartTestResult, Uid,
};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{Ctx, EffectiveTime, JobDraft, ensure_unclaimed};
use nasone_core::registry::{
    CapabilitySpec, Example, JOB_TAG, Registry, RegistryError, Risk, Stability, WriteCapability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) fn register(registry: &mut Registry) -> Result<(), RegistryError> {
    registry.register_write(StartSmartTest)?;
    registry.register_write(SettleJob)?;
    registry.register_write(CancelJob)
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SmartTestInput {
    disk: String,
    kind: SmartTestKind,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct JobInput {
    id: Uid,
}

#[derive(Debug, Serialize, JsonSchema)]
struct JobOutput {
    job: Job,
}

struct StartSmartTest;

impl WriteCapability for StartSmartTest {
    type Input = SmartTestInput;
    type Output = JobOutput;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.smart.test",
        summary: "Start a SMART test",
        description: "Starts a simulated SMART test and claims the disk until the Job is settled or cancelled. Use job.settle to record the result.",
        risk: Risk::Write,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
        ],
        examples: &[Example {
            title: "Start a short test on disk1",
            args: r#"{"disk":"disk1","kind":"short"}"#,
            note: "Keep the Job ID. If the response is lost, inspect job.list with state=all before trying again.",
        }],
        positional: &["disk"],
        tags: &["storage", JOB_TAG],
    };

    const STARTS_JOB: bool = true;

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &SmartTestInput) -> Result<Plan, NasError> {
        let disk = smart_start_target(view, &input.disk)?;
        let target = ResourceRef::new("disk", &disk.id);
        let kind = match input.kind {
            SmartTestKind::Short => "short",
            SmartTestKind::Long => "long",
        };
        Ok(Plan {
            steps: vec![PlanStep {
                action: "start".into(),
                target: target.clone(),
                description: format!(
                    "Start a {kind} SMART test and claim disk `{}` until settlement or cancellation.",
                    disk.id
                ),
            }],
            affected: vec![target],
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint: fingerprint(
                Self::SPEC.id,
                &json!({"uid": disk.uid.to_string(), "input": input}),
            )?,
        })
    }

    fn apply(
        &self,
        cx: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: SmartTestInput,
    ) -> Result<JobOutput, NasError> {
        let target = smart_start_target(txn, &input.disk)?.uid;
        let duration_secs = txn.job_duration_secs(JobKind::SmartTest(input.kind))?;
        let job = JobDraft {
            capability: Self::SPEC.id,
            // The typed SMART input has no secret or transport fields.
            input: json!(input),
            target,
            claims: vec![target],
            duration_secs,
            repair: None,
        }
        .start(cx, txn)?;
        Ok(JobOutput { job })
    }
}

fn smart_start_target<'a>(view: &'a dyn View, id: &str) -> Result<&'a Disk, NasError> {
    let disk = view.disk(id)?.ok_or_else(|| {
        NasError::not_found(format!("Disk `{id}` does not exist.")).with_detail("disk", id)
    })?;
    ensure_unclaimed(view, &[disk.uid])?;
    if disk.status == DiskStatus::Failed {
        return Err(NasError::precondition(format!(
            "Disk `{id}` has failed and cannot start a SMART test."
        ))
        .with_reason(reason::DISK_FAILED)
        .with_detail("disk", id));
    }
    Ok(disk)
}

struct SettleJob;

impl WriteCapability for SettleJob {
    type Input = JobInput;
    type Output = JobOutput;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "job.settle",
        summary: "Settle a due Job",
        description: "Records a due Job's outcome, applies its effects, and releases its claims. For a terminal Job, returns the existing record.",
        risk: Risk::Write,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::NotFound,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
            ErrorCode::Unsupported,
        ],
        examples: &[Example {
            title: "Preview settlement of Job 12",
            args: r#"{"id":12,"dry_run":true}"#,
            note: "The preview lists possible outcomes for a due Job.",
        }],
        positional: &["id"],
        tags: &[],
    };

    fn plan(&self, cx: &Ctx<'_>, view: &dyn View, input: &JobInput) -> Result<Plan, NasError> {
        Transition::Settle.plan(cx, view, input.id)
    }

    fn apply(
        &self,
        cx: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: JobInput,
    ) -> Result<JobOutput, NasError> {
        Transition::Settle.apply(cx, txn, input.id)
    }
}

struct CancelJob;

impl WriteCapability for CancelJob {
    type Input = JobInput;
    type Output = JobOutput;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "job.cancel",
        summary: "Cancel a running Job before it is due",
        description: "Cancels a Job before it is due and releases its claims. Requires permission for both cancellation and the Job's source capability.",
        risk: Risk::Write,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::NotFound,
            ErrorCode::PermissionDenied,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
            ErrorCode::Unsupported,
        ],
        examples: &[Example {
            title: "Cancel Job 12",
            args: r#"{"id":12}"#,
            note: "Use job.settle once the Job is due.",
        }],
        positional: &["id"],
        tags: &[],
    };

    fn plan(&self, cx: &Ctx<'_>, view: &dyn View, input: &JobInput) -> Result<Plan, NasError> {
        Transition::Cancel.plan(cx, view, input.id)
    }

    fn apply(
        &self,
        cx: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: JobInput,
    ) -> Result<JobOutput, NasError> {
        Transition::Cancel.apply(cx, txn, input.id)
    }
}

#[derive(Clone, Copy)]
enum Transition {
    Settle,
    Cancel,
}

enum JobAction<'a> {
    Unchanged(&'a Job),
    Finish { job: &'a Job, at: u64 },
}

impl Transition {
    // The invoker checks the cancel origin's policy under this lock before
    // reaching either callback, including the unchanged shortcut.
    fn check<'a>(
        self,
        cx: &Ctx<'_>,
        view: &'a dyn View,
        id: Uid,
    ) -> Result<JobAction<'a>, NasError> {
        let job = view.job(id)?.ok_or_else(|| {
            NasError::not_found(format!("Job {id} does not exist.")).with_detail("job_id", id)
        })?;
        match (self, job.phase) {
            (_, JobPhase::Cancelled) | (Self::Settle, JobPhase::Succeeded | JobPhase::Failed) => {
                return Ok(JobAction::Unchanged(job));
            }
            (Self::Cancel, JobPhase::Succeeded | JobPhase::Failed) => return Err(job_finished(id)),
            (_, JobPhase::Running) => {}
        }
        let time = EffectiveTime::read(cx.clock, view)?;
        let eta_secs = time.eta_secs(job.started_at, job.duration_secs)?;
        match (self, eta_secs == 0) {
            (Self::Settle, false) => Err(NasError::precondition(format!(
                "Job {id} is still running ({eta_secs}s until due)."
            ))
            .with_reason(reason::JOB_RUNNING)
            .with_detail("job_id", id)
            .with_detail("eta_secs", eta_secs)),
            (Self::Cancel, true) => Err(job_finished(id)),
            _ => Ok(JobAction::Finish {
                job,
                at: time.now_eff,
            }),
        }
    }

    fn plan(self, cx: &Ctx<'_>, view: &dyn View, id: Uid) -> Result<Plan, NasError> {
        let action = self.check(cx, view, id)?;
        let capability = match self {
            Self::Settle => SettleJob::SPEC.id,
            Self::Cancel => CancelJob::SPEC.id,
        };
        let (job, steps, affected) = match action {
            JobAction::Unchanged(job) => (job, Vec::new(), Vec::new()),
            JobAction::Finish { job, .. } => {
                let (disk, _) = smart_job_details(view, job)?;
                let job_ref = ResourceRef::new("job", id.to_string());
                let disk_ref = ResourceRef::new("disk", &disk.id);
                let (test_effect, job_action, job_effect) = match self {
                    Self::Settle => (
                        "Record the SMART result as passed or failed. On failure, set disk health to failing.",
                        "settle",
                        "Record the Job as succeeded or failed according to the result and release the disk claim.",
                    ),
                    Self::Cancel => (
                        "Record the SMART result as aborted.",
                        "cancel",
                        "Record the Job as cancelled and release the disk claim.",
                    ),
                };
                let steps = vec![
                    PlanStep {
                        action: "record_test".into(),
                        target: disk_ref.clone(),
                        description: test_effect.into(),
                    },
                    PlanStep {
                        action: job_action.into(),
                        target: job_ref.clone(),
                        description: job_effect.into(),
                    },
                ];
                (job, steps, vec![disk_ref, job_ref])
            }
        };
        Ok(Plan {
            reversible: steps.is_empty(),
            steps,
            affected,
            data_loss: DataLoss::None,
            fingerprint: fingerprint(
                capability,
                &json!({"id": id.to_string(), "phase": job.phase}),
            )?,
        })
    }

    fn apply(self, cx: &Ctx<'_>, txn: &mut dyn Txn, id: Uid) -> Result<JobOutput, NasError> {
        let (mut disk, kind, at) = match self.check(cx, txn, id)? {
            JobAction::Unchanged(job) => return Ok(JobOutput { job: job.clone() }),
            JobAction::Finish { job, at } => {
                let (disk, kind) = smart_job_details(txn, job)?;
                (disk.clone(), kind, at)
            }
        };
        let (phase, result, error) = match self {
            Self::Settle => match txn.job_settlement(id)? {
                JobSettlement::Succeeded => (JobPhase::Succeeded, SmartTestResult::Passed, None),
                JobSettlement::Failed(error) => {
                    disk.health = DiskHealth::Failing;
                    (JobPhase::Failed, SmartTestResult::Failed, Some(error))
                }
            },
            Self::Cancel => (JobPhase::Cancelled, SmartTestResult::Aborted, None),
        };
        disk.last_test = Some(SmartTest {
            kind,
            result,
            finished_at: at,
        });
        txn.update_disk(disk)?;
        let job = txn.finish_job(id, phase, at, error)?;
        Ok(JobOutput { job })
    }
}

fn smart_job_details<'a>(
    view: &'a dyn View,
    job: &Job,
) -> Result<(&'a Disk, SmartTestKind), NasError> {
    // Each Job source owns its domain effects. Pool repair adds its own
    // terminal effects in M3-2.
    if job.capability != StartSmartTest::SPEC.id {
        return Err(NasError::unsupported(format!(
            "This build cannot finish a Job started by `{}`.",
            job.capability
        ))
        .with_detail("job_id", job.id)
        .with_detail("capability", job.capability.as_str()));
    }
    let input = SmartTestInput::deserialize(&job.input).map_err(|_| {
        NasError::state_corrupt(format!("Job {} has invalid SMART test input.", job.id))
    })?;
    let disk = view.disk_by_uid(job.target)?.ok_or_else(|| {
        NasError::state_corrupt(format!("Job {} refers to a missing target disk.", job.id))
    })?;
    if disk.id != input.disk {
        return Err(NasError::state_corrupt(format!(
            "Job {} SMART test input does not identify its target disk.",
            job.id
        )));
    }
    Ok((disk, input.kind))
}

fn job_finished(id: Uid) -> NasError {
    NasError::precondition(format!("Job {id} is due or has already finished."))
        .with_reason(reason::JOB_FINISHED)
        .with_detail("job_id", id)
        .with_hint(format!("run `nas job settle {id}`"))
}

fn fingerprint(capability: &str, target: &Value) -> Result<String, NasError> {
    canon::fingerprint(capability, target, &Value::Null)
        .map_err(|err| NasError::internal(format!("Could not fingerprint the Job plan: {err}")))
}

#[cfg(test)]
mod tests;
