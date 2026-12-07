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

// C3-06 is exercised in a private registry until the M3-2 integration.
#[cfg(test)]
#[path = "pool_repair.rs"]
mod pool_repair;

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
pub(crate) struct JobOutput {
    pub(crate) job: Job,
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

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &JobInput) -> Result<Plan, NasError> {
        Transition::Settle.plan(view, input.id)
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

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &JobInput) -> Result<Plan, NasError> {
        Transition::Cancel.plan(view, input.id)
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

impl Transition {
    fn plan(self, view: &dyn View, id: Uid) -> Result<Plan, NasError> {
        let job = transition_job(view, id)?;
        let capability = match self {
            Self::Settle => SettleJob::SPEC.id,
            Self::Cancel => CancelJob::SPEC.id,
        };
        let fingerprint = fingerprint(
            capability,
            &json!({"id": id.to_string(), "phase": job.phase}),
        )?;
        // The invoker also calls plan for dry-runs of admissible terminal Jobs.
        if job.phase.is_terminal() {
            return Ok(Plan {
                steps: Vec::new(),
                affected: Vec::new(),
                data_loss: DataLoss::None,
                reversible: true,
                fingerprint,
            });
        }
        let job_ref = ResourceRef::new("job", id.to_string());
        let (effect, mut affected, job_effect) = match job.capability.as_str() {
            #[cfg(test)]
            pool_repair::CAPABILITY => {
                let repair = pool_repair::RunningRepair::read(view, job)?;
                let (effect, affected) = repair.plan_effect(matches!(self, Self::Cancel));
                let job_effect = match self {
                    Self::Settle => {
                        "Record the Job as succeeded or failed according to the result and release the repair claims."
                    }
                    Self::Cancel => "Record the Job as cancelled and release the repair claims.",
                };
                (effect, affected, job_effect)
            }
            _ => {
                let (disk, _) = smart_job_details(view, job)?;
                let disk_ref = ResourceRef::new("disk", &disk.id);
                let (test_effect, job_effect) = match self {
                    Self::Settle => (
                        "Record the SMART result as passed or failed. On failure, set disk health to failing.",
                        "Record the Job as succeeded or failed according to the result and release the disk claim.",
                    ),
                    Self::Cancel => (
                        "Record the SMART result as aborted.",
                        "Record the Job as cancelled and release the disk claim.",
                    ),
                };
                (
                    PlanStep {
                        action: "record_test".into(),
                        target: disk_ref.clone(),
                        description: test_effect.into(),
                    },
                    vec![disk_ref],
                    job_effect,
                )
            }
        };
        let job_action = match self {
            Self::Settle => "settle",
            Self::Cancel => "cancel",
        };
        affected.push(job_ref.clone());
        Ok(Plan {
            steps: vec![
                effect,
                PlanStep {
                    action: job_action.into(),
                    target: job_ref,
                    description: job_effect.into(),
                },
            ],
            affected,
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint,
        })
    }

    fn apply(self, cx: &Ctx<'_>, txn: &mut dyn Txn, id: Uid) -> Result<JobOutput, NasError> {
        // The invoker admits only an authorized first terminal transition.
        let job = transition_job(txn, id)?;
        let at = EffectiveTime::read(cx.clock, txn)?.now_eff;
        let (phase, error) = match job.capability.as_str() {
            #[cfg(test)]
            pool_repair::CAPABILITY => {
                let repair = pool_repair::RunningRepair::read(txn, job)?;
                let (phase, error) = self.outcome(txn, id)?;
                repair.apply(txn, phase)?;
                (phase, error)
            }
            _ => {
                let (disk, kind) = smart_job_details(txn, job)?;
                let mut disk = disk.clone();
                let (phase, error) = self.outcome(txn, id)?;
                let result = match phase {
                    JobPhase::Succeeded => SmartTestResult::Passed,
                    JobPhase::Failed => {
                        disk.health = DiskHealth::Failing;
                        SmartTestResult::Failed
                    }
                    JobPhase::Cancelled => SmartTestResult::Aborted,
                    JobPhase::Running => {
                        return Err(NasError::internal(
                            "Finishing a SMART test requires a terminal phase.",
                        ));
                    }
                };
                disk.last_test = Some(SmartTest {
                    kind,
                    result,
                    finished_at: at,
                });
                txn.update_disk(disk)?;
                (phase, error)
            }
        };
        let job = txn.finish_job(id, phase, at, error)?;
        Ok(JobOutput { job })
    }

    fn outcome(self, txn: &mut dyn Txn, id: Uid) -> Result<(JobPhase, Option<NasError>), NasError> {
        Ok(match self {
            Self::Settle => match txn.job_settlement(id)? {
                JobSettlement::Succeeded => (JobPhase::Succeeded, None),
                JobSettlement::Failed(error) => (JobPhase::Failed, Some(error)),
            },
            Self::Cancel => (JobPhase::Cancelled, None),
        })
    }
}

fn transition_job(view: &dyn View, id: Uid) -> Result<&Job, NasError> {
    view.job(id)?.ok_or_else(|| {
        NasError::internal(format!("Job {id} vanished from the locked snapshot."))
            .with_detail("job_id", id)
    })
}

fn smart_job_details<'a>(
    view: &'a dyn View,
    job: &Job,
) -> Result<(&'a Disk, SmartTestKind), NasError> {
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

fn fingerprint(capability: &str, target: &Value) -> Result<String, NasError> {
    canon::fingerprint(capability, target, &Value::Null)
        .map_err(|err| NasError::internal(format!("Could not fingerprint the Job plan: {err}")))
}

#[cfg(test)]
mod tests;
