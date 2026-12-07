//! Simulated pool repair planning, startup, and terminal effects.

use std::collections::HashMap;

use nasone_core::backend::{JobKind, Txn, View, require_v3};
use nasone_core::canon::Basis;
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobPhase, JobRepair, Name, Pool, PoolStatus, Uid, Volume,
};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{Ctx, JobDraft, ensure_unclaimed};
use nasone_core::registry::{CapabilitySpec, Example, JOB_TAG, Risk, Stability, WriteCapability};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::job_commands::JobOutput;

pub(crate) const CAPABILITY: &str = "storage.pool.repair";

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct RepairPoolInput {
    /// Case-insensitive name of the degraded pool.
    name: Name,
    /// Disk ID of the unused replacement, such as disk4.
    #[schemars(length(min = 1))]
    disk: String,
}

pub(crate) struct RepairPool;

impl WriteCapability for RepairPool {
    type Input = RepairPoolInput;
    type Output = JobOutput;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: CAPABILITY,
        summary: "Start repair of a degraded storage pool",
        description: "Starts a simulated repair using an unused replacement disk. The replacement disk's existing contents are erased. Use job.settle to record the outcome.",
        risk: Risk::Destructive,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
            ErrorCode::Validation,
        ],
        examples: &[Example {
            title: "Preview repair of pool1 using disk4",
            args: r#"{"name":"pool1","disk":"disk4","dry_run":true}"#,
            note: "Inspect the plan before approving it. Keep the Job ID after startup.",
        }],
        positional: &["name"],
        tags: &["storage", JOB_TAG],
    };

    const STARTS_JOB: bool = true;

    const FACT_KEYS: &'static [&'static str] = &[
        "target.disks.id",
        "target.disks.raid_slot",
        "target.name",
        "target.raid",
        "target.size_bytes",
        "target.status",
        "dependents.disks.health",
        "dependents.disks.id",
        "dependents.disks.last_test",
        "dependents.disks.last_test.finished_at",
        "dependents.disks.last_test.kind",
        "dependents.disks.last_test.result",
        "dependents.disks.model",
        "dependents.disks.serial",
        "dependents.disks.size_bytes",
        "dependents.disks.slot",
        "dependents.disks.status",
        "dependents.failed.slot",
        "dependents.replacement.health",
        "dependents.replacement.id",
        "dependents.replacement.last_test",
        "dependents.replacement.last_test.finished_at",
        "dependents.replacement.last_test.kind",
        "dependents.replacement.last_test.result",
        "dependents.replacement.model",
        "dependents.replacement.serial",
        "dependents.replacement.size_bytes",
        "dependents.replacement.slot",
        "dependents.replacement.status",
        "dependents.shares",
        "dependents.shares.name",
        "dependents.shares.volume",
        "dependents.volumes",
        "dependents.volumes.name",
        "semantics.capacity_unchanged",
        "semantics.duration_secs",
        "semantics.outcomes",
        "semantics.wiped",
    ];

    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &RepairPoolInput,
    ) -> Result<Plan, NasError> {
        let repair = RepairStart::read(view, input)?;
        let target = ResourceRef::new("pool", repair.pool.name.as_str());
        let mut affected = vec![target.clone()];
        affected.extend(
            repair
                .members
                .iter()
                .chain([&repair.replacement])
                .map(|disk| ResourceRef::new("disk", &disk.id)),
        );
        affected.extend(
            repair
                .volumes
                .iter()
                .map(|volume| ResourceRef::new("volume", volume.name.as_str())),
        );
        Ok(Plan {
            steps: vec![PlanStep {
                action: "start".into(),
                target,
                description: format!(
                    "Start a simulated repair of RAID slot {} using disk {}. The replacement disk's existing contents will be erased.",
                    repair.slot, repair.replacement.id
                ),
            }],
            affected,
            data_loss: DataLoss::Certain,
            reversible: false,
            // The invoker seals the basis and derives all approval facts.
            fingerprint: String::new(),
        })
    }

    fn basis(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &RepairPoolInput,
    ) -> Result<Basis, NasError> {
        RepairStart::read(view, input)?.basis(view)
    }

    fn apply(
        &self,
        cx: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: RepairPoolInput,
    ) -> Result<JobOutput, NasError> {
        let repair = RepairStart::read(txn, &input)?;
        let duration_secs = txn.job_duration_secs(JobKind::PoolRepair)?;
        let record = JobRepair {
            pool: repair.pool.uid,
            slot: u32::try_from(repair.slot)
                .map_err(|_| NasError::state_corrupt("The RAID slot is out of range."))?,
            failed_disk: repair.failed.uid,
            replacement: repair.replacement.uid,
            pool_size_bytes: repair.pool.size_bytes,
            replacement_size_bytes: repair.replacement.size_bytes,
        };
        let mut pool = repair.pool.clone();
        let mut failed = repair.failed.clone();
        let mut replacement = repair.replacement.clone();
        let claims = repair.claims;
        pool.disks[repair.slot] = replacement.uid;
        pool.status = PoolStatus::Repairing;
        failed.pool = None;
        replacement.status = DiskStatus::Rebuilding;
        replacement.pool = Some(pool.uid);
        txn.update_disk(failed)?;
        txn.update_disk(replacement)?;
        txn.update_pool(pool)?;

        let job = JobDraft {
            capability: Self::SPEC.id,
            input: json!(input),
            target: record.pool,
            claims,
            duration_secs,
            repair: Some(record),
        }
        .start(cx, txn)?;
        Ok(JobOutput { job })
    }
}

struct RepairStart<'a> {
    pool: &'a Pool,
    members: Vec<&'a Disk>,
    volumes: Vec<&'a Volume>,
    claims: Vec<Uid>,
    slot: usize,
    failed: &'a Disk,
    replacement: &'a Disk,
}

impl<'a> RepairStart<'a> {
    fn read(view: &'a dyn View, input: &RepairPoolInput) -> Result<Self, NasError> {
        require_v3(view.schema_version())?;
        let pool = view.pool(input.name.as_str())?.ok_or_else(|| {
            NasError::not_found(format!("Pool {:?} does not exist.", input.name.as_str()))
                .with_detail("pool", input.name.as_str())
        })?;
        if input.disk.trim().is_empty() {
            return Err(NasError::validation(
                "Specify a replacement disk identifier.",
            ));
        }
        let replacement = view.disk(&input.disk)?.ok_or_else(|| {
            NasError::not_found(format!("Disk {:?} does not exist.", input.disk))
                .with_detail("disk", input.disk.as_str())
        })?;

        let mut volumes: Vec<_> = view
            .volumes()?
            .iter()
            .filter(|volume| volume.pool == pool.uid)
            .collect();
        volumes.sort_unstable_by_key(|volume| volume.uid);
        let mut claims: Vec<_> = pool
            .disks
            .iter()
            .copied()
            .chain([pool.uid, replacement.uid])
            .chain(volumes.iter().map(|volume| volume.uid))
            .collect();
        claims.sort_unstable();
        ensure_unclaimed(view, &claims)?;

        if pool.status != PoolStatus::Degraded {
            return Err(NasError::precondition(format!(
                "Pool {} must be degraded to start a repair.",
                pool.name
            ))
            .with_reason(reason::POOL_NOT_DEGRADED)
            .with_detail("pool", pool.name.as_str()));
        }
        if replacement.status != DiskStatus::Unused {
            return Err(NasError::precondition(format!(
                "Replacement disk {} must be unused.",
                replacement.id
            ))
            .with_reason(reason::DISK_NOT_UNUSED)
            .with_detail("disk", replacement.id.as_str()));
        }
        if replacement.health == DiskHealth::Failing {
            return Err(NasError::precondition(format!(
                "Replacement disk {} has failing health.",
                replacement.id
            ))
            .with_reason(reason::DISK_UNHEALTHY)
            .with_detail("disk", replacement.id.as_str()));
        }

        let members: Vec<_> = pool
            .disks
            .iter()
            .map(|&uid| disk_by_uid(view, uid))
            .collect::<Result<_, _>>()?;
        let (slot, &failed) = members
            .iter()
            .enumerate()
            .find(|(_, disk)| disk.status == DiskStatus::Failed)
            .ok_or_else(|| {
                NasError::state_corrupt(format!(
                    "Degraded pool {} has no failed member.",
                    pool.name
                ))
            })?;
        let min_size_bytes = members
            .iter()
            .map(|disk| disk.size_bytes)
            .fold(failed.size_bytes, u64::min);
        if replacement.size_bytes < min_size_bytes {
            return Err(NasError::precondition(format!(
                "Replacement disk {} must be at least {min_size_bytes} bytes.",
                replacement.id
            ))
            .with_reason(reason::DISK_TOO_SMALL)
            .with_detail("disk", replacement.id.as_str())
            .with_detail("size_bytes", replacement.size_bytes)
            .with_detail("min_size_bytes", min_size_bytes));
        }
        Ok(Self {
            pool,
            members,
            volumes,
            claims,
            slot,
            failed,
            replacement,
        })
    }

    fn basis(&self, view: &dyn View) -> Result<Basis, NasError> {
        let member_slots: Vec<_> = self
            .members
            .iter()
            .enumerate()
            .map(|(slot, disk)| json!({"uid": disk.uid, "id": disk.id, "raid_slot": slot}))
            .collect();
        let member_disks: Vec<_> = self.members.iter().map(|disk| disk_basis(disk)).collect();
        let volumes: Vec<_> = self
            .volumes
            .iter()
            .map(|volume| json!({"uid": volume.uid, "name": volume.name}))
            .collect();
        let volume_names: HashMap<_, _> = self
            .volumes
            .iter()
            .map(|volume| (volume.name.comparison_key(), &volume.name))
            .collect();
        let mut shares: Vec<_> = view
            .shares_v2()?
            .iter()
            .filter_map(|share| {
                volume_names
                    .get(&share.volume.to_ascii_lowercase())
                    .map(|volume| (share, volume))
            })
            .collect();
        shares.sort_unstable_by_key(|(share, _)| share.uid);
        let shares: Vec<_> = shares
            .into_iter()
            .map(|(share, volume)| json!({"uid": share.uid, "name": share.name, "volume": volume}))
            .collect();
        let duration_secs = view.job_duration_secs(JobKind::PoolRepair)?;

        Ok(Basis {
            target: json!({
                "uid": self.pool.uid,
                "name": self.pool.name,
                "raid": self.pool.raid,
                "status": self.pool.status,
                "size_bytes": self.pool.size_bytes,
                "disks": member_slots,
            }),
            dependents: Map::from_iter([
                ("disks".into(), json!(member_disks)),
                (
                    "failed".into(),
                    json!({"uid": self.failed.uid, "slot": self.slot}),
                ),
                ("replacement".into(), disk_basis(self.replacement)),
                ("volumes".into(), json!(volumes)),
                ("shares".into(), json!(shares)),
            ]),
            semantics: json!({
                "wiped": [self.replacement.id],
                "duration_secs": duration_secs,
                "outcomes": [
                    "If the repair succeeds, the replacement joins the pool in the original RAID slot.",
                    "If the repair fails, the failed disk returns to its original RAID slot and the replacement becomes unused.",
                    "If cancelled, the repair restores the failed disk to its original RAID slot and the replacement becomes unused."
                ],
                "capacity_unchanged": true,
            }),
        })
    }
}

fn disk_basis(disk: &Disk) -> Value {
    let last_test = disk.last_test.map_or_else(|| json!({}), |test| json!(test));
    json!({
        "uid": disk.uid,
        "id": disk.id,
        "slot": disk.slot,
        "model": disk.model,
        "serial": disk.serial,
        "size_bytes": disk.size_bytes,
        "status": disk.status,
        "health": disk.health,
        "last_test": last_test,
    })
}

fn disk_by_uid(view: &dyn View, uid: Uid) -> Result<&Disk, NasError> {
    view.disk_by_uid(uid)?
        .ok_or_else(|| NasError::state_corrupt(format!("Disk UID {uid} is missing.")))
}

/// The membership staged by repair startup, identified by the persisted Job
/// record. Terminal changes use these exact disks and RAID slot.
pub(crate) struct RunningRepair {
    pool: Pool,
    failed: Disk,
    replacement: Disk,
    slot: usize,
}

impl RunningRepair {
    pub(crate) fn read(view: &dyn View, job: &Job) -> Result<Self, NasError> {
        let invalid = || {
            NasError::state_corrupt(format!(
                "Job {} has inconsistent pool repair metadata.",
                job.id
            ))
        };
        let repair = job.repair.ok_or_else(invalid)?;
        let pool = view.pool_by_uid(repair.pool)?.ok_or_else(invalid)?;
        let failed = disk_by_uid(view, repair.failed_disk)?;
        let replacement = disk_by_uid(view, repair.replacement)?;
        let slot = usize::try_from(repair.slot).map_err(|_| invalid())?;
        if repair.pool != job.target
            || pool.status != PoolStatus::Repairing
            || pool.size_bytes != repair.pool_size_bytes
            || pool.disks.get(slot) != Some(&replacement.uid)
            || failed.status != DiskStatus::Failed
            || failed.pool.is_some()
            || replacement.status != DiskStatus::Rebuilding
            || replacement.pool != Some(pool.uid)
            || replacement.size_bytes != repair.replacement_size_bytes
        {
            return Err(invalid());
        }
        Ok(Self {
            pool: pool.clone(),
            failed: failed.clone(),
            replacement: replacement.clone(),
            slot,
        })
    }

    pub(crate) fn plan_effect(&self, cancelling: bool) -> (PlanStep, Vec<ResourceRef>) {
        let pool_ref = ResourceRef::new("pool", self.pool.name.as_str());
        let description = if cancelling {
            "Restore the failed disk to its original RAID slot and release the replacement as unused."
        } else {
            "On success, keep the replacement in the original RAID slot and derive the pool status from its members. On failure, restore the failed disk and release the replacement as unused."
        };
        (
            PlanStep {
                action: "finish_repair".into(),
                target: pool_ref.clone(),
                description: description.into(),
            },
            vec![
                pool_ref,
                ResourceRef::new("disk", &self.failed.id),
                ResourceRef::new("disk", &self.replacement.id),
            ],
        )
    }

    pub(crate) fn apply(mut self, txn: &mut dyn Txn, phase: JobPhase) -> Result<(), NasError> {
        match phase {
            JobPhase::Succeeded => {
                let statuses = self
                    .pool
                    .disks
                    .iter()
                    .map(|&uid| {
                        if uid == self.replacement.uid {
                            Ok(DiskStatus::InPool)
                        } else {
                            Ok(disk_by_uid(txn, uid)?.status)
                        }
                    })
                    .collect::<Result<Vec<_>, NasError>>()?;
                self.pool.status = self
                    .pool
                    .raid
                    .status(&statuses, false)
                    .map_err(|error| error.into_state_error())?;
                self.replacement.status = DiskStatus::InPool;
            }
            JobPhase::Failed | JobPhase::Cancelled => {
                self.pool.disks[self.slot] = self.failed.uid;
                self.pool.status = PoolStatus::Degraded;
                self.failed.pool = Some(self.pool.uid);
                self.replacement.pool = None;
                self.replacement.status = DiskStatus::Unused;
                txn.update_disk(self.failed)?;
            }
            JobPhase::Running => {
                return Err(NasError::internal(
                    "Finishing a repair requires a terminal phase.",
                ));
            }
        }
        txn.update_disk(self.replacement)?;
        txn.update_pool(self.pool)
    }
}
