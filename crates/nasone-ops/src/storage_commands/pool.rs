use std::collections::BTreeSet;

use nasone_core::backend::{Txn, View, require_v3};
use nasone_core::canon::Basis;
use nasone_core::domain::{Disk, DiskHealth, DiskStatus, Name, Pool, PoolStatus, Raid, RaidError};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{Ctx, ensure_unclaimed};
use nasone_core::registry::{
    CapabilitySpec, Example, Registry, RegistryError, Risk, Stability, WriteCapability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use super::{ByName, DeletedStorageResource, disk_basis, find_pool};

pub(super) fn register(registry: &mut Registry) -> Result<(), RegistryError> {
    registry.register_write(CreatePool)?;
    registry.register_write(DeletePool)
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreatePoolInput {
    name: Name,
    raid: Raid,
    /// Distinct backend disk IDs, in RAID slot order.
    #[schemars(extend("uniqueItems" = true))]
    disks: Vec<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
struct CreatedPool {
    pool: Pool,
}

struct CreatePool;

impl WriteCapability for CreatePool {
    type Input = CreatePoolInput;
    type Output = CreatedPool;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.pool.create",
        summary: "Create a RAID storage pool",
        description: "Creates a storage pool from unused disks in the supplied RAID slot order. Approval covers erasing the selected disks.",
        risk: Risk::Destructive,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::Validation,
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::AlreadyExists,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
        ],
        examples: &[Example {
            title: "Preview a basic pool on disk4",
            args: r#"{"name":"archive","raid":"basic","disks":["disk4"],"dry_run":true}"#,
            note: "Disk4 must be unused. Review the approval summary before proceeding.",
        }],
        positional: &["name"],
        tags: &["storage"],
    };

    const FACT_KEYS: &'static [&'static str] = &[
        "target.name",
        "target.name_key",
        "target.raid",
        "target.disks.id",
        "target.disks.raid_slot",
        "dependents.disks.id",
        "dependents.disks.slot",
        "dependents.disks.model",
        "dependents.disks.serial",
        "dependents.disks.size_bytes",
        "dependents.disks.status",
        "dependents.disks.health",
        "dependents.disks.last_test",
        "dependents.disks.last_test.kind",
        "dependents.disks.last_test.result",
        "dependents.disks.last_test.finished_at",
        "semantics.usable_bytes",
        "semantics.tolerable_failed_disks",
        "semantics.tolerable_failed_disks_per_mirror",
        "semantics.mirror_pairs.first",
        "semantics.mirror_pairs.second",
        "semantics.wiped",
    ];

    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &CreatePoolInput,
    ) -> Result<Plan, NasError> {
        let (disks, size_bytes) = pool_creation_disks(view, input)?;
        let pool_ref = ResourceRef::new("pool", input.name.as_str());
        let mut steps = vec![PlanStep {
            action: "create".into(),
            target: pool_ref.clone(),
            description: format!(
                "Create pool `{}` with {size_bytes} usable bytes.",
                input.name
            ),
        }];
        let mut affected = vec![pool_ref];
        for (raid_slot, disk) in disks.iter().enumerate() {
            let target = ResourceRef::new("disk", &disk.id);
            steps.push(PlanStep {
                action: "erase".into(),
                target: target.clone(),
                description: format!(
                    "Erase disk `{}` and assign it to RAID slot {raid_slot}.",
                    disk.id
                ),
            });
            affected.push(target);
        }
        Ok(Plan {
            steps,
            affected,
            data_loss: DataLoss::Certain,
            reversible: false,
            fingerprint: String::new(),
        })
    }

    fn basis(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &CreatePoolInput,
    ) -> Result<Basis, NasError> {
        let (disks, size_bytes) = pool_creation_disks(view, input)?;
        let mut semantics = Map::from_iter([
            ("usable_bytes".into(), json!(size_bytes)),
            ("wiped".into(), disk_ids(&disks)),
        ]);
        let tolerable_failures = match input.raid {
            Raid::Basic => Some(0),
            Raid::Raid1 => Some(disks.len() - 1),
            Raid::Raid5 => Some(1),
            Raid::Raid6 => Some(2),
            Raid::Raid10 => {
                let pairs: Vec<_> = disks
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|[first, second]| json!({"first": first.id, "second": second.id}))
                    .collect();
                semantics.insert("mirror_pairs".into(), json!(pairs));
                semantics.insert("tolerable_failed_disks_per_mirror".into(), json!(1));
                None
            }
        };
        if let Some(count) = tolerable_failures {
            semantics.insert("tolerable_failed_disks".into(), json!(count));
        }
        Ok(Basis {
            target: json!({
                "name": input.name,
                "name_key": input.name.comparison_key(),
                "raid": input.raid,
                "disks": raid_slots(&disks),
            }),
            dependents: Map::from_iter([("disks".into(), disk_details(&disks))]),
            semantics: Value::Object(semantics),
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: CreatePoolInput,
    ) -> Result<CreatedPool, NasError> {
        let (disks, size_bytes) = pool_creation_disks(txn, &input)?;
        let disks: Vec<Disk> = disks.into_iter().cloned().collect();
        let pool = Pool {
            uid: txn.allocate_uid()?,
            name: input.name,
            raid: input.raid,
            disks: disks.iter().map(|disk| disk.uid).collect(),
            status: PoolStatus::Healthy,
            size_bytes,
        };
        for mut disk in disks {
            disk.status = DiskStatus::InPool;
            disk.pool = Some(pool.uid);
            txn.update_disk(disk)?;
        }
        txn.create_pool(pool.clone())?;
        Ok(CreatedPool { pool })
    }
}

fn pool_creation_disks<'a>(
    view: &'a dyn View,
    input: &CreatePoolInput,
) -> Result<(Vec<&'a Disk>, u64), NasError> {
    require_v3(view.schema_version())?;
    let mut ids = BTreeSet::new();
    for id in &input.disks {
        if !ids.insert(id.as_str()) {
            return Err(
                NasError::validation(format!("Disk `{id}` occurs more than once."))
                    .with_detail("disk", id.as_str()),
            );
        }
    }
    let disks: Vec<_> = input
        .disks
        .iter()
        .map(|id| {
            view.disk(id)?.ok_or_else(|| {
                NasError::not_found(format!("Disk `{id}` does not exist."))
                    .with_detail("disk", id.as_str())
            })
        })
        .collect::<Result<_, _>>()?;
    ensure_unclaimed(view, &disks.iter().map(|disk| disk.uid).collect::<Vec<_>>())?;
    if view.pool(input.name.as_str())?.is_some() {
        return Err(NasError::already_exists(format!(
            "Pool `{}` already exists.",
            input.name
        )));
    }
    for disk in &disks {
        if disk.status != DiskStatus::Unused {
            return Err(
                NasError::precondition(format!("Disk `{}` is not unused.", disk.id))
                    .with_reason(reason::DISK_NOT_UNUSED)
                    .with_detail("disk", disk.id.as_str()),
            );
        }
        if disk.health == DiskHealth::Failing {
            return Err(NasError::precondition(format!(
                "Disk `{}` is failing its SMART health check.",
                disk.id
            ))
            .with_reason(reason::DISK_UNHEALTHY)
            .with_detail("disk", disk.id.as_str()));
        }
    }
    let sizes: Vec<_> = disks.iter().map(|disk| disk.size_bytes).collect();
    let size_bytes = input.raid.capacity(&sizes).map_err(|err| match err {
        RaidError::DiskCapacity { .. } => err.into_state_error(),
        _ => err.into_input_error(),
    })?;
    Ok((disks, size_bytes))
}

struct DeletePool;

const POOL_DELETE_EFFECT: &str = "There are no volumes on this pool, so there is no volume data loss. Deletion permanently removes the RAID configuration and releases the member disks.";

impl WriteCapability for DeletePool {
    type Input = ByName;
    type Output = DeletedStorageResource;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.pool.delete",
        summary: "Delete a storage pool",
        description: POOL_DELETE_EFFECT,
        risk: Risk::Destructive,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::NotFound,
            ErrorCode::Conflict,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
        ],
        examples: &[Example {
            title: "Preview deletion of the archive pool",
            args: r#"{"name":"archive","dry_run":true}"#,
            note: "Remove the pool's volumes before requesting deletion.",
        }],
        positional: &["name"],
        tags: &["storage"],
    };

    const FACT_KEYS: &'static [&'static str] = &[
        "target.name",
        "target.raid",
        "target.status",
        "target.size_bytes",
        "target.disks.id",
        "target.disks.raid_slot",
        "dependents.disks.id",
        "dependents.disks.slot",
        "dependents.disks.model",
        "dependents.disks.serial",
        "dependents.disks.size_bytes",
        "dependents.disks.status",
        "dependents.disks.health",
        "dependents.disks.last_test",
        "dependents.disks.last_test.kind",
        "dependents.disks.last_test.result",
        "dependents.disks.last_test.finished_at",
        "dependents.volumes",
        "semantics.released",
        "semantics.data_loss",
        "semantics.explanation",
    ];

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &ByName) -> Result<Plan, NasError> {
        let (pool, disks) = pool_deletion_target(view, &input.name)?;
        let pool_ref = ResourceRef::new("pool", pool.name.as_str());
        let mut steps = vec![PlanStep {
            action: "delete".into(),
            target: pool_ref.clone(),
            description: format!("Delete pool `{}`. {POOL_DELETE_EFFECT}", pool.name),
        }];
        let mut affected = vec![pool_ref];
        for disk in disks {
            let target = ResourceRef::new("disk", &disk.id);
            steps.push(PlanStep {
                action: "release".into(),
                target: target.clone(),
                description: format!("Release disk `{}` from the pool.", disk.id),
            });
            affected.push(target);
        }
        Ok(Plan {
            steps,
            affected,
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint: String::new(),
        })
    }

    fn basis(&self, _: &Ctx<'_>, view: &dyn View, input: &ByName) -> Result<Basis, NasError> {
        let (pool, disks) = pool_deletion_target(view, &input.name)?;
        Ok(Basis {
            target: json!({
                "uid": pool.uid,
                "name": pool.name,
                "raid": pool.raid,
                "status": pool.status,
                "size_bytes": pool.size_bytes,
                "disks": raid_slots(&disks),
            }),
            dependents: Map::from_iter([
                ("disks".into(), disk_details(&disks)),
                ("volumes".into(), json!([])),
            ]),
            semantics: json!({
                "released": disk_ids(&disks),
                "data_loss": DataLoss::None,
                "explanation": POOL_DELETE_EFFECT,
            }),
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: ByName,
    ) -> Result<DeletedStorageResource, NasError> {
        let (pool, disks) = pool_deletion_target(txn, &input.name)?;
        let deleted = DeletedStorageResource {
            uid: pool.uid,
            name: pool.name.clone(),
        };
        let disks: Vec<Disk> = disks.into_iter().cloned().collect();
        for mut disk in disks {
            disk.status = DiskStatus::Unused;
            disk.pool = None;
            txn.update_disk(disk)?;
        }
        txn.delete_pool(deleted.uid)?;
        Ok(deleted)
    }
}

fn pool_deletion_target<'a>(
    view: &'a dyn View,
    name: &Name,
) -> Result<(&'a Pool, Vec<&'a Disk>), NasError> {
    require_v3(view.schema_version())?;
    let pool = find_pool(view, name)?;
    let claims: Vec<_> = std::iter::once(pool.uid)
        .chain(pool.disks.iter().copied())
        .collect();
    ensure_unclaimed(view, &claims)?;
    if view.volumes()?.iter().any(|volume| volume.pool == pool.uid) {
        return Err(NasError::precondition(format!(
            "Pool `{}` still contains volumes.",
            pool.name
        ))
        .with_reason(reason::POOL_IN_USE)
        .with_detail("pool", pool.name.as_str()));
    }
    let disks = pool
        .disks
        .iter()
        .map(|&uid| {
            view.disk_by_uid(uid)?.ok_or_else(|| {
                NasError::state_corrupt(format!(
                    "Pool `{}` references missing disk UID {uid}.",
                    pool.name
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    Ok((pool, disks))
}

fn raid_slots(disks: &[&Disk]) -> Value {
    Value::Array(
        disks
            .iter()
            .enumerate()
            .map(
                |(raid_slot, disk)| json!({"uid": disk.uid, "id": disk.id, "raid_slot": raid_slot}),
            )
            .collect(),
    )
}

fn disk_details(disks: &[&Disk]) -> Value {
    Value::Array(disks.iter().map(|disk| disk_basis(disk)).collect())
}

fn disk_ids(disks: &[&Disk]) -> Value {
    Value::Array(disks.iter().map(|disk| json!(disk.id)).collect())
}
