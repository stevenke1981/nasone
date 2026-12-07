//! Synchronous storage mutations and their locked validation.

mod pool;

#[cfg(test)]
mod tests;

use nasone_core::backend::{Txn, View, require_v3};
use nasone_core::canon::{self, Basis};
use nasone_core::domain::{
    MAX_STORAGE_BYTES, Name, Pool, PoolStatus, Uid, Volume, VolumeFs, names_equal,
};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{Ctx, ensure_unclaimed};
use nasone_core::registry::{
    CapabilitySpec, Example, Registry, RegistryError, Risk, Stability, WriteCapability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub(crate) fn register(registry: &mut Registry) -> Result<(), RegistryError> {
    pool::register(registry)?;
    registry.register_write(CreateVolume)?;
    registry.register_write(DeleteVolume)
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ByName {
    /// Case-insensitive storage resource name.
    name: Name,
}

#[derive(Debug, Serialize, JsonSchema)]
struct DeletedStorageResource {
    uid: Uid,
    name: Name,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateVolumeInput {
    name: Name,
    /// Name of the pool whose capacity the volume will reserve.
    pool: Name,
    /// Capacity in bytes, from 1 through 2^53-1.
    #[schemars(range(min = 1, max = MAX_STORAGE_BYTES))]
    size_bytes: u64,
    #[serde(default)]
    fs: VolumeFs,
}

#[derive(Debug, Serialize, JsonSchema)]
struct CreatedVolume {
    volume: Volume,
}

struct CreateVolume;

impl WriteCapability for CreateVolume {
    type Input = CreateVolumeInput;
    type Output = CreatedVolume;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.volume.create",
        summary: "Create a volume on a storage pool",
        description: "Reserves capacity on an available pool and creates an empty volume. The filesystem defaults to btrfs.",
        risk: Risk::Write,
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
            title: "Preview a 1 GiB volume on pool1",
            args: r#"{"name":"archive","pool":"pool1","size_bytes":1073741824,"dry_run":true}"#,
            note: "The pool must have at least 1 GiB of unallocated capacity.",
        }],
        positional: &["name"],
        tags: &["storage"],
    };

    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &CreateVolumeInput,
    ) -> Result<Plan, NasError> {
        let pool = volume_creation_pool(view, input)?;
        let volume_ref = ResourceRef::new("volume", input.name.as_str());
        let pool_ref = ResourceRef::new("pool", pool.name.as_str());
        let fingerprint = canon::fingerprint(
            Self::SPEC.id,
            &json!({"name": input.name, "size_bytes": input.size_bytes, "fs": input.fs}),
            &json!({"pool": {"uid": pool.uid, "name": pool.name}}),
        )
        .map_err(|err| {
            NasError::internal(format!("Could not fingerprint the volume plan: {err}"))
        })?;
        Ok(Plan {
            steps: vec![PlanStep {
                action: "create".into(),
                target: volume_ref.clone(),
                description: format!(
                    "Create volume `{}` and reserve {} bytes on pool `{}`.",
                    input.name, input.size_bytes, pool.name
                ),
            }],
            affected: vec![volume_ref, pool_ref],
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint,
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: CreateVolumeInput,
    ) -> Result<CreatedVolume, NasError> {
        let pool = volume_creation_pool(txn, &input)?.uid;
        let volume = Volume {
            uid: txn.allocate_uid()?,
            name: input.name,
            pool,
            fs: input.fs,
            size_bytes: input.size_bytes,
            used_bytes: 0,
        };
        txn.create_volume(volume.clone())?;
        Ok(CreatedVolume { volume })
    }
}

fn volume_creation_pool<'a>(
    view: &'a dyn View,
    input: &CreateVolumeInput,
) -> Result<&'a Pool, NasError> {
    require_v3(view.schema_version())?;
    if !(1..=MAX_STORAGE_BYTES).contains(&input.size_bytes) {
        return Err(NasError::validation(format!(
            "Volume size must be between 1 and {MAX_STORAGE_BYTES} bytes."
        )));
    }
    let pool = find_pool(view, &input.pool)?;
    ensure_unclaimed(view, &[pool.uid])?;
    if view.volume(input.name.as_str())?.is_some() {
        return Err(NasError::already_exists(format!(
            "Volume `{}` already exists.",
            input.name
        )));
    }
    match pool.status {
        PoolStatus::Healthy | PoolStatus::Degraded => {}
        PoolStatus::Failed => {
            return Err(
                NasError::precondition(format!("Pool `{}` has failed.", pool.name))
                    .with_reason(reason::POOL_FAILED)
                    .with_detail("pool", pool.name.as_str()),
            );
        }
        PoolStatus::Repairing => {
            return Err(NasError::state_corrupt(format!(
                "Pool `{}` is repairing without a running Job claiming it.",
                pool.name
            )));
        }
    }
    let allocated_bytes = view
        .volumes()?
        .iter()
        .filter(|volume| volume.pool == pool.uid)
        .try_fold(0_u64, |total, volume| {
            total
                .checked_add(volume.size_bytes)
                .filter(|&bytes| bytes <= pool.size_bytes)
                .ok_or_else(|| {
                    NasError::state_corrupt(format!(
                        "Volume allocations exceed the committed capacity of pool `{}`.",
                        pool.name
                    ))
                })
        })?;
    let available_bytes = pool.size_bytes - allocated_bytes;
    if input.size_bytes > available_bytes {
        return Err(NasError::precondition(format!(
            "Pool `{}` has {available_bytes} unallocated bytes, but the volume requires {} bytes.",
            pool.name, input.size_bytes
        ))
        .with_reason(reason::INSUFFICIENT_CAPACITY)
        .with_detail("pool", pool.name.as_str())
        .with_detail("available_bytes", available_bytes)
        .with_detail("requested_bytes", input.size_bytes));
    }
    Ok(pool)
}

struct DeleteVolume;

impl WriteCapability for DeleteVolume {
    type Input = ByName;
    type Output = DeletedStorageResource;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.volume.delete",
        summary: "Delete a volume",
        description: "Permanently removes an unreferenced volume and releases its allocation to the parent pool.",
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
            title: "Preview deletion of the archive volume",
            args: r#"{"name":"archive","dry_run":true}"#,
            note: "The volume must have no shares. Deletion discards its data.",
        }],
        positional: &["name"],
        tags: &["storage"],
    };

    const FACT_KEYS: &'static [&'static str] = &[
        "target.name",
        "target.fs",
        "target.size_bytes",
        "target.used_bytes",
        "dependents.pool.name",
        "dependents.shares",
        "semantics.data_loss",
    ];

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &ByName) -> Result<Plan, NasError> {
        let (volume, pool) = volume_deletion_target(view, &input.name)?;
        let target = ResourceRef::new("volume", volume.name.as_str());
        Ok(Plan {
            steps: vec![PlanStep {
                action: "delete".into(),
                target: target.clone(),
                description: format!(
                    "Delete volume `{}`, discarding all of its data.",
                    volume.name
                ),
            }],
            affected: vec![target, ResourceRef::new("pool", pool.name.as_str())],
            data_loss: DataLoss::Certain,
            reversible: false,
            fingerprint: String::new(),
        })
    }

    fn basis(&self, _: &Ctx<'_>, view: &dyn View, input: &ByName) -> Result<Basis, NasError> {
        let (volume, pool) = volume_deletion_target(view, &input.name)?;
        Ok(Basis {
            target: json!({
                "uid": volume.uid,
                "name": volume.name,
                "fs": volume.fs,
                "size_bytes": volume.size_bytes,
                "used_bytes": volume.used_bytes,
            }),
            dependents: Map::from_iter([
                ("pool".into(), json!({"uid": pool.uid, "name": pool.name})),
                ("shares".into(), json!([])),
            ]),
            semantics: json!({"data_loss": DataLoss::Certain}),
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: ByName,
    ) -> Result<DeletedStorageResource, NasError> {
        let (volume, _) = volume_deletion_target(txn, &input.name)?;
        let deleted = DeletedStorageResource {
            uid: volume.uid,
            name: volume.name.clone(),
        };
        txn.delete_volume(deleted.uid)?;
        Ok(deleted)
    }
}

fn volume_deletion_target<'a>(
    view: &'a dyn View,
    name: &Name,
) -> Result<(&'a Volume, &'a Pool), NasError> {
    require_v3(view.schema_version())?;
    let volume = view.volume(name.as_str())?.ok_or_else(|| {
        NasError::not_found(format!("Volume `{name}` does not exist."))
            .with_detail("volume", name.as_str())
    })?;
    let pool = view.pool_by_uid(volume.pool)?.ok_or_else(|| {
        NasError::state_corrupt(format!(
            "Volume `{}` references missing pool UID {}.",
            volume.name, volume.pool
        ))
    })?;
    ensure_unclaimed(view, &[volume.uid, pool.uid])?;
    if view
        .shares_v2()?
        .iter()
        .any(|share| names_equal(&share.volume, volume.name.as_str()))
    {
        return Err(NasError::precondition(format!(
            "Volume `{}` still contains shares.",
            volume.name
        ))
        .with_reason(reason::VOLUME_IN_USE)
        .with_detail("volume", volume.name.as_str()));
    }
    Ok((volume, pool))
}

fn find_pool<'a>(view: &'a dyn View, name: &Name) -> Result<&'a Pool, NasError> {
    view.pool(name.as_str())?.ok_or_else(|| {
        NasError::not_found(format!("Pool `{name}` does not exist."))
            .with_detail("pool", name.as_str())
    })
}

/// Physical disk details required by the storage approval basis in ADR-003 §7.1.
pub(crate) fn disk_basis(disk: &nasone_core::domain::Disk) -> Value {
    json!({
        "uid": disk.uid,
        "id": disk.id,
        "slot": disk.slot,
        "model": disk.model,
        "serial": disk.serial,
        "size_bytes": disk.size_bytes,
        "status": disk.status,
        "health": disk.health,
        "last_test": disk.last_test.map_or_else(|| json!({}), |test| json!(test)),
    })
}
