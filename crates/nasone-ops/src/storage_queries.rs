//! Read-only v3 storage and Job projections.

#[cfg(test)]
mod tests;

use std::cmp::Reverse;

use nasone_core::backend::{View, require_v3};
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobObservation, Name, Pool, SmartAttributes, SmartTest, Uid,
    Volume, VolumeStatus, names_equal,
};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{Ctx, EffectiveTime};
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ReadCapability, Registry, RegistryError, Risk, Stability,
    validate_capability_id,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub(crate) fn register(registry: &mut Registry) -> Result<(), RegistryError> {
    registry.register_read(ListDisks)?;
    registry.register_read(GetDisk)?;
    registry.register_read(GetSmart)?;
    registry.register_read(ListPools)?;
    registry.register_read(GetPool)?;
    registry.register_read(ListVolumes)?;
    registry.register_read(GetVolume)?;
    registry.register_read(ListJobs)?;
    registry.register_read(GetJob)
}

const STORAGE_TAGS: &[&str] = &["storage"];
const READ_ERRORS: &[ErrorCode] = &[ErrorCode::StateVersion];
const LOOKUP_ERRORS: &[ErrorCode] = &[ErrorCode::StateVersion, ErrorCode::NotFound];
const IDENTIFIER_ERRORS: &[ErrorCode] = &[
    ErrorCode::StateVersion,
    ErrorCode::NotFound,
    ErrorCode::Validation,
];

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DiskById {
    /// Identifier assigned by the backend, such as disk1.
    #[schemars(length(min = 1))]
    id: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SmartByDisk {
    /// Identifier assigned by the backend, such as disk1.
    #[schemars(length(min = 1))]
    disk: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ByName {
    /// Case-insensitive storage resource name.
    name: Name,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct JobById {
    /// Numeric ID from a Job record.
    id: Uid,
}

#[derive(Default, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum JobState {
    #[default]
    Active,
    All,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct JobFilter {
    /// Active includes all running Jobs, even those due for settlement.
    #[serde(default)]
    state: JobState,
    /// Exact capability ID that started the Job.
    #[schemars(length(min = 1))]
    capability: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct DiskProjection {
    uid: Uid,
    id: String,
    slot: u32,
    model: String,
    serial: String,
    size_bytes: u64,
    status: DiskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pool: Option<Uid>,
    health: DiskHealth,
}

impl From<&Disk> for DiskProjection {
    fn from(disk: &Disk) -> Self {
        Self {
            uid: disk.uid,
            id: disk.id.clone(),
            slot: disk.slot,
            model: disk.model.clone(),
            serial: disk.serial.clone(),
            size_bytes: disk.size_bytes,
            status: disk.status,
            pool: disk.pool,
            health: disk.health,
        }
    }
}

#[derive(Serialize, JsonSchema)]
struct DiskList {
    disks: Vec<DiskProjection>,
}

#[derive(Serialize, JsonSchema)]
struct DiskDetails {
    disk: DiskProjection,
}

#[derive(Serialize, JsonSchema)]
struct SmartDetails {
    disk: String,
    uid: Uid,
    health: DiskHealth,
    smart: SmartAttributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_test: Option<SmartTest>,
}

#[derive(Serialize, JsonSchema)]
struct PoolProjection {
    #[serde(flatten)]
    pool: Pool,
    /// Bytes reserved by the pool's committed volumes.
    allocated_bytes: u64,
    /// Running Job claiming the pool, including a Job due for settlement.
    #[serde(skip_serializing_if = "Option::is_none")]
    job_id: Option<Uid>,
}

#[derive(Serialize, JsonSchema)]
struct PoolList {
    pools: Vec<PoolProjection>,
}

#[derive(Serialize, JsonSchema)]
struct PoolDetails {
    pool: PoolProjection,
}

#[derive(Serialize, JsonSchema)]
struct VolumeProjection {
    #[serde(flatten)]
    volume: Volume,
    status: VolumeStatus,
    share_count: usize,
}

#[derive(Serialize, JsonSchema)]
struct VolumeList {
    volumes: Vec<VolumeProjection>,
}

#[derive(Serialize, JsonSchema)]
struct VolumeDetails {
    volume: VolumeProjection,
}

#[derive(Serialize, JsonSchema)]
struct JobProjection {
    #[serde(flatten)]
    job: Job,
    observed: JobObservation,
}

impl JobProjection {
    fn new(job: &Job, time: EffectiveTime) -> Result<Self, NasError> {
        let observed = job.observe(time.now_eff)?;
        Ok(Self {
            job: job.clone(),
            observed,
        })
    }
}

#[derive(Serialize, JsonSchema)]
struct JobList {
    jobs: Vec<JobProjection>,
}

#[derive(Serialize, JsonSchema)]
struct JobDetails {
    job: JobProjection,
}

fn find_disk<'a>(view: &'a dyn View, id: &str) -> Result<&'a Disk, NasError> {
    if id.trim().is_empty() {
        return Err(NasError::validation("Specify a disk identifier."));
    }
    view.disk(id)?
        .ok_or_else(|| NasError::not_found(format!("Disk {id:?} does not exist.")))
}

fn project_pool(view: &dyn View, pool: &Pool) -> Result<PoolProjection, NasError> {
    let allocated_bytes = view
        .volumes()?
        .iter()
        .filter(|volume| volume.pool == pool.uid)
        .try_fold(0_u64, |allocated, volume| {
            allocated
                .checked_add(volume.size_bytes)
                .filter(|&bytes| bytes <= pool.size_bytes)
                .ok_or_else(|| {
                    NasError::state_corrupt(format!(
                        "Volume allocations exceed the committed capacity of pool {}.",
                        pool.name
                    ))
                })
        })?;
    Ok(PoolProjection {
        pool: pool.clone(),
        allocated_bytes,
        job_id: view.claiming_job(&[pool.uid])?.map(|job| job.id),
    })
}

fn project_volume(view: &dyn View, volume: &Volume) -> Result<VolumeProjection, NasError> {
    let pool = view.pool_by_uid(volume.pool)?.ok_or_else(|| {
        NasError::state_corrupt(format!(
            "Volume {} references missing pool UID {}.",
            volume.name, volume.pool
        ))
    })?;
    let share_count = view
        .shares_v2()?
        .iter()
        .filter(|share| names_equal(&share.volume, volume.name.as_str()))
        .count();
    Ok(VolumeProjection {
        volume: volume.clone(),
        status: pool.status.into(),
        share_count,
    })
}

struct ListDisks;

impl ReadCapability for ListDisks {
    type Input = NoInput;
    type Output = DiskList;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.disk.list",
        summary: "List simulated disks",
        description: "Lists committed disk metadata in enclosure slot order.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: READ_ERRORS,
        examples: &[Example {
            title: "List disks in the active profile",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: STORAGE_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<DiskList, NasError> {
        require_v3(view.schema_version())?;
        let mut disks: Vec<_> = view.disks()?.iter().map(DiskProjection::from).collect();
        disks.sort_unstable_by_key(|disk| disk.slot);
        Ok(DiskList { disks })
    }
}

struct GetDisk;

impl ReadCapability for GetDisk {
    type Input = DiskById;
    type Output = DiskDetails;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.disk.get",
        summary: "Show a simulated disk",
        description: "Shows committed disk metadata, including membership and SMART health.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: IDENTIFIER_ERRORS,
        examples: &[Example {
            title: "Inspect disk1",
            args: r#"{"id":"disk1"}"#,
            note: "",
        }],
        positional: &["id"],
        tags: STORAGE_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, input: DiskById) -> Result<DiskDetails, NasError> {
        require_v3(view.schema_version())?;
        Ok(DiskDetails {
            disk: find_disk(view, &input.id)?.into(),
        })
    }
}

struct GetSmart;

impl ReadCapability for GetSmart {
    type Input = SmartByDisk;
    type Output = SmartDetails;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.smart.get",
        summary: "Show a disk's SMART metadata",
        description: "Shows committed SMART counters and the last recorded test result.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: IDENTIFIER_ERRORS,
        examples: &[Example {
            title: "Inspect SMART metadata for disk1",
            args: r#"{"disk":"disk1"}"#,
            note: "",
        }],
        positional: &["disk"],
        tags: STORAGE_TAGS,
    };

    fn read(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: SmartByDisk,
    ) -> Result<SmartDetails, NasError> {
        require_v3(view.schema_version())?;
        let disk = find_disk(view, &input.disk)?;
        Ok(SmartDetails {
            disk: disk.id.clone(),
            uid: disk.uid,
            health: disk.health,
            smart: disk.smart,
            last_test: disk.last_test,
        })
    }
}

struct ListPools;

impl ReadCapability for ListPools {
    type Input = NoInput;
    type Output = PoolList;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.pool.list",
        summary: "List simulated storage pools",
        description: "Lists pools by UID with committed capacities, RAID slot membership, and running Job IDs.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: READ_ERRORS,
        examples: &[Example {
            title: "List pools in the active profile",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: STORAGE_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<PoolList, NasError> {
        require_v3(view.schema_version())?;
        let mut pools = view
            .pools()?
            .iter()
            .map(|pool| project_pool(view, pool))
            .collect::<Result<Vec<_>, _>>()?;
        pools.sort_unstable_by_key(|item| item.pool.uid);
        Ok(PoolList { pools })
    }
}

struct GetPool;

impl ReadCapability for GetPool {
    type Input = ByName;
    type Output = PoolDetails;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.pool.get",
        summary: "Show a simulated storage pool",
        description: "Shows a pool's RAID slot membership, state, capacity, and running Job ID when present.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: LOOKUP_ERRORS,
        examples: &[Example {
            title: "Inspect pool1",
            args: r#"{"name":"pool1"}"#,
            note: "",
        }],
        positional: &["name"],
        tags: STORAGE_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, input: ByName) -> Result<PoolDetails, NasError> {
        require_v3(view.schema_version())?;
        let pool = view
            .pool(input.name.as_str())?
            .ok_or_else(|| NasError::not_found(format!("Pool {} does not exist.", input.name)))?;
        Ok(PoolDetails {
            pool: project_pool(view, pool)?,
        })
    }
}

struct ListVolumes;

impl ReadCapability for ListVolumes {
    type Input = NoInput;
    type Output = VolumeList;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.volume.list",
        summary: "List simulated volumes",
        description: "Lists volumes by UID with usage, status derived from the committed pool, and share counts.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: READ_ERRORS,
        examples: &[Example {
            title: "List volumes in the active profile",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: STORAGE_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<VolumeList, NasError> {
        require_v3(view.schema_version())?;
        let mut volumes = view
            .volumes()?
            .iter()
            .map(|volume| project_volume(view, volume))
            .collect::<Result<Vec<_>, _>>()?;
        volumes.sort_unstable_by_key(|item| item.volume.uid);
        Ok(VolumeList { volumes })
    }
}

struct GetVolume;

impl ReadCapability for GetVolume {
    type Input = ByName;
    type Output = VolumeDetails;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.volume.get",
        summary: "Show a simulated volume",
        description: "Shows a volume's pool, filesystem, capacity, usage, status, and share count.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: LOOKUP_ERRORS,
        examples: &[Example {
            title: "Inspect volume1",
            args: r#"{"name":"volume1"}"#,
            note: "",
        }],
        positional: &["name"],
        tags: STORAGE_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, input: ByName) -> Result<VolumeDetails, NasError> {
        require_v3(view.schema_version())?;
        let volume = view
            .volume(input.name.as_str())?
            .ok_or_else(|| NasError::not_found(format!("Volume {} does not exist.", input.name)))?;
        Ok(VolumeDetails {
            volume: project_volume(view, volume)?,
        })
    }
}

struct ListJobs;

impl ReadCapability for ListJobs {
    type Input = JobFilter;
    type Output = JobList;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "job.list",
        summary: "List active or retained Jobs",
        description: "Lists running Jobs by descending start revision, then retained terminal Jobs by descending finish revision when requested. Observations use the same snapshot time.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::StateVersion, ErrorCode::Validation],
        examples: &[Example {
            title: "Find retained SMART tests",
            args: r#"{"state":"all","capability":"storage.smart.test"}"#,
            note: "",
        }],
        positional: &[],
        tags: &[],
    };

    fn read(&self, cx: &Ctx<'_>, view: &dyn View, input: JobFilter) -> Result<JobList, NasError> {
        require_v3(view.schema_version())?;
        if let Some(capability) = &input.capability {
            validate_capability_id(capability).map_err(NasError::validation)?;
        }

        let time = EffectiveTime::read(cx.clock, view)?;
        let mut records: Vec<_> = view
            .jobs()?
            .iter()
            .filter(|job| matches!(input.state, JobState::All) || !job.phase.is_terminal())
            .filter(|job| {
                input
                    .capability
                    .as_ref()
                    .is_none_or(|capability| job.capability == *capability)
            })
            .collect();
        records.sort_unstable_by_key(|job| {
            (
                job.phase.is_terminal(),
                Reverse(job.finished_rev.unwrap_or(job.started_rev)),
                Reverse(job.id),
            )
        });
        let jobs = records
            .into_iter()
            .map(|job| JobProjection::new(job, time))
            .collect::<Result<_, _>>()?;
        Ok(JobList { jobs })
    }
}

struct GetJob;

impl ReadCapability for GetJob {
    type Input = JobById;
    type Output = JobDetails;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "job.get",
        summary: "Show a Job and its observed progress",
        description: "Shows the committed Job record with progress, deadline, and ETA observed at the snapshot time.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: LOOKUP_ERRORS,
        examples: &[Example {
            title: "Inspect a Job by numeric ID",
            args: r#"{"id":1010}"#,
            note: "Use the ID from the start response or job.list.",
        }],
        positional: &["id"],
        tags: &[],
    };

    fn read(&self, cx: &Ctx<'_>, view: &dyn View, input: JobById) -> Result<JobDetails, NasError> {
        require_v3(view.schema_version())?;
        let job = view
            .job(input.id)?
            .ok_or_else(|| NasError::not_found(format!("Job {} does not exist.", input.id)))?;
        let time = EffectiveTime::read(cx.clock, view)?;
        Ok(JobDetails {
            job: JobProjection::new(job, time)?,
        })
    }
}
