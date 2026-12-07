use std::collections::{HashMap, HashSet};
use std::path::Path;

use nasone_core::backend::V3_SCHEMA_VERSION;
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobPhase, JobRepair, MAX_STORAGE_BYTES, Pool, PoolStatus,
    Raid, SmartAttributes, Uid, Volume, VolumeFs, job_due_at, job_is_due, name_key,
};
use nasone_core::error::{NasError, reason};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::v2::{FIRST_ORDINARY_UID, seed_name};
use super::{ChainedState, LoadError, MAX_TERMINAL_JOBS, StateV2};

#[cfg(test)]
#[path = "v3_tests.rs"]
mod tests;

#[derive(Serialize, Deserialize)]
pub(crate) struct StorageV3 {
    pub(crate) volumes: Vec<Volume>,
    pub(crate) disks: Vec<Disk>,
    pub(crate) pools: Vec<Pool>,
    pub(crate) jobs: Vec<Job>,
}

pub(crate) type StateV3 = ChainedState<StorageV3>;

const REPAIR_CAPABILITY: &str = "storage.pool.repair";
const SMART_CAPABILITY: &str = "storage.smart.test";

#[derive(Default)]
struct Allocation {
    bytes: u64,
    volumes: Vec<Uid>,
}

struct ActiveRepair {
    record: JobRepair,
    claims: HashSet<Uid>,
}

#[derive(Clone, Copy)]
enum Layout {
    Empty,
    Bare,
    Home,
    Degraded,
}

impl StateV3 {
    pub(crate) fn seed(seed: &str, record: Map<String, Value>) -> Result<Self, NasError> {
        let (layout, legacy_seed) = match seed {
            "empty" => (Layout::Empty, "empty"),
            "bare-4bay" => (Layout::Bare, "empty"),
            "home-4bay" => (Layout::Home, "home-4bay"),
            "home-4bay-degraded" => (Layout::Degraded, "home-4bay"),
            _ => {
                return Err(NasError::validation(
                    "Seed must be one of: empty, bare-4bay, home-4bay, home-4bay-degraded.",
                ));
            }
        };
        Self::with_storage(StateV2::seed(legacy_seed, record)?, layout)
    }

    pub(crate) fn from_v2(state: StateV2) -> Result<Self, NasError> {
        let layout = match state.storage.volumes.as_slice() {
            [] => Layout::Empty,
            [name] if name == "volume1" => Layout::Home,
            _ => {
                return Err(
                    NasError::precondition("Cannot migrate an unknown v2 volume layout.")
                        .with_reason(reason::UNKNOWN_VOLUME_LAYOUT),
                );
            }
        };
        Self::with_storage(state, layout)
    }

    fn with_storage(mut old: StateV2, layout: Layout) -> Result<Self, NasError> {
        let storage = StorageV3::from_layout(&mut old, layout)?;
        let ChainedState {
            revision,
            next_uid,
            shares,
            users,
            groups,
            permissions,
            consumed_nonces,
            approvals,
            key_generation,
            time_floor,
            audit_head,
            legacy_audit,
            ..
        } = old;
        Ok(Self {
            schema_version: V3_SCHEMA_VERSION,
            revision,
            next_uid,
            storage,
            shares,
            users,
            groups,
            permissions,
            consumed_nonces,
            approvals,
            key_generation,
            time_floor,
            audit_head,
            legacy_audit,
        })
    }

    pub(crate) fn validate(&self, path: &Path) -> Result<(), LoadError> {
        let corrupt =
            |message: &str| LoadError::Corrupt(format!("State at {} {message}.", path.display()));
        let StorageV3 {
            volumes,
            disks,
            pools,
            ..
        } = &self.storage;
        let mut volume_names = HashSet::new();
        if volumes
            .iter()
            .any(|volume| !volume_names.insert(volume.name.comparison_key()))
        {
            return Err(corrupt("has duplicate volume names"));
        }

        // Migration advances the clock floor without deleting existing token
        // records. A later ordinary commit can prune them; redemption still
        // rejects expired tokens before consulting these historical records.
        let mut uids = self.validate_common(
            path,
            |volume| name_key(volume).is_ok_and(|key| volume_names.contains(&key)),
            true,
        )?;
        let mut add_uid =
            |uid| (FIRST_ORDINARY_UID..self.next_uid).contains(&uid) && uids.insert(uid);
        let mut disk_ids = HashSet::new();
        let mut disk_slots = HashSet::new();
        for disk in disks {
            let valid_membership = match disk.status {
                DiskStatus::Unused => disk.pool.is_none(),
                DiskStatus::InPool | DiskStatus::Rebuilding => disk.pool.is_some(),
                DiskStatus::Failed => true,
            };
            if !add_uid(disk.uid)
                || disk.id.is_empty()
                || !disk_ids.insert(&disk.id)
                || !disk_slots.insert(disk.slot)
                || !(1..=MAX_STORAGE_BYTES).contains(&disk.size_bytes)
                || !valid_membership
            {
                return Err(corrupt(
                    "has a disk with an invalid identity, size or membership",
                ));
            }
        }
        let mut pool_names = HashSet::new();
        if pools
            .iter()
            .any(|pool| !add_uid(pool.uid) || !pool_names.insert(pool.name.comparison_key()))
        {
            return Err(corrupt(
                "has a pool with a duplicate name or invalid identity",
            ));
        }
        if volumes.iter().any(|volume| {
            !add_uid(volume.uid)
                || !(1..=MAX_STORAGE_BYTES).contains(&volume.size_bytes)
                || volume.used_bytes > volume.size_bytes
        }) {
            return Err(corrupt(
                "has a volume with an invalid identity, capacity or usage",
            ));
        }
        let disks_by_uid: HashMap<_, _> = disks.iter().map(|disk| (disk.uid, disk)).collect();
        let pools_by_uid: HashMap<_, _> = pools.iter().map(|pool| (pool.uid, pool)).collect();
        let mut allocations: HashMap<Uid, Allocation> = HashMap::new();
        for volume in volumes {
            let Some(pool) = pools_by_uid.get(&volume.pool) else {
                return Err(corrupt("has a volume attached to a missing pool"));
            };
            let allocation = allocations.entry(volume.pool).or_default();
            let Some(total) = allocation
                .bytes
                .checked_add(volume.size_bytes)
                .filter(|total| *total <= pool.size_bytes)
            else {
                return Err(corrupt("has overallocated a pool"));
            };
            allocation.bytes = total;
            allocation.volumes.push(volume.uid);
        }

        let repairs = self
            .validate_jobs(&uids, &disks_by_uid, &pools_by_uid)
            .map_err(corrupt)?;
        self.storage
            .validate_membership(&disks_by_uid, &allocations, &repairs)
            .map_err(corrupt)
    }

    fn validate_jobs(
        &self,
        resource_uids: &HashSet<Uid>,
        disks: &HashMap<Uid, &Disk>,
        pools: &HashMap<Uid, &Pool>,
    ) -> Result<HashMap<Uid, ActiveRepair>, &'static str> {
        let mut job_ids = HashSet::new();
        let mut transitions = HashSet::new();
        let mut active_claims = HashSet::new();
        let mut active_repairs = HashMap::new();
        let mut terminal_count = 0;
        let ordinary_uid = |uid| (FIRST_ORDINARY_UID..self.next_uid).contains(&uid);
        for job in &self.storage.jobs {
            if !ordinary_uid(job.id)
                || resource_uids.contains(&job.id)
                || !job_ids.insert(job.id)
                || job.capability.is_empty()
                || job.target == 0
                || job.target >= self.next_uid
                || job.started_at > self.time_floor
                || job_due_at(job.started_at, job.duration_secs).is_err()
                || !(1..=self.revision).contains(&job.started_rev)
                || !transitions.insert(job.started_rev)
            {
                return Err("has a Job with an invalid identity, target or start");
            }
            if (job.capability == REPAIR_CAPABILITY) != job.repair.is_some() {
                return Err("has a Job with inconsistent repair metadata");
            }
            let mut claims = HashSet::new();
            for uid in &job.claims {
                if *uid == 0 || *uid >= self.next_uid || !claims.insert(*uid) {
                    return Err("has a Job with an invalid or duplicate claim");
                }
                if job.phase == JobPhase::Running
                    && (!resource_uids.contains(uid) || !active_claims.insert(*uid))
                {
                    return Err("has a missing or multiply claimed running Job resource");
                }
            }

            if job.phase.is_terminal() {
                terminal_count += 1;
                if terminal_count > MAX_TERMINAL_JOBS {
                    return Err("has more than 256 terminal Jobs");
                }
                let finished_at = job
                    .finished_at
                    .filter(|at| (job.started_at..=self.time_floor).contains(at))
                    .ok_or("has a terminal Job with an invalid completion time")?;
                let expected_due = job.phase != JobPhase::Cancelled;
                if !job_is_due(job.started_at, job.duration_secs, finished_at)
                    .is_ok_and(|due| due == expected_due)
                    || !job
                        .terminal_progress(job.phase, finished_at)
                        .is_ok_and(|expected| job.progress_pct == Some(expected))
                    || !job.finished_rev.is_some_and(|rev| {
                        rev > job.started_rev && rev <= self.revision && transitions.insert(rev)
                    })
                {
                    return Err("has a terminal Job with invalid completion metadata");
                }
                continue;
            }
            if job.finished_at.is_some()
                || job.finished_rev.is_some()
                || job.progress_pct.is_some()
                || job.error.is_some()
            {
                return Err("has a running Job with completion metadata");
            }
            if !resource_uids.contains(&job.target) {
                return Err("has a running Job with a missing target");
            }
            if job.capability == SMART_CAPABILITY
                && (job.claims.as_slice() != [job.target] || !disks.contains_key(&job.target))
            {
                return Err("has a running SMART test without an exclusive disk claim");
            }
            if let Some(repair) = job.repair
                && (repair.pool != job.target
                    || !pools.contains_key(&repair.pool)
                    || active_repairs
                        .insert(
                            repair.pool,
                            ActiveRepair {
                                record: repair,
                                claims,
                            },
                        )
                        .is_some())
            {
                return Err("has a running repair with inconsistent resources");
            }
        }
        Ok(active_repairs)
    }
}

impl StorageV3 {
    fn from_layout(old: &mut StateV2, layout: Layout) -> Result<Self, NasError> {
        const DISK_BYTES: u64 = 4_000_000_000_000;
        const VOLUME_BYTES: u64 = 6_000_000_000_000;
        let mut storage = Self {
            volumes: Vec::new(),
            disks: Vec::new(),
            pools: Vec::new(),
            jobs: Vec::new(),
        };
        if matches!(layout, Layout::Empty) {
            return Ok(storage);
        }
        let degraded = matches!(layout, Layout::Degraded);
        for slot in 1..=4 {
            let failed = degraded && slot == 2;
            storage.disks.push(Disk {
                uid: old.allocate_uid()?,
                id: format!("disk{slot}"),
                slot,
                model: "NASone Mock 4 TB".into(),
                serial: format!("MOCK-4BAY-{slot:02}"),
                size_bytes: DISK_BYTES,
                status: DiskStatus::Unused,
                pool: None,
                health: if failed {
                    DiskHealth::Failing
                } else {
                    DiskHealth::Healthy
                },
                smart: SmartAttributes {
                    temperature_c: 32,
                    power_on_hours: 2_400,
                    reallocated_sectors: if failed { 16 } else { 0 },
                    pending_sectors: if failed { 8 } else { 0 },
                },
                last_test: None,
            });
        }
        if matches!(layout, Layout::Bare) {
            return Ok(storage);
        }

        let pool_uid = old.allocate_uid()?;
        let members = &mut storage.disks[..3];
        for disk in &mut *members {
            disk.status = if degraded && disk.slot == 2 {
                DiskStatus::Failed
            } else {
                DiskStatus::InPool
            };
            disk.pool = Some(pool_uid);
        }
        let raid = Raid::Raid5;
        storage.pools.push(Pool {
            uid: pool_uid,
            name: seed_name("pool1")?,
            raid,
            disks: members.iter().map(|disk| disk.uid).collect(),
            status: if degraded {
                PoolStatus::Degraded
            } else {
                PoolStatus::Healthy
            },
            size_bytes: raid
                .capacity(&[DISK_BYTES; 3])
                .map_err(|error| error.into_state_error())?,
        });
        storage.volumes.push(Volume {
            uid: old.allocate_uid()?,
            name: seed_name("volume1")?,
            pool: pool_uid,
            fs: VolumeFs::Btrfs,
            size_bytes: VOLUME_BYTES,
            used_bytes: if degraded {
                VOLUME_BYTES * 92 / 100
            } else {
                VOLUME_BYTES * 40 / 100
            },
        });
        Ok(storage)
    }

    fn validate_membership(
        &self,
        disks: &HashMap<Uid, &Disk>,
        allocations: &HashMap<Uid, Allocation>,
        repairs: &HashMap<Uid, ActiveRepair>,
    ) -> Result<(), &'static str> {
        let mut assigned = HashSet::new();
        for pool in &self.pools {
            let mut member_sizes = Vec::with_capacity(pool.disks.len());
            let mut member_statuses = Vec::with_capacity(pool.disks.len());
            let mut rebuilding = None;
            for (slot, uid) in pool.disks.iter().enumerate() {
                let Some(disk) = disks.get(uid).filter(|disk| disk.pool == Some(pool.uid)) else {
                    return Err("has inconsistent disk and pool membership");
                };
                if !assigned.insert(*uid) {
                    return Err("has duplicate RAID members");
                }
                if disk.status == DiskStatus::Rebuilding
                    && rebuilding.replace((slot, disk)).is_some()
                {
                    return Err("has more than one rebuilding disk in a pool");
                }
                member_sizes.push(disk.size_bytes);
                member_statuses.push(disk.status);
            }
            if !pool
                .raid
                .supports_capacity(&member_sizes, pool.size_bytes)
                .unwrap_or(false)
            {
                return Err("has an invalid RAID geometry or pool capacity");
            }
            let repair = repairs.get(&pool.uid);
            let repair_valid = match (repair, rebuilding) {
                (None, None) => true,
                (Some(active), Some((slot, disk))) => {
                    let repair = active.record;
                    let volumes = allocations
                        .get(&pool.uid)
                        .map_or(&[][..], |allocation| allocation.volumes.as_slice());
                    let expected_claims = pool
                        .disks
                        .iter()
                        .copied()
                        .chain([pool.uid, repair.failed_disk])
                        .chain(volumes.iter().copied());
                    active.claims.len() == pool.disks.len() + 2 + volumes.len()
                        && expected_claims
                            .into_iter()
                            .all(|uid| active.claims.contains(&uid))
                        && usize::try_from(repair.slot) == Ok(slot)
                        && repair.replacement == disk.uid
                        && repair.replacement_size_bytes == disk.size_bytes
                        && repair.pool_size_bytes == pool.size_bytes
                        && disks.get(&repair.failed_disk).is_some_and(|failed| {
                            failed.status == DiskStatus::Failed && failed.pool.is_none()
                        })
                }
                _ => false,
            };
            if !repair_valid {
                return Err("has inconsistent rebuilding membership and repair Job metadata");
            }
            if pool.raid.status(&member_statuses, repair.is_some()).ok() != Some(pool.status) {
                return Err("has a pool status inconsistent with its members and active repairs");
            }
        }
        if self
            .disks
            .iter()
            .any(|disk| disk.pool.is_some() && !assigned.contains(&disk.uid))
        {
            return Err("has a disk whose pool does not list it as a member");
        }
        Ok(())
    }
}
