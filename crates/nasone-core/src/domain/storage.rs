use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{Name, Uid};
use crate::canon::MAX_SAFE_INTEGER;
use crate::error::{NasError, reason};

/// Largest supported capacity in bytes, exactly representable in c1 JSON.
pub const MAX_STORAGE_BYTES: u64 = MAX_SAFE_INTEGER.unsigned_abs();

/// Committed metadata for a simulated hard disk.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Disk {
    pub uid: Uid,
    /// Identifier assigned by the backend, such as "disk1".
    pub id: String,
    /// Physical enclosure bay, independent of the disk's RAID position.
    pub slot: u32,
    pub model: String,
    pub serial: String,
    pub size_bytes: u64,
    pub status: DiskStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pool: Option<Uid>,
    pub health: DiskHealth,
    pub smart: SmartAttributes,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_test: Option<SmartTest>,
}

/// Membership and failure status used to determine RAID availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiskStatus {
    Unused,
    InPool,
    Rebuilding,
    Failed,
}

/// Health evaluation reported independently by SMART.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DiskHealth {
    Healthy,
    Warning,
    Failing,
}

/// Simulated SMART counters read from committed state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SmartAttributes {
    pub temperature_c: i32,
    pub power_on_hours: u64,
    pub reallocated_sectors: u64,
    pub pending_sectors: u64,
}

/// The most recently settled or cancelled SMART test.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SmartTest {
    pub kind: SmartTestKind,
    pub result: SmartTestResult,
    /// Effective Unix seconds of the terminal commit.
    pub finished_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SmartTestKind {
    Short,
    Long,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SmartTestResult {
    Passed,
    Failed,
    Aborted,
}

/// Committed pool configuration, including its fixed usable size.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Pool {
    pub uid: Uid,
    pub name: Name,
    pub raid: Raid,
    /// Disk UIDs in RAID slot order. A replacement occupies the same index.
    pub disks: Vec<Uid>,
    pub status: PoolStatus,
    pub size_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PoolStatus {
    Healthy,
    Degraded,
    Repairing,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Raid {
    Basic,
    Raid1,
    Raid5,
    Raid6,
    Raid10,
}

/// A geometry or capacity error, translated by the caller for input or state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaidError {
    DiskCount { raid: Raid, count: usize },
    DiskCapacity { slot: usize, size_bytes: u64 },
    CapacityOutOfRange,
}

impl RaidError {
    /// Validation error for calculating capacity for a new pool.
    pub fn into_input_error(self) -> NasError {
        match self {
            Self::DiskCount { .. } => {
                NasError::precondition(self.to_string()).with_reason(reason::RAID_DISK_COUNT)
            }
            _ => NasError::validation(self.to_string()),
        }
    }

    /// Corruption error for validating persistent geometry.
    pub fn into_state_error(self) -> NasError {
        NasError::state_corrupt(self.to_string())
    }
}

impl fmt::Display for RaidError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DiskCount { raid, count } => {
                write!(formatter, "Disk count {count} is invalid for {raid:?}.")
            }
            Self::DiskCapacity { slot, size_bytes } => write!(
                formatter,
                "Disk capacity {size_bytes} at RAID slot {slot} is outside 1..={MAX_STORAGE_BYTES} bytes."
            ),
            Self::CapacityOutOfRange => write!(
                formatter,
                "Usable RAID capacity exceeds {MAX_STORAGE_BYTES} bytes."
            ),
        }
    }
}

impl std::error::Error for RaidError {}

impl Raid {
    fn data_disks(self, count: usize) -> Result<usize, RaidError> {
        match self {
            Self::Basic if count == 1 => Ok(1),
            Self::Raid1 if (2..=4).contains(&count) => Ok(1),
            Self::Raid5 if count >= 3 => Ok(count - 1),
            Self::Raid6 if count >= 4 => Ok(count - 2),
            Self::Raid10 if count >= 4 && count.is_multiple_of(2) => Ok(count / 2),
            _ => Err(RaidError::DiskCount { raid: self, count }),
        }
    }

    /// Usable capacity to record when creating a pool. Each member size and
    /// the resulting capacity must be in `1..=MAX_STORAGE_BYTES`.
    pub fn capacity(self, member_sizes: &[u64]) -> Result<u64, RaidError> {
        self.member_capacity(member_sizes)?
            .filter(|capacity| *capacity <= MAX_STORAGE_BYTES)
            .ok_or(RaidError::CapacityOutOfRange)
    }

    /// Checks the fixed, committed size against its current members. Replacing
    /// a disk may raise the physical capacity above the limit on stored sizes.
    pub fn supports_capacity(
        self,
        member_sizes: &[u64],
        pool_size_bytes: u64,
    ) -> Result<bool, RaidError> {
        let capacity = self.member_capacity(member_sizes)?;
        Ok((1..=MAX_STORAGE_BYTES).contains(&pool_size_bytes)
            // An overflowing product still fits every valid committed size.
            && capacity.is_none_or(|capacity| pool_size_bytes <= capacity))
    }

    // An absent product indicates that the physical geometry exceeds u64.
    fn member_capacity(self, member_sizes: &[u64]) -> Result<Option<u64>, RaidError> {
        let data_disks = u64::try_from(self.data_disks(member_sizes.len())?)
            .map_err(|_| RaidError::CapacityOutOfRange)?;
        let mut minimum = u64::MAX;
        for (slot, &size_bytes) in member_sizes.iter().enumerate() {
            if !(1..=MAX_STORAGE_BYTES).contains(&size_bytes) {
                return Err(RaidError::DiskCapacity { slot, size_bytes });
            }
            minimum = minimum.min(size_bytes);
        }
        Ok(minimum.checked_mul(data_disks))
    }

    /// Derives the pool status from members in RAID slot order. An active
    /// repair takes precedence. The caller validates repair membership and
    /// provides whether the corresponding repair Job is still running.
    pub fn status(
        self,
        members: &[DiskStatus],
        repair_running: bool,
    ) -> Result<PoolStatus, RaidError> {
        let data_disks = self.data_disks(members.len())?;
        if repair_running {
            return Ok(PoolStatus::Repairing);
        }
        let failed = members
            .iter()
            .filter(|status| **status == DiskStatus::Failed)
            .count();
        if failed == 0 {
            return Ok(PoolStatus::Healthy);
        }
        let exceeds_tolerance = match self {
            Self::Raid10 => members
                .as_chunks::<2>()
                .0
                .contains(&[DiskStatus::Failed, DiskStatus::Failed]),
            _ => failed > members.len() - data_disks,
        };
        Ok(if exceeds_tolerance {
            PoolStatus::Failed
        } else {
            PoolStatus::Degraded
        })
    }
}

/// Committed volume metadata. Availability is derived from its pool.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Volume {
    pub uid: Uid,
    pub name: Name,
    pub pool: Uid,
    pub fs: VolumeFs,
    pub size_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum VolumeFs {
    #[default]
    Btrfs,
    Ext4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VolumeStatus {
    Healthy,
    Degraded,
    Crashed,
}

impl From<PoolStatus> for VolumeStatus {
    fn from(status: PoolStatus) -> Self {
        match status {
            PoolStatus::Healthy => Self::Healthy,
            PoolStatus::Degraded | PoolStatus::Repairing => Self::Degraded,
            PoolStatus::Failed => Self::Crashed,
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::error::ErrorCode;

    #[test]
    fn raid_capacity_uses_smallest_member_and_validates_geometry() {
        for (raid, sizes, expected) in [
            (Raid::Basic, &[13][..], 13),
            (Raid::Raid1, &[19, 13], 13),
            (Raid::Raid1, &[19, 13, 17, 15], 13),
            (Raid::Raid5, &[19, 13, 17], 26),
            (Raid::Raid6, &[19, 13, 17, 15], 26),
            (Raid::Raid10, &[19, 13, 17, 15, 23, 27], 39),
        ] {
            assert_eq!(raid.capacity(sizes), Ok(expected));
            assert!(raid.supports_capacity(sizes, expected).unwrap());
            assert!(!raid.supports_capacity(sizes, expected + 1).unwrap());
        }

        for (raid, count) in [
            (Raid::Basic, 0),
            (Raid::Basic, 2),
            (Raid::Raid1, 1),
            (Raid::Raid1, 5),
            (Raid::Raid5, 2),
            (Raid::Raid6, 3),
            (Raid::Raid10, 2),
            (Raid::Raid10, 5),
        ] {
            let error = RaidError::DiskCount { raid, count };
            assert_eq!(raid.capacity(&vec![10; count]), Err(error));
            assert_eq!(
                raid.status(&vec![DiskStatus::InPool; count], true),
                Err(error)
            );
            let input_error = error.into_input_error();
            assert_eq!(input_error.code, ErrorCode::Precondition);
            assert_eq!(input_error.reason(), Some(reason::RAID_DISK_COUNT));
            assert_eq!(error.into_state_error().code, ErrorCode::StateCorrupt);
        }
    }

    #[test]
    fn raid_capacity_checks_wire_limit_and_integer_overflow() {
        for invalid in [0, MAX_STORAGE_BYTES + 1, u64::MAX] {
            let error = Raid::Raid1.capacity(&[7, invalid]).unwrap_err();
            assert_eq!(
                error,
                RaidError::DiskCapacity {
                    slot: 1,
                    size_bytes: invalid
                }
            );
            assert_eq!(error.into_input_error().code, ErrorCode::Validation);
            assert_eq!(error.into_state_error().code, ErrorCode::StateCorrupt);
        }
        assert_eq!(
            Raid::Basic.capacity(&[MAX_STORAGE_BYTES]),
            Ok(MAX_STORAGE_BYTES)
        );

        for count in [3, 2_050] {
            let disks = vec![MAX_STORAGE_BYTES; count];
            let error = Raid::Raid5.capacity(&disks).unwrap_err();
            assert_eq!(error, RaidError::CapacityOutOfRange);
            assert_eq!(error.into_input_error().code, ErrorCode::Validation);
            assert!(
                Raid::Raid5
                    .supports_capacity(&disks, MAX_STORAGE_BYTES)
                    .unwrap()
            );
            assert!(
                !Raid::Raid5
                    .supports_capacity(&disks, MAX_STORAGE_BYTES + 1)
                    .unwrap()
            );
            assert!(!Raid::Raid5.supports_capacity(&disks, 0).unwrap());
        }
    }

    #[test]
    fn pool_status_uses_faults_per_mirror_and_active_repair() {
        use DiskStatus::{Failed, InPool, Rebuilding};

        for (raid, members, status) in [
            (Raid::Basic, &[Failed][..], PoolStatus::Failed),
            (Raid::Raid1, &[Failed, InPool, Failed], PoolStatus::Degraded),
            (Raid::Raid1, &[Failed, Failed, Failed], PoolStatus::Failed),
            (Raid::Raid5, &[Failed, InPool, InPool], PoolStatus::Degraded),
            (Raid::Raid5, &[Failed, Failed, InPool], PoolStatus::Failed),
            (
                Raid::Raid6,
                &[InPool, Failed, Failed, InPool],
                PoolStatus::Degraded,
            ),
            (
                Raid::Raid6,
                &[InPool, Failed, Failed, Failed],
                PoolStatus::Failed,
            ),
            (
                Raid::Raid10,
                &[InPool, InPool, InPool, InPool],
                PoolStatus::Healthy,
            ),
            (
                Raid::Raid10,
                &[Failed, InPool, InPool, Failed],
                PoolStatus::Degraded,
            ),
            (
                Raid::Raid10,
                &[InPool, InPool, Failed, Failed],
                PoolStatus::Failed,
            ),
            (
                Raid::Raid10,
                &[InPool, Failed, Failed, InPool, InPool, Failed],
                PoolStatus::Degraded,
            ),
        ] {
            assert_eq!(raid.status(members, false), Ok(status));
        }
        assert_eq!(
            Raid::Raid5.status(&[InPool, Rebuilding, InPool], true),
            Ok(PoolStatus::Repairing)
        );
        for (pool, volume) in [
            (PoolStatus::Healthy, VolumeStatus::Healthy),
            (PoolStatus::Degraded, VolumeStatus::Degraded),
            (PoolStatus::Repairing, VolumeStatus::Degraded),
            (PoolStatus::Failed, VolumeStatus::Crashed),
        ] {
            assert_eq!(VolumeStatus::from(pool), volume);
        }
    }

    #[test]
    fn storage_records_preserve_membership_spelling_and_smart_metadata() {
        let disk_wire = json!({
            "uid": 20, "id": "disk2", "slot": 2, "model": "Mock 8 TB",
            "serial": "MOCK-002", "size_bytes": 8_000_000_000_000_u64,
            "status": "in_pool", "pool": 24, "health": "failing",
            "smart": {"temperature_c": 31, "power_on_hours": 24,
                "reallocated_sectors": 3, "pending_sectors": 1},
            "last_test": {"kind": "short", "result": "failed", "finished_at": 100}
        });
        let disk: Disk = serde_json::from_value(disk_wire.clone()).unwrap();
        assert_eq!(disk.health, DiskHealth::Failing);
        assert_eq!(
            Raid::Basic.status(&[disk.status], false),
            Ok(PoolStatus::Healthy)
        );
        assert_eq!(serde_json::to_value(disk).unwrap(), disk_wire);

        let pool_wire = json!({
            "uid": 24, "name": "Pool-One", "raid": "raid10", "disks": [23, 20, 22, 21],
            "status": "repairing", "size_bytes": 16_000_000_000_000_u64
        });
        let pool: Pool = serde_json::from_value(pool_wire.clone()).unwrap();
        assert_eq!(pool.disks, [23, 20, 22, 21]);
        assert_eq!(pool.name.comparison_key(), "pool-one");
        assert_eq!(serde_json::to_value(pool).unwrap(), pool_wire);

        let mut volume_wire = json!({
            "uid": 25, "name": "Vol-A", "pool": 24, "fs": "ext4",
            "size_bytes": 2_000_000, "used_bytes": 0
        });
        let volume: Volume = serde_json::from_value(volume_wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(volume).unwrap(), volume_wire);
        volume_wire["status"] = json!("healthy");
        assert!(serde_json::from_value::<Volume>(volume_wire).is_err());
    }
}
