use std::fs;

use nasone_core::backend::{
    Backend, CommitKind, Txn, V3WriteAttempt, V3WriteDecision, V3WriteOutcome, WriteError,
};
use nasone_core::domain::{DiskStatus, Name, Pool, PoolStatus, Raid, Share, Uid, Volume, VolumeFs};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::AUDIT_FILE;
use serde_json::Map;

use crate::MockBackend;
use crate::fault::Faults;
use crate::files::{STATE_FILE, test_support::Fixture};

fn backend(root: &Fixture, seed: &str) -> MockBackend {
    let backend = MockBackend::with_faults(
        root.path().join("state"),
        "default".into(),
        Faults::default(),
    );
    assert_eq!(backend.init_v3(seed).unwrap(), 0);
    backend
}

fn state_and_audit(backend: &MockBackend) -> (Vec<u8>, Vec<u8>) {
    (
        fs::read(backend.profile_dir.join(STATE_FILE)).unwrap(),
        fs::read(backend.profile_dir.join(AUDIT_FILE)).unwrap(),
    )
}

fn commit(
    backend: &MockBackend,
    mut apply: impl FnMut(&mut dyn Txn) -> Result<(), NasError>,
) -> Result<V3WriteOutcome, WriteError> {
    backend.write_v3(V3WriteAttempt::Commit(&mut |txn| {
        apply(txn)?;
        Ok(V3WriteDecision::Commit {
            kind: CommitKind::Change,
            audit: Map::new(),
        })
    }))
}

fn create_layout(txn: &mut dyn Txn) -> Result<(Uid, Uid), NasError> {
    let pool = txn.allocate_uid()?;
    let mut first = txn.disk("disk1")?.unwrap().clone();
    let mut second = txn.disk("disk2")?.unwrap().clone();
    txn.create_pool(Pool {
        uid: pool,
        name: Name::new("TestPool").unwrap(),
        raid: Raid::Raid1,
        disks: vec![second.uid, first.uid],
        status: PoolStatus::Healthy,
        size_bytes: Raid::Raid1
            .capacity(&[second.size_bytes, first.size_bytes])
            .unwrap(),
    })?;
    for disk in [&mut first, &mut second] {
        disk.pool = Some(pool);
        disk.status = DiskStatus::InPool;
        txn.update_disk(disk.clone())?;
    }
    let volume = txn.allocate_uid()?;
    txn.create_volume(Volume {
        uid: volume,
        name: Name::new("TestVolume").unwrap(),
        pool,
        fs: VolumeFs::Btrfs,
        size_bytes: 4096,
        used_bytes: 0,
    })?;
    Ok((pool, volume))
}

#[test]
fn storage_layout_commits_member_order_and_recreates_with_fresh_uids() {
    let root = Fixture::new("storage-txn");
    let backend = backend(&root, "bare-4bay");
    let mut initial = (0, 0);
    assert!(matches!(
        commit(&backend, |txn| {
            initial = create_layout(txn)?;
            Ok(())
        }),
        Ok(V3WriteOutcome::Committed(1))
    ));

    assert!(matches!(
        commit(&backend, |txn| {
            let mut pool = txn.pool_by_uid(initial.0)?.unwrap().clone();
            assert_eq!(
                pool.disks,
                [
                    txn.disk("disk2")?.unwrap().uid,
                    txn.disk("disk1")?.unwrap().uid
                ]
            );
            pool.disks.reverse();
            txn.update_pool(pool)
        }),
        Ok(V3WriteOutcome::Committed(2))
    ));

    assert!(matches!(
        commit(&backend, |txn| {
            txn.delete_volume(initial.1)?;
            let members = txn.pool_by_uid(initial.0)?.unwrap().disks.clone();
            txn.delete_pool(initial.0)?;
            for uid in members {
                let mut disk = txn.disk_by_uid(uid)?.unwrap().clone();
                disk.pool = None;
                disk.status = DiskStatus::Unused;
                txn.update_disk(disk)?;
            }
            Ok(())
        }),
        Ok(V3WriteOutcome::Committed(3))
    ));

    assert!(matches!(
        commit(&backend, |txn| {
            let (pool, volume) = create_layout(txn)?;
            assert!(pool > initial.1 && volume > pool);
            Ok(())
        }),
        Ok(V3WriteOutcome::Committed(4))
    ));
    backend
        .read_v3(&mut |view| {
            let pool = view.pool("testpool")?.unwrap();
            let volume = view.volume("TESTVOLUME")?.unwrap();
            assert_eq!(volume.pool, pool.uid);
            assert!(view.pool_by_uid(initial.0)?.is_none());
            assert!(view.volume_by_uid(initial.1)?.is_none());
            assert_eq!(
                pool.disks,
                [
                    view.disk("disk2")?.unwrap().uid,
                    view.disk("disk1")?.unwrap().uid
                ]
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn storage_deletions_preserve_references_and_pool_identity_is_fixed() {
    let root = Fixture::new("storage-refs");
    let backend = backend(&root, "home-4bay");
    commit(&backend, |txn| {
        txn.create_share_v2(Share {
            name: Name::new("Documents").unwrap(),
            volume: "VOLUME1".into(),
            description: None,
        })?;
        Ok(())
    })
    .unwrap();

    let before = state_and_audit(&backend);
    for (kind, expected) in [
        ("pool", reason::POOL_IN_USE),
        ("volume", reason::VOLUME_IN_USE),
    ] {
        let result = commit(&backend, |txn| match kind {
            "pool" => txn.delete_pool(txn.pool("pool1")?.unwrap().uid),
            _ => txn.delete_volume(txn.volume("volume1")?.unwrap().uid),
        });
        assert!(matches!(result, Err(WriteError::Uncommitted(e)) if e.reason() == Some(expected)));
        assert_eq!(state_and_audit(&backend), before);
    }

    for mutate in [
        (|pool: &mut Pool| pool.name = Name::new("Pool1").unwrap()) as fn(&mut Pool),
        |pool| pool.raid = Raid::Raid6,
        |pool| pool.size_bytes -= 1,
    ] {
        let result = commit(&backend, |txn| {
            let mut pool = txn.pool("pool1")?.unwrap().clone();
            mutate(&mut pool);
            txn.update_pool(pool)
        });
        assert!(
            matches!(result, Err(WriteError::Uncommitted(e)) if e.code == ErrorCode::Precondition)
        );
        assert_eq!(state_and_audit(&backend), before);
    }
    backend
        .read_v3(&mut |view| {
            let share = &view.shares_v2()?[0];
            assert_eq!(share.name.as_str(), "Documents");
            assert_eq!(share.volume, "volume1");
            assert_eq!(
                view.volume("volume1")?.unwrap().pool,
                view.pool("pool1")?.unwrap().uid
            );
            Ok(())
        })
        .unwrap();
}

#[test]
fn invalid_or_incomplete_storage_transaction_preserves_durable_bytes() {
    let root = Fixture::new("storage-rollback");
    let backend = backend(&root, "bare-4bay");
    let before = state_and_audit(&backend);

    for allocate in [false, true] {
        let r = commit(&backend, |txn| {
            let disk = txn.disk("disk1")?.unwrap().clone();
            let pool = if allocate {
                txn.allocate_uid()?
            } else {
                disk.uid
            };
            txn.create_pool(Pool {
                uid: pool,
                name: Name::new("Incomplete").unwrap(),
                raid: Raid::Basic,
                disks: vec![disk.uid],
                status: PoolStatus::Healthy,
                size_bytes: disk.size_bytes,
            })
        });
        let code = if allocate {
            ErrorCode::StateCorrupt
        } else {
            ErrorCode::Precondition
        };
        assert!(matches!(r, Err(WriteError::Uncommitted(e)) if e.code == code));
        assert_eq!(state_and_audit(&backend), before);
    }
}

#[test]
fn transaction_cannot_reuse_a_claimed_storage_uid_after_deletion() {
    let root = Fixture::new("storage-uid");
    let backend = backend(&root, "home-4bay");
    let before = state_and_audit(&backend);

    let pool = commit(&backend, |txn| {
        let uid = txn.allocate_uid()?;
        let mut disk = txn.disk("disk4")?.unwrap().clone();
        let pool = Pool {
            uid,
            name: Name::new("NewPool").unwrap(),
            raid: Raid::Basic,
            disks: vec![disk.uid],
            status: PoolStatus::Healthy,
            size_bytes: disk.size_bytes,
        };
        txn.create_pool(pool.clone())?;
        txn.delete_pool(uid)?;
        txn.create_pool(pool)?;
        disk.pool = Some(uid);
        disk.status = DiskStatus::InPool;
        txn.update_disk(disk)
    });
    assert!(matches!(pool, Err(WriteError::Uncommitted(e)) if e.code == ErrorCode::Precondition));
    assert_eq!(state_and_audit(&backend), before);

    let volume = commit(&backend, |txn| {
        let volume = Volume {
            uid: txn.allocate_uid()?,
            name: Name::new("NewVolume").unwrap(),
            pool: txn.pool("pool1")?.unwrap().uid,
            fs: VolumeFs::Btrfs,
            size_bytes: 4096,
            used_bytes: 0,
        };
        txn.create_volume(volume.clone())?;
        txn.delete_volume(volume.uid)?;
        txn.create_volume(volume)
    });
    assert!(matches!(volume, Err(WriteError::Uncommitted(e)) if e.code == ErrorCode::Precondition));
    assert_eq!(state_and_audit(&backend), before);
}
