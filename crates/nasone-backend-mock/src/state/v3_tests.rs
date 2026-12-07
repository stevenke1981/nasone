use std::fs;

use nasone_core::backend::View;
use nasone_core::domain::{Name, ShareV2};
use nasone_core::invoke::Via;
use nasone_core::token::Caller;
use serde_json::json;

use super::*;
use crate::files::{persist_state, test_support::Fixture};
use crate::state::{ProfileState, V2_SCHEMA_VERSION};
use crate::view::ChainedView;

#[test]
fn all_seed_layouts_round_trip_with_aligned_resource_ids() {
    let fixture = Fixture::new("v3-seeds");
    let path = fixture.path().join("state.json");
    for (seed, disk_count, pool_count, status) in [
        ("empty", 0, 0, None),
        ("bare-4bay", 4, 0, None),
        ("home-4bay", 4, 1, Some(PoolStatus::Healthy)),
        ("home-4bay-degraded", 4, 1, Some(PoolStatus::Degraded)),
    ] {
        let state = StateV3::seed(seed, Map::new()).unwrap();
        persist_state(&path, &state, Default::default()).unwrap();
        let ProfileState::V3(state) = ProfileState::load(&path)
            .map_err(LoadError::into_error)
            .unwrap()
        else {
            panic!("expected v3");
        };
        let view = ChainedView::new(state.as_ref(), None);
        assert_eq!(view.schema_version(), V3_SCHEMA_VERSION);
        assert_eq!(view.revision(), 0);
        assert_eq!(view.disks().unwrap().len(), disk_count);
        assert_eq!(view.pools().unwrap().len(), pool_count);
        assert_eq!(view.volumes().unwrap().len(), pool_count);
        assert!(view.jobs().unwrap().is_empty());
        assert_eq!(view.users().unwrap().len(), pool_count);
        assert_eq!(view.groups().unwrap().len(), 2 * pool_count);
        assert_eq!(
            state.next_uid,
            4 + disk_count as u64 + 2 * pool_count as u64
        );

        for (slot, disk) in (1..).zip(view.disks().unwrap()) {
            assert_eq!(disk.slot, slot);
            assert_eq!(disk.uid, u64::from(slot) + 3);
            assert_eq!(disk.id, format!("disk{slot}"));
            if seed == "bare-4bay" || slot == 4 {
                assert_eq!((disk.status, disk.pool), (DiskStatus::Unused, None));
            }
        }
        if let Some(status) = status {
            let pool = view.pool("POOL1").unwrap().unwrap();
            let volume = view.volume("VOLUME1").unwrap().unwrap();
            assert_eq!(pool.uid, 8);
            assert_eq!(pool.status, status);
            assert_eq!(pool.raid, Raid::Raid5);
            assert_eq!(pool.disks, [4, 5, 6]);
            assert_eq!((volume.uid, volume.pool), (9, 8));
            assert!(view.volume_exists("VoLuMe1"));
            let disk2 = view.disk("disk2").unwrap().unwrap();
            if status == PoolStatus::Degraded {
                assert_eq!(
                    (disk2.status, disk2.health),
                    (DiskStatus::Failed, DiskHealth::Failing)
                );
                assert_eq!(volume.used_bytes * 100, volume.size_bytes * 92);
            } else {
                assert_eq!(
                    (disk2.status, disk2.health),
                    (DiskStatus::InPool, DiskHealth::Healthy)
                );
                assert!(volume.used_bytes * 100 < volume.size_bytes * 80);
            }
        }
    }

    for seed in ["bare-4bay", "home-4bay-degraded", "wrong"] {
        assert!(StateV2::seed(seed, Map::new()).is_err());
    }
    assert!(StateV3::seed("wrong", Map::new()).is_err());
}

#[test]
fn flat_versioned_wire_rejects_unexpected_and_missing_storage_fields() {
    let fixture = Fixture::new("v3-wire");
    let path = fixture.path().join("state.json");
    let v2 = serde_json::to_value(StateV2::seed("home-4bay", Map::new()).unwrap()).unwrap();
    let v3 = serde_json::to_value(StateV3::seed("home-4bay", Map::new()).unwrap()).unwrap();
    assert_eq!(v2["volumes"], json!(["volume1"]));
    assert!(v3["volumes"][0].is_object());
    for field in ["disks", "pools", "jobs"] {
        assert!(v2.get(field).is_none());
        assert!(v3[field].is_array());
        let mut legacy = v2.clone();
        legacy[field] = json!([]);
        assert_corrupt(&path, &legacy, field);

        let mut current = v3.clone();
        current.as_object_mut().unwrap().remove(field).unwrap();
        assert_corrupt(&path, &current, field);
    }
    let mut nested = v3.clone();
    nested["storage"] = json!({});
    assert_corrupt(&path, &nested, "unknown top-level field");

    let mut duplicate = serde_json::to_string(&v3).unwrap();
    duplicate.insert_str(1, "\"jobs\":[],");
    fs::write(&path, duplicate).unwrap();
    assert!(matches!(
        ProfileState::load(&path),
        Err(LoadError::Corrupt(_))
    ));

    persist_state(&path, &v3, Default::default()).unwrap();
    assert!(matches!(
        ProfileState::load_supported(&path, V2_SCHEMA_VERSION),
        Err(LoadError::NewerVersion {
            found: V3_SCHEMA_VERSION,
            supported: V2_SCHEMA_VERSION
        })
    ));
}

#[test]
fn damaged_resource_relationships_leave_fixture_bytes_unchanged() {
    let fixture = Fixture::new("v3-invalid");
    let path = fixture.path().join("state.json");
    let mut state = StateV3::seed("home-4bay", Map::new()).unwrap();
    let uid = state.allocate_uid().unwrap();
    state.shares.push(ShareV2 {
        uid,
        name: Name::new("Shared").unwrap(),
        volume: "VOLUME1".into(),
        description: None,
    });
    state
        .validate(&path)
        .map_err(LoadError::into_error)
        .unwrap();

    let baseline = serde_json::to_value(state).unwrap();
    for (pointer, value) in [
        ("/next_uid", json!(uid)),
        ("/shares/0/volume", json!("missing")),
        ("/disks/1/uid", json!(4)),
        ("/disks/1/id", json!("disk1")),
        ("/disks/1/slot", json!(1)),
        ("/disks/1/status", json!("unused")),
        ("/disks/1/pool", json!(7)),
        ("/disks/1/status", json!("rebuilding")),
        ("/pools/0/disks", json!([4, 5, 5])),
        ("/pools/0/disks", json!([4, 5])),
        ("/pools/0/status", json!("degraded")),
        ("/pools/0/size_bytes", json!(8_000_000_000_001_u64)),
        ("/volumes/0/pool", json!(4)),
        ("/volumes/0/used_bytes", json!(6_000_000_000_001_u64)),
        ("/volumes/0/size_bytes", json!(8_000_000_000_001_u64)),
        ("/audit_head/hash", json!("broken")),
    ] {
        let mut invalid = baseline.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        assert_corrupt(&path, &invalid, pointer);
    }

    let mut detached = baseline.clone();
    detached["disks"][3]["pool"] = json!(8);
    assert_corrupt(&path, &detached, "an unused disk with a pool");

    let mut duplicate = baseline.clone();
    duplicate["next_uid"] = json!(uid + 2);
    let mut second = duplicate["volumes"][0].clone();
    second["name"] = json!("VOLUME1");
    second["uid"] = json!(uid + 1);
    second["size_bytes"] = json!(3_000_000_000_000_u64);
    second["used_bytes"] = json!(0);
    duplicate["volumes"].as_array_mut().unwrap().push(second);
    assert_corrupt(&path, &duplicate, "duplicate volume name");
    duplicate["volumes"][1]["name"] = json!("volume2");
    assert_corrupt(&path, &duplicate, "combined over-allocation");

    let mut independent_health = baseline;
    independent_health["disks"][1]["health"] = json!("failing");
    persist_state(&path, &independent_health, Default::default()).unwrap();
    assert!(matches!(ProfileState::load(&path), Ok(ProfileState::V3(_))));
}

#[test]
fn repair_membership_and_running_claims_are_validated_on_load() {
    let fixture = Fixture::new("v3-repair");
    let path = fixture.path().join("state.json");
    let mut state = StateV3::seed("home-4bay-degraded", Map::new()).unwrap();
    state.storage.disks[1].pool = None;
    state.storage.disks[3].pool = Some(8);
    state.storage.disks[3].status = DiskStatus::Rebuilding;
    state.storage.pools[0].disks[1] = 7;
    state.storage.pools[0].status = PoolStatus::Repairing;
    state.revision = 1;
    state.time_floor = 10;
    let mut repair = job(state.allocate_uid().unwrap(), 8, REPAIR_CAPABILITY);
    repair.claims = vec![8, 4, 5, 6, 7, 9];
    repair.repair = Some(JobRepair {
        pool: 8,
        slot: 1,
        failed_disk: 5,
        replacement: 7,
        pool_size_bytes: state.storage.pools[0].size_bytes,
        replacement_size_bytes: state.storage.disks[3].size_bytes,
    });
    state.storage.jobs.push(repair);
    let baseline = serde_json::to_value(state).unwrap();
    persist_state(&path, &baseline, Default::default()).unwrap();
    assert!(matches!(ProfileState::load(&path), Ok(ProfileState::V3(_))));

    for (pointer, value) in [
        ("/jobs/0/id", json!(8)),
        ("/jobs/0/claims/1", json!(50)),
        ("/jobs/0/claims", json!([8, 4, 5, 6, 7])),
        ("/jobs/0/repair/slot", json!(0)),
        ("/jobs/0/repair/replacement", json!(4)),
        ("/jobs/0/repair/pool_size_bytes", json!(1)),
        ("/jobs/0/started_rev", json!(9)),
        ("/jobs/0/duration_secs", json!(u64::MAX)),
        ("/jobs/0/phase", json!("cancelled")),
        ("/pools/0/status", json!("healthy")),
    ] {
        let mut invalid = baseline.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        assert_corrupt(&path, &invalid, pointer);
    }
    let mut busy = baseline;
    busy["revision"] = json!(2);
    busy["next_uid"] = json!(12);
    let mut smart = job(11, 4, "storage.smart.test");
    smart.started_rev = 2;
    busy["jobs"].as_array_mut().unwrap().push(json!(smart));
    assert_corrupt(&path, &busy, "two running Jobs claim the same disk");
}

#[test]
fn completed_job_claims_outlive_deleted_resources() {
    let fixture = Fixture::new("v3-job-history");
    let path = fixture.path().join("state.json");
    let mut state = StateV3::seed("empty", Map::new()).unwrap();
    let removed = state.allocate_uid().unwrap();
    let mut job = job(state.allocate_uid().unwrap(), removed, "storage.smart.test");
    job.phase = JobPhase::Succeeded;
    job.finished_at = Some(15);
    job.finished_rev = Some(2);
    job.progress_pct = Some(100);
    state.revision = 2;
    state.time_floor = 15;
    state.storage.jobs.push(job);
    let baseline = serde_json::to_value(state).unwrap();
    persist_state(&path, &baseline, Default::default()).unwrap();
    assert!(matches!(ProfileState::load(&path), Ok(ProfileState::V3(_))));

    for (phase, finished_at, duration, progress, valid) in [
        ("cancelled", 14, 5, 80, true),
        ("cancelled", 14, 5, 79, false),
        ("cancelled", 15, 5, 99, false),
        ("cancelled", 10, 0, 99, false),
        ("succeeded", 14, 5, 100, false),
        ("succeeded", 10, 0, 100, true),
        ("failed", 14, 5, 80, false),
        ("failed", 15, 5, 99, true),
        ("failed", 15, 5, 98, false),
    ] {
        let mut fixture = baseline.clone();
        fixture["jobs"][0]["phase"] = json!(phase);
        fixture["jobs"][0]["finished_at"] = json!(finished_at);
        fixture["jobs"][0]["duration_secs"] = json!(duration);
        fixture["jobs"][0]["progress_pct"] = json!(progress);
        if valid {
            persist_state(&path, &fixture, Default::default()).unwrap();
            assert!(matches!(ProfileState::load(&path), Ok(ProfileState::V3(_))));
        } else {
            assert_corrupt(&path, &fixture, phase);
        }
    }
    let mut invalid = baseline;
    invalid["jobs"][0]
        .as_object_mut()
        .unwrap()
        .remove("finished_rev");
    assert_corrupt(
        &path,
        &invalid,
        "terminal Job without a completion revision",
    );
}

#[test]
fn terminal_job_count_excludes_running_jobs_and_cannot_exceed_retention() {
    let fixture = Fixture::new("v3-retention");
    let path = fixture.path().join("state.json");
    let mut state = StateV3::seed("bare-4bay", Map::new()).unwrap();
    let removed = state.allocate_uid().unwrap();
    for _ in 0..MAX_TERMINAL_JOBS {
        let mut finished = job(state.allocate_uid().unwrap(), removed, SMART_CAPABILITY);
        finished.started_rev = state.revision + 1;
        finished.phase = JobPhase::Succeeded;
        finished.finished_at = Some(15);
        finished.finished_rev = Some(state.revision + 2);
        finished.progress_pct = Some(100);
        state.revision += 2;
        state.storage.jobs.push(finished);
    }
    let active_disk = state.storage.disks[0].uid;
    let mut running = job(state.allocate_uid().unwrap(), active_disk, SMART_CAPABILITY);
    state.revision += 1;
    state.time_floor = 15;
    running.started_rev = state.revision;
    state.storage.jobs.push(running);
    persist_state(&path, &state, Default::default()).unwrap();
    assert!(matches!(ProfileState::load(&path), Ok(ProfileState::V3(_))));

    let mut extra = job(state.allocate_uid().unwrap(), removed, SMART_CAPABILITY);
    extra.started_rev = state.revision + 1;
    extra.phase = JobPhase::Succeeded;
    extra.finished_at = Some(15);
    extra.finished_rev = Some(state.revision + 2);
    extra.progress_pct = Some(100);
    state.revision += 2;
    state.storage.jobs.push(extra);
    assert_corrupt(
        &path,
        &serde_json::to_value(state).unwrap(),
        "too many terminal Jobs",
    );
}

fn job(id: Uid, target: Uid, capability: &str) -> Job {
    Job {
        id,
        capability: capability.into(),
        input: json!({}),
        target,
        claims: vec![target],
        phase: JobPhase::Running,
        started_at: 10,
        duration_secs: 5,
        started_by: Caller {
            via: Via::Cli,
            os_user: "fixture".into(),
        },
        start_request_id: "fixture-start".into(),
        started_rev: 1,
        approval: None,
        repair: None,
        finished_at: None,
        finished_rev: None,
        progress_pct: None,
        error: None,
    }
}

fn assert_corrupt(path: &Path, value: &Value, case: &str) {
    let bytes = serde_json::to_vec(value).unwrap();
    fs::write(path, &bytes).unwrap();
    assert!(
        matches!(ProfileState::load(path), Err(LoadError::Corrupt(_))),
        "{case}"
    );
    assert_eq!(fs::read(path).unwrap(), bytes, "{case}");
}
