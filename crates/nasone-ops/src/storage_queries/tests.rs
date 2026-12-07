use std::sync::Arc;

use nasone_core::backend::{Backend, BackendInfo, WriteAttempt, WriteError, WriteOutcome};
use nasone_core::domain::{JobPhase, Revision, Share, ShareV2, StateProbe};
use nasone_core::envelope::Envelope;
use nasone_core::invoke::{
    Actor, ActorKind, FixedClock, InvokeRequest, Invoker, LocalInvoker, Via,
};
use nasone_core::policy::{Profile, ResolvedProfile};
use serde_json::{Value, json};

use super::*;

struct Snapshot {
    schema_version: u32,
    time_floor: u64,
    disks: Vec<Disk>,
    pools: Vec<Pool>,
    volumes: Vec<Volume>,
    shares: Vec<ShareV2>,
    jobs: Vec<Job>,
}

impl View for Snapshot {
    fn revision(&self) -> Revision {
        19
    }

    fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn shares(&self) -> &[Share] {
        &[]
    }

    fn volume_exists(&self, name: &str) -> bool {
        self.volume(name).unwrap().is_some()
    }

    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.shares)
    }

    fn disks(&self) -> Result<&[Disk], NasError> {
        Ok(&self.disks)
    }

    fn pools(&self) -> Result<&[Pool], NasError> {
        Ok(&self.pools)
    }

    fn volumes(&self) -> Result<&[Volume], NasError> {
        Ok(&self.volumes)
    }

    fn jobs(&self) -> Result<&[Job], NasError> {
        Ok(&self.jobs)
    }

    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(self.time_floor)
    }
}

impl Backend for Snapshot {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "query-test",
            simulated: true,
            supported: &[
                "job.get",
                "job.list",
                "storage.disk.get",
                "storage.disk.list",
                "storage.pool.get",
                "storage.pool.list",
                "storage.smart.get",
                "storage.volume.get",
                "storage.volume.list",
            ],
        }
    }

    fn probe(&self) -> StateProbe {
        panic!("queries use the locked view")
    }

    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("queries do not initialize state")
    }

    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        f(self)
    }

    fn read_locked(
        &self,
        f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>,
    ) -> Result<(), NasError> {
        f(self)
    }

    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("queries do not write state")
    }
}

fn fixture() -> Snapshot {
    let disk = |uid, id, slot, status, pool, health| {
        serde_json::from_value(json!({
            "uid":uid, "id":id, "slot":slot, "model":"Mock 1 TB", "serial":format!("mock-{uid}"),
            "size_bytes":100, "status":status, "pool":pool, "health":health,
            "smart":{"temperature_c":20, "power_on_hours":40, "reallocated_sectors":0, "pending_sectors":2},
            "last_test":{"kind":"short", "result":"passed", "finished_at":96}
        }))
        .unwrap()
    };
    let job = |id, capability, claims: &[u64], started_rev| {
        serde_json::from_value(json!({
            "id":id, "capability":capability, "target":claims[0], "claims":claims,
            "phase":"running", "input":{}, "started_at":100, "duration_secs":10,
            "started_rev":started_rev, "started_by":{"via":"cli", "os_user":"operator"},
            "start_request_id":format!("job-request-{id}")
        }))
        .unwrap()
    };
    let mut earlier: Job = job(30, "storage.smart.test", &[3], 5);
    earlier.phase = JobPhase::Succeeded;
    earlier.started_at = 80;
    earlier.finished_at = Some(90);
    earlier.finished_rev = Some(17);
    earlier.progress_pct = Some(100);
    let mut later = earlier.clone();
    later.id = 31;
    later.started_rev = 6;
    later.finished_rev = Some(16);
    let mut repair: Job = job(32, "storage.pool.repair", &[20, 1, 2, 4], 18);
    repair.repair = Some(
        serde_json::from_value(json!({
            "pool":20, "slot":0, "failed_disk":4, "replacement":2,
            "pool_size_bytes":100, "replacement_size_bytes":100
        }))
        .unwrap(),
    );
    let mut smart: Job = job(33, "storage.smart.test", &[3], 19);
    smart.started_at = 105;
    smart.duration_secs = 0;

    Snapshot {
        schema_version: 3,
        time_floor: 105,
        disks: vec![
            disk(3, "disk3", 3, "unused", None, "healthy"),
            disk(2, "disk2", 2, "rebuilding", Some(20), "healthy"),
            disk(1, "disk1", 1, "in_pool", Some(20), "failing"),
            disk(4, "disk4", 4, "failed", None, "failing"),
        ],
        pools: serde_json::from_value(json!([
            {"uid":20,"name":"Pool-A","raid":"raid1","disks":[2,1],"status":"repairing","size_bytes":100},
        ]))
        .unwrap(),
        volumes: serde_json::from_value(json!([
            {"uid":22,"name":"Vol-B","pool":20,"fs":"ext4","size_bytes":40,"used_bytes":10},
            {"uid":21,"name":"Vol-A","pool":20,"fs":"btrfs","size_bytes":25,"used_bytes":20},
        ]))
        .unwrap(),
        shares: serde_json::from_value(json!([
            {"uid":25, "name":"media", "volume":"VOL-a"},
            {"uid":26, "name":"docs", "volume":"Vol-A"},
            {"uid":27, "name":"backup", "volume":"Vol-B"},
        ]))
        .unwrap(),
        jobs: vec![earlier, repair, later, smart],
    }
}

fn registry() -> Registry {
    let mut registry = Registry::new();
    register(&mut registry).unwrap();
    registry
}

fn invoker(backend: Arc<Snapshot>, clock_secs: u64) -> LocalInvoker {
    LocalInvoker::new(
        Arc::new(registry()),
        backend,
        ResolvedProfile {
            profile: Profile::builtin_default(),
            config_error: None,
        },
    )
    .with_clock(Arc::new(FixedClock::from_unix_ms(clock_secs * 1000)))
}

fn call(invoker: &LocalInvoker, capability: &str, input: Value) -> Envelope {
    invoker.invoke(InvokeRequest::new(
        capability,
        input,
        Actor::new(ActorKind::Agent, "query-test", Via::Cli),
    ))
}

fn data(invoker: &LocalInvoker, capability: &str, input: Value) -> Value {
    let envelope = call(invoker, capability, input);
    assert!(envelope.ok, "{capability}: {:?}", envelope.error);
    assert_eq!(envelope.meta.revision, Some(19));
    envelope.data.unwrap()
}

#[test]
fn all_nine_are_read_only_with_transport_positional_names() {
    let registry = registry();
    let expected = [
        ("job.get", &["id"][..]),
        ("job.list", &[][..]),
        ("storage.disk.get", &["id"][..]),
        ("storage.disk.list", &[][..]),
        ("storage.pool.get", &["name"][..]),
        ("storage.pool.list", &[][..]),
        ("storage.smart.get", &["disk"][..]),
        ("storage.volume.get", &["name"][..]),
        ("storage.volume.list", &[][..]),
    ];
    assert_eq!(registry.iter().count(), expected.len());
    for (id, positional) in expected {
        let cap = registry.get(id).unwrap();
        assert_eq!(cap.spec().risk, Risk::Read);
        assert!(cap.spec().idempotent);
        assert!(!cap.starts_job());
        assert_eq!(cap.spec().positional, positional);
    }
}

#[test]
fn storage_queries_project_committed_metadata_in_stable_order() {
    let backend = Arc::new(fixture());
    let invoker = invoker(Arc::clone(&backend), 110);
    let disks = data(&invoker, "storage.disk.list", json!({}));
    let disk1 = data(&invoker, "storage.disk.get", json!({"id":"disk1"}));
    assert_eq!(disk1["disk"], disks["disks"][0]);
    assert_eq!(disks["disks"][1]["id"], "disk2");
    assert_eq!(disk1["disk"]["health"], "failing");
    assert_eq!(disk1["disk"]["status"], "in_pool");
    assert_eq!(disk1["disk"]["pool"], 20);
    assert!(disk1["disk"].get("smart").is_none());
    assert!(disks["disks"][2].get("pool").is_none());

    let smart = data(&invoker, "storage.smart.get", json!({"disk":"disk3"}));
    assert_eq!(smart["smart"]["pending_sectors"], 2);
    assert_eq!(smart["last_test"]["finished_at"], 96);
    assert_eq!(smart["last_test"]["result"], "passed");

    let pools = data(&invoker, "storage.pool.list", json!({}));
    let pool = data(&invoker, "storage.pool.get", json!({"name":"pOol-a"}));
    assert_eq!(pool["pool"], pools["pools"][0]);
    assert_eq!(pool["pool"]["name"], "Pool-A");
    assert_eq!(pool["pool"]["disks"], json!([2, 1]));
    assert_eq!(pool["pool"]["allocated_bytes"], 65);
    assert_eq!(pool["pool"]["status"], "repairing");
    assert_eq!(pool["pool"]["job_id"], 32);

    let volumes = data(&invoker, "storage.volume.list", json!({}));
    let volume = data(&invoker, "storage.volume.get", json!({"name":"VOL-a"}));
    assert_eq!(volume["volume"], volumes["volumes"][0]);
    assert_eq!(volumes["volumes"][1]["name"], "Vol-B");
    assert_eq!(volume["volume"]["pool"], 20);
    assert_eq!(volume["volume"]["share_count"], 2);
    assert_eq!(volume["volume"]["status"], "degraded");

    assert_eq!(backend.jobs[1].phase, JobPhase::Running);
    assert_eq!(
        backend.pools[0].status,
        nasone_core::domain::PoolStatus::Repairing
    );
    assert_eq!(backend.time_floor, 105);
}

#[test]
fn jobs_use_effective_snapshot_time_and_keep_due_jobs_running() {
    let backend = Arc::new(fixture());
    let at_deadline = invoker(Arc::clone(&backend), 110);
    let active = data(&at_deadline, "job.list", json!({}));
    let jobs = active["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[0]["id"], 33);
    assert_eq!(jobs[0]["observed"]["progress_pct"], 100);
    assert_eq!(jobs[1]["id"], 32);
    let job = data(&at_deadline, "job.get", json!({"id":32}));
    assert_eq!(job["job"], jobs[1]);
    assert_eq!(job["job"]["phase"], "running");
    assert_eq!(job["job"]["start_request_id"], "job-request-32");
    assert_eq!(
        job["job"]["observed"],
        json!({
            "progress_pct":100, "due":true, "eta_secs":0, "observed_at":110
        })
    );
    assert!(job["job"].get("progress_pct").is_none());
    assert!(job["job"].get("finished_at").is_none());

    let after_rollback = invoker(backend, 102);
    let job = data(&after_rollback, "job.get", json!({"id":32}));
    assert_eq!(
        job["job"]["observed"],
        json!({
            "progress_pct":50, "due":false, "eta_secs":5, "observed_at":105
        })
    );
}

#[test]
fn all_jobs_support_origin_filter_and_finish_revision_order() {
    let invoker = invoker(Arc::new(fixture()), 115);
    let data = data(
        &invoker,
        "job.list",
        json!({"state":"all","capability":"storage.smart.test"}),
    );
    let jobs = data["jobs"].as_array().unwrap();
    let ids: Vec<_> = jobs.iter().map(|job| job["id"].as_u64().unwrap()).collect();
    assert_eq!(ids, [33, 30, 31]);
    assert_eq!(jobs[1]["started_by"]["os_user"], "operator");
    assert_eq!(jobs[1]["finished_at"], jobs[2]["finished_at"]);
    assert_eq!(jobs[1]["finished_rev"], 17);
    assert_eq!(jobs[2]["finished_rev"], 16);
    assert_eq!(jobs[1]["progress_pct"], 100);
}

#[test]
fn invalid_and_missing_inputs_report_errors() {
    let invoker = invoker(Arc::new(fixture()), 110);
    for (id, args, code) in [
        ("storage.disk.get", json!({"id":" "}), ErrorCode::Validation),
        (
            "storage.disk.get",
            json!({"id":"disk-absent"}),
            ErrorCode::NotFound,
        ),
        (
            "storage.smart.get",
            json!({"disk":1}),
            ErrorCode::Validation,
        ),
        (
            "storage.pool.get",
            json!({"name":"a/../b"}),
            ErrorCode::Validation,
        ),
        (
            "storage.pool.get",
            json!({"name":"Pool-B"}),
            ErrorCode::NotFound,
        ),
        (
            "storage.volume.get",
            json!({"name":"Vol-C"}),
            ErrorCode::NotFound,
        ),
        (
            "job.list",
            json!({"state":"running"}),
            ErrorCode::Validation,
        ),
        (
            "job.list",
            json!({"capability":"invalid"}),
            ErrorCode::Validation,
        ),
        ("job.list", json!({"name":"extra"}), ErrorCode::Validation),
        ("job.get", json!({"id":-1}), ErrorCode::Validation),
        ("job.get", json!({"id":29}), ErrorCode::NotFound),
    ] {
        let error = call(&invoker, id, args).error.unwrap();
        assert_eq!(error.code, code, "{id}: {error:?}");
    }
}

#[test]
fn every_query_requires_v3_before_projecting_data() {
    for version in [1, 2] {
        let mut snapshot = fixture();
        snapshot.schema_version = version;
        let invoker = invoker(Arc::new(snapshot), 110);
        for cap in registry().iter() {
            let args = serde_json::from_str(cap.spec().examples[0].args).unwrap();
            let error = call(&invoker, cap.id(), args).error.unwrap();
            assert_eq!(error.code, ErrorCode::StateVersion, "{}", cap.id());
            assert_eq!(error.details["direction"], "older");
            assert_eq!(error.details["found"], version);
            assert_eq!(error.details["supported"], 3);
        }
    }
}
