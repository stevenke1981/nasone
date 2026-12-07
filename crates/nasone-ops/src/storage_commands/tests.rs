use std::sync::{Arc, Mutex};

use nasone_core::backend::{
    AuditTailStatus, Backend, BackendInfo, ConsumedNonce, RefusalOutcome, StateProbe,
    V3WriteAttempt, V3WriteDecision, V3WriteOutcome, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobPhase, Revision, Share, ShareV2, SmartAttributes,
    SmartTest, SmartTestKind, SmartTestResult,
};
use nasone_core::envelope::Envelope;
use nasone_core::invoke::{
    Actor, ActorKind, Approval, FixedClock, InvokeRequest, Invoker, LocalInvoker, Via,
};
use nasone_core::policy::{Profile, ResolvedProfile};
use nasone_core::registry::Handler;
use nasone_core::token::{self, Caller, TokenKey};

use super::*;

#[derive(Clone)]
struct Storage {
    disks: Vec<Disk>,
    pools: Vec<Pool>,
    volumes: Vec<Volume>,
    shares: Vec<ShareV2>,
    jobs: Vec<Job>,
    next_uid: Uid,
    revision: Revision,
    nonces: Vec<ConsumedNonce>,
}

impl Default for Storage {
    fn default() -> Self {
        Self {
            disks: (1..=4)
                .map(|id| Disk {
                    uid: id + 10,
                    id: format!("disk{id}"),
                    slot: u32::try_from(id).unwrap(),
                    model: "Test Disk".into(),
                    serial: format!("SN{id}"),
                    size_bytes: 1000 * id,
                    status: DiskStatus::Unused,
                    pool: None,
                    health: DiskHealth::Healthy,
                    smart: SmartAttributes {
                        temperature_c: 36,
                        power_on_hours: 21,
                        reallocated_sectors: 0,
                        pending_sectors: 0,
                    },
                    last_test: None,
                })
                .collect(),
            pools: vec![],
            volumes: vec![],
            shares: vec![],
            jobs: vec![],
            next_uid: 100,
            revision: 1,
            nonces: vec![],
        }
    }
}

impl View for Storage {
    fn revision(&self) -> Revision {
        self.revision
    }
    fn shares(&self) -> &[Share] {
        panic!("v3 uses UID-based share projection")
    }
    fn volume_exists(&self, _: &str) -> bool {
        panic!("v3 resolves the volume object")
    }
    fn schema_version(&self) -> u32 {
        3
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
    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.shares)
    }
    fn key_generation(&self) -> Result<u64, NasError> {
        Ok(1)
    }
    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(100)
    }
    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        Ok(AuditTailStatus::Valid)
    }
    fn token_key(&self) -> Result<TokenKey, NasError> {
        Ok(key())
    }
    fn consumed_nonce(&self, nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        Ok(self.nonces.iter().find(|record| record.nonce == nonce))
    }
}

impl Txn for Storage {
    fn create_share(&mut self, _: Share) -> Result<(), NasError> {
        panic!("v3 stages a share UID")
    }
    fn create_share_v2(&mut self, share: Share) -> Result<ShareV2, NasError> {
        let created = ShareV2 {
            uid: self.allocate_uid()?,
            name: share.name,
            volume: share.volume,
            description: share.description,
        };
        self.shares.push(created.clone());
        Ok(created)
    }
    fn allocate_uid(&mut self) -> Result<Uid, NasError> {
        let uid = self.next_uid;
        self.next_uid += 1;
        Ok(uid)
    }
    fn update_disk(&mut self, disk: Disk) -> Result<(), NasError> {
        let existing = self.disks.iter_mut().find(|d| d.uid == disk.uid).unwrap();
        *existing = disk;
        Ok(())
    }
    fn create_pool(&mut self, pool: Pool) -> Result<(), NasError> {
        self.pools.push(pool);
        Ok(())
    }
    fn delete_pool(&mut self, uid: Uid) -> Result<(), NasError> {
        self.pools.retain(|pool| pool.uid != uid);
        Ok(())
    }
    fn create_volume(&mut self, volume: Volume) -> Result<(), NasError> {
        self.volumes.push(volume);
        Ok(())
    }
    fn delete_volume(&mut self, uid: Uid) -> Result<(), NasError> {
        self.volumes.retain(|volume| volume.uid != uid);
        Ok(())
    }
    fn advance_time_floor(&mut self, _: u64) -> Result<(), NasError> {
        Ok(())
    }
    fn consume_nonce(&mut self, record: ConsumedNonce) -> Result<(), NasError> {
        self.nonces.push(record);
        Ok(())
    }
}

struct StorageBackend(Mutex<Storage>);

impl Backend for StorageBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "test",
            simulated: true,
            supported: &[
                "storage.pool.create",
                "storage.pool.delete",
                "storage.volume.create",
                "storage.volume.delete",
                "share.create",
            ],
        }
    }
    fn probe(&self) -> StateProbe {
        StateProbe::Healthy {
            revision: self.0.lock().unwrap().revision,
        }
    }
    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("fixture is initialized")
    }
    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        f(&*self.0.lock().unwrap())
    }
    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("v3 uses write_v3")
    }
    fn write_v3(&self, attempt: V3WriteAttempt<'_>) -> Result<V3WriteOutcome, WriteError> {
        let mut state = self.0.lock().unwrap();
        match attempt {
            V3WriteAttempt::DryRun(plan) => {
                plan(&*state).map_err(WriteError::Uncommitted)?;
                Ok(V3WriteOutcome::Planned(state.revision))
            }
            V3WriteAttempt::Commit(apply) => {
                let mut staged = state.clone();
                match apply(&mut staged).map_err(WriteError::Uncommitted)? {
                    V3WriteDecision::Commit { .. } => {
                        staged.revision += 1;
                        *state = staged;
                        Ok(V3WriteOutcome::Committed(state.revision))
                    }
                    V3WriteDecision::Refuse(refusal) => {
                        let (error, _) = refusal.into_parts();
                        assert_eq!(error.reason(), Some(reason::STATE_CHANGED));
                        Ok(V3WriteOutcome::Refused {
                            error,
                            audit: RefusalOutcome::Recorded,
                        })
                    }
                    V3WriteDecision::Unchanged => Ok(V3WriteOutcome::Unchanged(state.revision)),
                }
            }
        }
    }
}

fn key() -> TokenKey {
    TokenKey::new(1, [87; 32])
}

fn profile() -> Profile {
    Profile {
        max_risk: Risk::Destructive,
        ..Profile::builtin_default()
    }
}

fn registry() -> Registry {
    let mut registry = Registry::new();
    register(&mut registry).unwrap();
    crate::shares::register(&mut registry).unwrap();
    registry
}

fn fixture() -> (Arc<StorageBackend>, LocalInvoker) {
    let backend = Arc::new(StorageBackend(Mutex::new(Storage::default())));
    let invoker = LocalInvoker::new(
        Arc::new(registry()),
        backend.clone(),
        ResolvedProfile {
            profile: profile(),
            config_error: None,
        },
    )
    .with_clock(Arc::new(FixedClock::from_unix_ms(100_000)))
    .with_max_risk(Risk::Destructive)
    .with_os_user("storage-test");
    (backend, invoker)
}

fn request(id: &str, input: Value) -> InvokeRequest {
    InvokeRequest::new(
        id,
        input,
        Actor::new(ActorKind::Agent, "storage-test", Via::Cli),
    )
}

fn preview(invoker: &LocalInvoker, id: &str, input: &Value) -> String {
    let response = invoker.invoke(request(id, input.clone()).with_dry_run(Some(true)));
    assert!(response.ok, "{:?}", response.error);
    response.plan.unwrap().confirmation.unwrap().token
}

fn redeem(invoker: &LocalInvoker, id: &str, input: &Value, token: &str) -> Envelope {
    invoker.invoke(
        request(id, input.clone())
            .with_confirm_token(token)
            .with_approval(Approval::terminal("test user")),
    )
}

fn commit(invoker: &LocalInvoker, id: &str, input: &Value) -> Value {
    let result = redeem(invoker, id, input, &preview(invoker, id, input));
    assert!(result.ok, "{:?}", result.error);
    result.data.unwrap()
}

fn approved_basis_fingerprint(invoker: &LocalInvoker, id: &str, input: &Value) -> String {
    token::verify(&key(), &preview(invoker, id, input))
        .unwrap()
        .fp
}

fn claim(id: Uid, target: Uid) -> Job {
    Job {
        id,
        capability: "storage.smart.test".into(),
        target,
        claims: vec![target],
        input: json!({}),
        phase: JobPhase::Running,
        started_at: 95,
        duration_secs: 1,
        started_by: Caller {
            via: Via::Cli,
            os_user: "storage-test".into(),
        },
        start_request_id: "test".into(),
        started_rev: 1,
        approval: None,
        repair: None,
        finished_at: None,
        finished_rev: None,
        progress_pct: None,
        error: None,
    }
}

#[test]
fn raid10_approval_and_commit_use_input_order_and_smallest_member() {
    let (backend, invoker) = fixture();
    let args = json!({"name":"Mirror","raid":"raid10","disks":["disk4","disk2","disk1","disk3"]});
    let token = preview(&invoker, "storage.pool.create", &args);
    let payload = token::verify(&key(), &token).unwrap();
    let facts = payload.summary.facts;
    let values = |key: &str| {
        facts
            .iter()
            .filter(|fact| fact.k == key)
            .map(|fact| fact.v.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(values("target.name_key"), ["mirror"]);
    assert_eq!(
        values("target.disks.id"),
        ["disk4", "disk2", "disk1", "disk3"]
    );
    assert_eq!(values("target.disks.raid_slot"), ["0", "1", "2", "3"]);
    assert_eq!(values("dependents.disks.slot"), ["4", "2", "1", "3"]);
    assert_eq!(values("dependents.disks.last_test"), ["(none)"; 4]);
    assert_eq!(values("semantics.mirror_pairs.first"), ["disk4", "disk1"]);
    assert_eq!(values("semantics.mirror_pairs.second"), ["disk2", "disk3"]);
    assert_eq!(values("semantics.tolerable_failed_disks_per_mirror"), ["1"]);
    assert_eq!(values("semantics.usable_bytes"), ["2000"]);
    assert_eq!(
        values("semantics.wiped"),
        ["disk4", "disk2", "disk1", "disk3"]
    );
    assert!(facts.len() > 20);
    assert_eq!(payload.summary.data_loss, DataLoss::Certain);
    let output = redeem(&invoker, "storage.pool.create", &args, &token)
        .data
        .unwrap();
    assert_eq!(output["pool"]["disks"], json!([14, 12, 11, 13]));
    assert_eq!(output["pool"]["size_bytes"], 2000);
    let state = backend.0.lock().unwrap();
    assert_eq!(state.nonces.len(), 1);
    assert!(
        state
            .disks
            .iter()
            .all(|disk| disk.status == DiskStatus::InPool && disk.pool == Some(100))
    );
}

#[test]
fn failed_geometry_duplicate_members_and_unavailable_disks_have_domain_errors() {
    let (backend, invoker) = fixture();
    backend.0.lock().unwrap().disks[3].health = DiskHealth::Failing;
    for (raid, disks, code, why) in [
        (
            "raid10",
            json!(["disk1", "disk2", "disk3"]),
            ErrorCode::Precondition,
            Some(reason::RAID_DISK_COUNT),
        ),
        (
            "raid1",
            json!(["disk1", "disk1"]),
            ErrorCode::Validation,
            None,
        ),
        ("basic", json!(["unknown"]), ErrorCode::NotFound, None),
        (
            "basic",
            json!(["disk4"]),
            ErrorCode::Precondition,
            Some(reason::DISK_UNHEALTHY),
        ),
    ] {
        let response = invoker.invoke(
            request(
                "storage.pool.create",
                json!({"name":"Pool","raid":raid,"disks":disks}),
            )
            .with_dry_run(Some(true)),
        );
        let error = response.error.unwrap();
        assert_eq!(error.code, code);
        assert_eq!(error.reason(), why);
    }
    {
        let mut storage = backend.0.lock().unwrap();
        for disk in &mut storage.disks {
            disk.size_bytes = MAX_STORAGE_BYTES;
        }
    }
    let error = invoker
        .invoke(
            request(
                "storage.pool.create",
                json!({"name":"Pool","raid":"raid5","disks":["disk1","disk2","disk3"]}),
            )
            .with_dry_run(Some(true)),
        )
        .error
        .unwrap();
    assert_eq!(error.code, ErrorCode::Validation);
    assert_eq!(backend.0.lock().unwrap().next_uid, 100);
}

#[test]
fn busy_tokens_remain_usable_after_a_no_change_settlement_and_stale_after_smart_changes() {
    let (backend, invoker) = fixture();
    let args = json!({"name":"Store","raid":"raid1","disks":["disk2","disk1"]});
    let token = preview(&invoker, "storage.pool.create", &args);
    {
        let mut storage = backend.0.lock().unwrap();
        // Both Jobs are already due and still claim their resources. The lowest ID wins.
        storage.jobs = vec![claim(94, 12), claim(90, 11)];
    }
    let error = redeem(&invoker, "storage.pool.create", &args, &token)
        .error
        .unwrap();
    assert_eq!(error.reason(), Some(reason::RESOURCE_BUSY));
    assert_eq!(error.details["job_id"], 90);
    {
        let mut storage = backend.0.lock().unwrap();
        assert!(storage.nonces.is_empty());
        for job in &mut storage.jobs {
            job.phase = JobPhase::Succeeded;
        }
        storage.revision += 1;
        // A non-displayed counter and unrelated disk state do not bind approval.
        storage.disks[0].smart.temperature_c = 42;
        storage.disks[3].health = DiskHealth::Failing;
    }
    assert!(redeem(&invoker, "storage.pool.create", &args, &token).ok);

    let args = json!({"name":"Other","raid":"basic","disks":["disk3"]});
    let token = preview(&invoker, "storage.pool.create", &args);
    backend.0.lock().unwrap().disks[2].last_test = Some(SmartTest {
        kind: SmartTestKind::Short,
        result: SmartTestResult::Passed,
        finished_at: 100,
    });
    let error = redeem(&invoker, "storage.pool.create", &args, &token)
        .error
        .unwrap();
    assert_eq!(error.code, ErrorCode::PlanStale);
    assert_eq!(error.reason(), Some(reason::STATE_CHANGED));
    assert_eq!(backend.0.lock().unwrap().nonces.len(), 1);
    let fresh = preview(&invoker, "storage.pool.create", &args);
    let summary = token::verify(&key(), &fresh).unwrap().summary;
    assert!(
        summary
            .facts
            .iter()
            .any(|fact| fact.k == "dependents.disks.last_test.result" && fact.v == "passed")
    );
}

#[test]
fn approval_fingerprints_cover_displayed_disk_and_volume_content() {
    type Change = (&'static str, fn(&mut Storage));
    let (backend, invoker) = fixture();
    let create = "storage.pool.create";
    let args = json!({"name":"Store","raid":"raid1","disks":["disk2","disk1"]});
    let baseline = backend.0.lock().unwrap().clone();
    let original = approved_basis_fingerprint(&invoker, create, &args);
    let disk_changes: &[Change] = &[
        ("uid", |s| s.disks[1].uid = 19),
        ("physical slot", |s| s.disks[1].slot = 7),
        ("model", |s| s.disks[1].model.push('A')),
        ("serial", |s| s.disks[1].serial.push('A')),
        ("non-minimum capacity", |s| s.disks[1].size_bytes += 1),
        ("health", |s| s.disks[1].health = DiskHealth::Warning),
    ];
    for (label, change) in disk_changes {
        let mut state = baseline.clone();
        change(&mut state);
        *backend.0.lock().unwrap() = state;
        assert_ne!(
            approved_basis_fingerprint(&invoker, create, &args),
            original,
            "{label}"
        );
    }
    *backend.0.lock().unwrap() = baseline;
    backend.0.lock().unwrap().disks.reverse();
    assert_eq!(
        approved_basis_fingerprint(&invoker, create, &args),
        original
    );
    assert_ne!(
        approved_basis_fingerprint(
            &invoker,
            create,
            &json!({"name":"Store","raid":"raid1","disks":["disk1","disk2"]})
        ),
        original
    );

    commit(&invoker, create, &args);
    assert!(
        invoker
            .invoke(request(
                "storage.volume.create",
                json!({"name":"Archive","pool":"Store","size_bytes":100})
            ))
            .ok
    );
    let delete = "storage.volume.delete";
    let args = json!({"name":"archive"});
    let baseline = backend.0.lock().unwrap().clone();
    let original = approved_basis_fingerprint(&invoker, delete, &args);
    let volume_changes: &[Change] = &[
        ("volume UID", |s| s.volumes[0].uid += 1),
        ("volume spelling", |s| {
            s.volumes[0].name = Name::new("ARCHIVE").unwrap()
        }),
        ("filesystem", |s| s.volumes[0].fs = VolumeFs::Ext4),
        ("capacity", |s| s.volumes[0].size_bytes += 1),
        ("used bytes", |s| s.volumes[0].used_bytes += 1),
        ("parent UID", |s| {
            s.pools[0].uid = 98;
            s.volumes[0].pool = 98;
        }),
        ("parent spelling", |s| {
            s.pools[0].name = Name::new("STORE").unwrap()
        }),
    ];
    for (label, change) in volume_changes {
        let mut state = baseline.clone();
        change(&mut state);
        *backend.0.lock().unwrap() = state;
        assert_ne!(
            approved_basis_fingerprint(&invoker, delete, &args),
            original,
            "{label}"
        );
    }
    *backend.0.lock().unwrap() = baseline;
    assert_eq!(
        approved_basis_fingerprint(&invoker, delete, &json!({"name":"ARCHIVE"})),
        original
    );
}

#[test]
fn volume_creation_checks_pool_status_and_capacity_and_allocates_without_shares() {
    let (backend, invoker) = fixture();
    commit(
        &invoker,
        "storage.pool.create",
        &json!({"name":"Store","raid":"basic","disks":["disk1"]}),
    );
    let args = json!({"name":"Archive","pool":"sToRE","size_bytes":1000});
    for condition in [PoolStatus::Failed, PoolStatus::Degraded] {
        backend.0.lock().unwrap().pools[0].status = condition;
        let response =
            invoker.invoke(request("storage.volume.create", args.clone()).with_dry_run(Some(true)));
        if condition == PoolStatus::Failed {
            assert_eq!(response.error.unwrap().reason(), Some(reason::POOL_FAILED));
        } else {
            let plan = response.plan.unwrap();
            assert_eq!(plan.affected[1], ResourceRef::new("pool", "Store"));
        }
    }
    let response = invoker.invoke(request("storage.volume.create", args));
    assert!(response.ok, "{:?}", response.error);
    assert_eq!(
        response.data.unwrap()["volume"],
        json!({"uid":101,"name":"Archive","pool":100,"fs":"btrfs","size_bytes":1000,"used_bytes":0})
    );
    let response = invoker.invoke(request(
        "storage.volume.create",
        json!({"name":"Overflow","pool":"Store","size_bytes":1,"fs":"ext4"}),
    ));
    assert_eq!(
        response.error.unwrap().reason(),
        Some(reason::INSUFFICIENT_CAPACITY)
    );
    let storage = backend.0.lock().unwrap();
    assert!(storage.shares.is_empty());
    assert_eq!(storage.next_uid, 102);
}

#[test]
fn deletion_prioritizes_busy_over_references_and_release_is_explicit() {
    let (backend, invoker) = fixture();
    commit(
        &invoker,
        "storage.pool.create",
        &json!({"name":"Store","raid":"basic","disks":["disk1"]}),
    );
    let volume_create = json!({"name":"Archive","pool":"Store","size_bytes":100,"fs":"ext4"});
    assert!(
        invoker
            .invoke(request("storage.volume.create", volume_create.clone()))
            .ok
    );
    let volume_delete = json!({"name":"ARCHIVE"});
    let pool_delete = json!({"name":"STORE"});
    let volume_token = preview(&invoker, "storage.volume.delete", &volume_delete);
    assert!(
        invoker
            .invoke(request(
                "share.create",
                json!({"name":"Photos","volume":"archive"})
            ))
            .ok
    );
    backend.0.lock().unwrap().jobs = vec![claim(92, 11), claim(91, 100), claim(90, 101)];
    for (capability, args, id) in [
        ("storage.pool.delete", &pool_delete, 91),
        ("storage.volume.delete", &volume_delete, 90),
        ("storage.volume.create", &volume_create, 91),
    ] {
        let error = invoker
            .invoke(request(capability, args.clone()).with_dry_run(Some(true)))
            .error
            .unwrap();
        assert_eq!(error.reason(), Some(reason::RESOURCE_BUSY));
        assert_eq!(error.details["job_id"], id);
    }
    {
        let mut storage = backend.0.lock().unwrap();
        storage.jobs.truncate(1);
        assert_eq!(storage.jobs[0].target, 11);
    }
    let error = redeem(
        &invoker,
        "storage.volume.delete",
        &volume_delete,
        &volume_token,
    )
    .error
    .unwrap();
    assert_eq!(error.reason(), Some(reason::VOLUME_IN_USE));
    backend.0.lock().unwrap().jobs.clear();
    let error = invoker
        .invoke(request("storage.pool.delete", pool_delete.clone()).with_dry_run(Some(true)))
        .error
        .unwrap();
    assert_eq!(error.reason(), Some(reason::POOL_IN_USE));
    backend.0.lock().unwrap().shares.clear();
    assert_eq!(
        commit(&invoker, "storage.volume.delete", &volume_delete),
        json!({"uid":101,"name":"Archive"})
    );
    assert!(
        invoker
            .invoke(request("storage.volume.create", volume_create))
            .ok
    );
    let error = redeem(
        &invoker,
        "storage.volume.delete",
        &volume_delete,
        &volume_token,
    )
    .error
    .unwrap();
    assert_eq!(error.reason(), Some(reason::STATE_CHANGED));
    assert_eq!(
        commit(&invoker, "storage.volume.delete", &volume_delete),
        json!({"uid":103,"name":"Archive"})
    );
    let token = preview(&invoker, "storage.pool.delete", &pool_delete);
    let summary = token::verify(&key(), &token).unwrap().summary;
    assert_eq!(summary.data_loss, DataLoss::None);
    for (key, value) in [
        ("dependents.volumes", "(none)"),
        ("semantics.released", "disk1"),
        ("semantics.data_loss", "none"),
    ] {
        assert!(
            summary
                .facts
                .iter()
                .any(|fact| fact.k == key && fact.v == value)
        );
    }
    assert!(summary.facts.iter().any(|fact| {
        fact.k == "semantics.explanation"
            && fact
                .v
                .contains("permanently removes the RAID configuration")
    }));
    let response = redeem(&invoker, "storage.pool.delete", &pool_delete, &token);
    assert_eq!(response.data.unwrap(), json!({"uid":100,"name":"Store"}));
    let storage = backend.0.lock().unwrap();
    assert!(storage.pools.is_empty() && storage.volumes.is_empty());
    assert_eq!(storage.disks[0].status, DiskStatus::Unused);
    assert_eq!(storage.disks[0].pool, None);
}

#[test]
fn applying_operations_rechecks_current_state_even_without_a_plan() {
    let (backend, invoker) = fixture();
    commit(
        &invoker,
        "storage.pool.create",
        &json!({"name":"Store","raid":"basic","disks":["disk1"]}),
    );
    let volume_create = json!({"name":"Archive","pool":"Store","size_bytes":100});
    assert!(
        invoker
            .invoke(request("storage.volume.create", volume_create.clone()))
            .ok
    );
    let registry = registry();
    let profile = profile();
    let cx = Ctx {
        backend: &*backend,
        profile: &profile,
        clock: &FixedClock::from_unix_ms(100_000),
        actor: Actor::new(ActorKind::Agent, "ops", Via::Cli),
        request_id: "test".into(),
    };
    let mut storage = backend.0.lock().unwrap();
    storage.pools[0].status = PoolStatus::Failed;
    storage.shares.push(ShareV2 {
        uid: 105,
        name: Name::new("Earlier").unwrap(),
        volume: "ARCHIVE".into(),
        description: None,
    });
    for (capability, input, expected) in [
        (
            "storage.pool.create",
            json!({"name":"Other","raid":"basic","disks":["disk1"]}),
            reason::DISK_NOT_UNUSED,
        ),
        (
            "storage.pool.delete",
            json!({"name":"STORE"}),
            reason::POOL_IN_USE,
        ),
        (
            "storage.volume.create",
            json!({"name":"Other","pool":"STORE","size_bytes":100}),
            reason::POOL_FAILED,
        ),
        (
            "storage.volume.delete",
            json!({"name":"archive"}),
            reason::VOLUME_IN_USE,
        ),
        (
            "share.create",
            json!({"name":"Photos","volume":"archive"}),
            reason::VOLUME_UNAVAILABLE,
        ),
    ] {
        let Some(Handler::Write(handler)) = registry.get(capability).unwrap().handler() else {
            panic!("write handler needed")
        };
        let plan_error = handler.plan(&cx, &*storage, &input).unwrap_err();
        let apply_error = handler.apply(&cx, &mut *storage, &input).unwrap_err();
        assert_eq!(plan_error, apply_error);
        assert_eq!(apply_error.reason(), Some(expected));
    }
    assert_eq!(storage.shares.len(), 1);
    assert_eq!(storage.next_uid, 102);
    for status in [PoolStatus::Degraded, PoolStatus::Repairing] {
        storage.pools[0].status = status;
        let Some(Handler::Write(handler)) = registry.get("share.create").unwrap().handler() else {
            panic!("write handler needed")
        };
        let args = json!({"name":"Photos","volume":"archive"});
        handler.plan(&cx, &*storage, &args).unwrap();
        let response = handler.apply(&cx, &mut *storage, &args).unwrap();
        assert_eq!(
            response,
            json!({"name":"Photos","uid":102,"volume":"Archive","description":null})
        );
        assert!(storage.shares.pop().is_some());
        storage.next_uid = 102;
    }
}
