use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use nasone_core::backend::{
    AuditTailStatus, Backend, BackendInfo, StateProbe, V3WriteAttempt, V3WriteDecision,
    V3WriteOutcome, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{Revision, Share, SmartAttributes};
use nasone_core::invoke::{
    Actor, ActorKind, Clock, FixedClock, InvokeRequest, Invoker, LocalInvoker, SampledClock, Via,
};
use nasone_core::policy::{Profile, ResolvedProfile};

use super::*;

const START: u64 = 100;
const DISK_UID: Uid = 8;
const JOB_ID: Uid = 17;
const REVISION: Revision = 9;

struct UnusedBackend;

impl Backend for UnusedBackend {
    fn info(&self) -> BackendInfo {
        panic!("Job commands must use the supplied transaction or view")
    }

    fn probe(&self) -> StateProbe {
        panic!("Job commands must use the supplied transaction or view")
    }

    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("Job commands must use the supplied transaction or view")
    }

    fn read(&self, _: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        panic!("Job commands must use the supplied transaction or view")
    }

    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("Job commands must use the supplied transaction or view")
    }
}

fn context<'a>(clock: &'a dyn Clock, profile: &'a Profile) -> Ctx<'a> {
    Ctx {
        backend: &UnusedBackend,
        profile,
        actor: Actor::new(ActorKind::Agent, "display-client", Via::Mcp),
        request_id: "request-123".into(),
        clock,
    }
}

#[derive(Clone)]
struct TestTxn {
    disks: Vec<Disk>,
    jobs: Vec<Job>,
    revision: Revision,
    floor: u64,
    duration: u64,
    duration_reads: Cell<usize>,
    duration_kind: Cell<Option<JobKind>>,
    next_uid: Uid,
    outcome: Option<JobSettlement>,
    settlement_calls: usize,
    disk_updates: usize,
    job_updates: usize,
}

impl Default for TestTxn {
    fn default() -> Self {
        Self {
            disks: vec![disk(DISK_UID), disk(DISK_UID + 1)],
            jobs: Vec::new(),
            revision: REVISION,
            floor: START,
            duration: 5,
            duration_reads: Cell::new(0),
            duration_kind: Cell::new(None),
            next_uid: JOB_ID,
            outcome: Some(JobSettlement::Succeeded),
            settlement_calls: 0,
            disk_updates: 0,
            job_updates: 0,
        }
    }
}

impl View for TestTxn {
    fn revision(&self) -> Revision {
        self.revision
    }

    fn shares(&self) -> &[Share] {
        &[]
    }

    fn volume_exists(&self, _: &str) -> bool {
        false
    }

    fn schema_version(&self) -> u32 {
        3
    }

    fn disks(&self) -> Result<&[Disk], NasError> {
        Ok(&self.disks)
    }

    fn jobs(&self) -> Result<&[Job], NasError> {
        Ok(&self.jobs)
    }

    fn job_duration_secs(&self, kind: JobKind) -> Result<u64, NasError> {
        self.duration_reads.set(self.duration_reads.get() + 1);
        self.duration_kind.set(Some(kind));
        Ok(self.duration)
    }

    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(self.floor)
    }

    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        Ok(AuditTailStatus::Valid)
    }
}

impl Txn for TestTxn {
    fn create_share(&mut self, _: Share) -> Result<(), NasError> {
        panic!("Job commands must not create shares")
    }

    fn allocate_uid(&mut self) -> Result<Uid, NasError> {
        let uid = self.next_uid;
        self.next_uid += 1;
        Ok(uid)
    }

    fn update_disk(&mut self, disk: Disk) -> Result<(), NasError> {
        let target = self.disks.iter_mut().find(|d| d.uid == disk.uid).unwrap();
        *target = disk;
        self.disk_updates += 1;
        Ok(())
    }

    fn start_job(&mut self, job: Job) -> Result<(), NasError> {
        self.jobs.push(job);
        self.job_updates += 1;
        Ok(())
    }

    fn job_settlement(&mut self, _: Uid) -> Result<JobSettlement, NasError> {
        self.settlement_calls += 1;
        Ok(self.outcome.take().unwrap())
    }

    fn advance_time_floor(&mut self, now: u64) -> Result<(), NasError> {
        self.floor = now;
        Ok(())
    }

    fn finish_job(
        &mut self,
        id: Uid,
        phase: JobPhase,
        finished_at: u64,
        error: Option<NasError>,
    ) -> Result<Job, NasError> {
        let job = self.jobs.iter_mut().find(|job| job.id == id).unwrap();
        assert_eq!(job.phase, JobPhase::Running);
        let progress = job.terminal_progress(phase, finished_at)?;
        job.phase = phase;
        job.progress_pct = Some(progress);
        job.finished_at = Some(finished_at);
        job.finished_rev = Some(self.revision + 1);
        job.error = error;
        self.job_updates += 1;
        Ok(job.clone())
    }
}

fn disk(uid: Uid) -> Disk {
    Disk {
        uid,
        id: format!("disk{}", uid - DISK_UID + 1),
        slot: (uid - DISK_UID + 1) as u32,
        model: "Mock disk".into(),
        serial: format!("MOCK-{uid}"),
        size_bytes: 4_000_000,
        status: DiskStatus::InPool,
        pool: Some(12),
        health: DiskHealth::Warning,
        smart: SmartAttributes {
            temperature_c: 35,
            power_on_hours: 225,
            reallocated_sectors: 0,
            pending_sectors: 0,
        },
        last_test: None,
    }
}

fn input_for(disk: &str) -> SmartTestInput {
    SmartTestInput {
        disk: disk.into(),
        kind: SmartTestKind::Long,
    }
}

fn started(txn: &mut TestTxn) -> Job {
    let clock = FixedClock::from_unix_ms(START * 1000);
    let profile = Profile::builtin_default();
    StartSmartTest
        .apply(&context(&clock, &profile), txn, input_for("disk1"))
        .unwrap()
        .job
}

#[test]
fn registers_contract_and_validates_inputs() {
    let mut registry = Registry::new();
    register(&mut registry).unwrap();
    for (id, starts_job, idempotent) in [
        ("storage.smart.test", true, false),
        ("job.settle", false, true),
        ("job.cancel", false, true),
    ] {
        let cap = registry.get(id).unwrap();
        assert_eq!(cap.spec().risk, Risk::Write);
        assert_eq!(cap.spec().idempotent, idempotent);
        assert_eq!(cap.spec().starts_job(), starts_job);
        assert_eq!(registry.job_origin(id).is_some(), starts_job);
        assert_eq!(cap.output_schema()["required"], json!(["job"]));
    }
    for raw in [
        json!({"disk":"disk1"}),
        json!({"disk":"disk1","kind":"full"}),
        json!({"disk":"disk1","kind":"short","target":8}),
    ] {
        assert!(SmartTestInput::deserialize(raw).is_err());
    }
    for raw in [json!({"id":"17"}), json!({"id":17,"actor":"user"})] {
        assert!(JobInput::deserialize(raw).is_err());
    }
}

#[test]
fn start_preview_and_apply_preserve_metadata_and_use_effective_time() {
    let profile = Profile::builtin_default();
    let clock = FixedClock::from_unix_ms((START - 2) * 1000);
    let cx = context(&clock, &profile);
    let mut txn = TestTxn::default();
    let preview = StartSmartTest.plan(&cx, &txn, &input_for("disk1")).unwrap();
    assert_eq!(preview.data_loss, DataLoss::None);
    assert_eq!(preview.affected, [ResourceRef::new("disk", "disk1")]);
    assert!(preview.steps[0].description.contains("long SMART test"));
    assert_eq!(txn.duration_reads.get(), 0);
    assert_eq!(txn.next_uid, JOB_ID);
    assert!(txn.jobs.is_empty());

    let output = StartSmartTest
        .apply(&cx, &mut txn, input_for("disk1"))
        .unwrap();
    let job = &output.job;
    assert_eq!(txn.duration_reads.get(), 1);
    assert_eq!(
        txn.duration_kind.get(),
        Some(JobKind::SmartTest(SmartTestKind::Long))
    );
    assert_eq!(txn.jobs.as_slice(), std::slice::from_ref(job));
    assert_eq!(job.id, JOB_ID);
    assert_eq!(job.start_request_id, "request-123");
    assert!(job.approval.is_none());
    assert_eq!(job.target, DISK_UID);
    assert_eq!(job.claims, [DISK_UID]);
    assert_eq!(job.started_at, START);
    assert_eq!(job.duration_secs, 5);
    assert_eq!(job.started_rev, REVISION + 1);
    assert_eq!(job.phase, JobPhase::Running);
    assert_eq!(
        serde_json::to_value(output).unwrap()["job"]["input"],
        json!({
            "disk": "disk1",
            "kind": "long"
        })
    );
    assert_eq!(txn.next_uid, JOB_ID + 1);
    assert_eq!(txn.disks[0], disk(DISK_UID));
    assert_eq!(txn.disk_updates, 0);
}

#[test]
fn start_checks_existence_then_claims_then_failed_status_in_plan_and_apply() {
    let mut txn = TestTxn::default();
    let profile = Profile::builtin_default();
    let clock = FixedClock::from_unix_ms((START + 8) * 1000);
    let cx = context(&clock, &profile);
    let job = started(&mut txn);
    txn.disks[0].status = DiskStatus::Failed;

    for (disk, code, expected_reason) in [
        ("disk3", ErrorCode::NotFound, None),
        ("disk1", ErrorCode::Conflict, Some(reason::RESOURCE_BUSY)),
    ] {
        let plan_err = StartSmartTest
            .plan(&cx, &txn, &input_for(disk))
            .unwrap_err();
        let apply_err = StartSmartTest
            .apply(&cx, &mut txn, input_for(disk))
            .unwrap_err();
        assert_eq!(plan_err, apply_err);
        assert_eq!(plan_err.code, code);
        assert_eq!(plan_err.reason(), expected_reason);
        if code == ErrorCode::Conflict {
            assert_eq!(plan_err.details["job_id"], job.id);
        }
    }
    assert_eq!(txn.next_uid, JOB_ID + 1);
    assert_eq!(txn.duration_reads.get(), 1);

    // The other member of the same pool has its own independent claim.
    let other = StartSmartTest
        .apply(&cx, &mut txn, input_for("disk2"))
        .unwrap()
        .job;
    assert_eq!(other.id, JOB_ID + 1);
    assert_eq!(other.claims, [DISK_UID + 1]);
    txn.jobs.remove(0);
    let plan = StartSmartTest
        .plan(&cx, &txn, &input_for("disk1"))
        .unwrap_err();
    let apply = StartSmartTest
        .apply(&cx, &mut txn, input_for("disk1"))
        .unwrap_err();
    assert_eq!(plan, apply);
    assert_eq!(plan.code, ErrorCode::Precondition);
    assert_eq!(plan.reason(), Some(reason::DISK_FAILED));
}

#[test]
fn settle_only_consumes_a_result_on_apply_at_inclusive_deadline() {
    let mut txn = TestTxn::default();
    let job = started(&mut txn);
    let profile = Profile::builtin_default();
    let before = FixedClock::from_unix_ms((START + 4) * 1000 + 999);
    let cx = context(&before, &profile);
    let err = SettleJob
        .plan(&cx, &txn, &JobInput { id: job.id })
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Precondition);
    assert_eq!(err.reason(), Some(reason::JOB_RUNNING));
    assert_eq!(err.details["eta_secs"], 1);
    assert_eq!(
        SettleJob
            .apply(&cx, &mut txn, JobInput { id: job.id })
            .unwrap_err(),
        err
    );
    assert_eq!(txn.settlement_calls, 0);

    let deadline = FixedClock::from_unix_ms((START + 5) * 1000);
    let cx = context(&deadline, &profile);
    let preview = SettleJob.plan(&cx, &txn, &JobInput { id: job.id }).unwrap();
    assert_eq!(preview.data_loss, DataLoss::None);
    assert!(!preview.reversible);
    assert_eq!(
        preview.affected,
        [
            ResourceRef::new("disk", "disk1"),
            ResourceRef::new("job", job.id.to_string())
        ]
    );
    assert!(preview.steps[0].description.contains("passed or failed"));
    assert!(preview.steps[1].description.contains("succeeded or failed"));
    assert_eq!(txn.disks[0], disk(DISK_UID));
    assert_eq!(txn.jobs.as_slice(), std::slice::from_ref(&job));
    assert_eq!(txn.settlement_calls, 0);

    let settled = SettleJob
        .apply(&cx, &mut txn, JobInput { id: job.id })
        .unwrap()
        .job;
    assert_eq!(txn.settlement_calls, 1);
    assert_eq!(settled.phase, JobPhase::Succeeded);
    assert_eq!(settled.finished_at, Some(START + 5));
    assert_eq!(settled.progress_pct, Some(100));
    assert!(settled.error.is_none());
    assert_eq!(
        txn.disks[0],
        Disk {
            last_test: Some(SmartTest {
                kind: SmartTestKind::Long,
                result: SmartTestResult::Passed,
                finished_at: START + 5,
            }),
            ..disk(DISK_UID)
        }
    );
    assert!(txn.claiming_job(&[DISK_UID]).unwrap().is_none());
}

#[test]
fn settle_failure_persists_error_and_only_changes_health_and_last_test() {
    let failure = NasError::precondition("Simulated SMART failure");
    let mut txn = TestTxn {
        duration: 0,
        outcome: Some(JobSettlement::Failed(failure.clone())),
        ..TestTxn::default()
    };
    let job = started(&mut txn);
    let profile = Profile::builtin_default();
    let regressed_clock = FixedClock::from_unix_ms((START - 1) * 1000);
    let cx = context(&regressed_clock, &profile);
    let cancelled = CancelJob
        .apply(&cx, &mut txn, JobInput { id: job.id })
        .unwrap_err();
    assert_eq!(cancelled.reason(), Some(reason::JOB_FINISHED));
    assert_eq!(txn.settlement_calls, 0);
    assert_eq!(txn.disk_updates, 0);

    let failed = SettleJob
        .apply(&cx, &mut txn, JobInput { id: job.id })
        .unwrap()
        .job;
    assert_eq!(failed.phase, JobPhase::Failed);
    assert_eq!(failed.finished_at, Some(START));
    assert_eq!(failed.progress_pct, Some(99));
    assert_eq!(failed.error, Some(failure));
    assert_eq!(
        txn.disks[0],
        Disk {
            health: DiskHealth::Failing,
            last_test: Some(SmartTest {
                kind: SmartTestKind::Long,
                result: SmartTestResult::Failed,
                finished_at: START,
            }),
            ..disk(DISK_UID)
        }
    );
}

#[test]
fn cancel_uses_its_own_sample_and_aborts_without_obtaining_a_settlement() {
    let mut txn = TestTxn::default();
    let job = started(&mut txn);
    let profile = Profile::builtin_default();
    let deadline = FixedClock::from_unix_ms((START + 5) * 1000);
    let cx = context(&deadline, &profile);
    let err = CancelJob
        .plan(&cx, &txn, &JobInput { id: job.id })
        .unwrap_err();
    assert_eq!(err.reason(), Some(reason::JOB_FINISHED));
    assert_eq!(err.hint.as_deref(), Some("run `nas job settle 17`"));

    let rolled_back = FixedClock::from_unix_ms((START + 2) * 1000);
    let clock = SampledClock::sample(&rolled_back);
    let cx = context(&clock, &profile);
    let preview = CancelJob.plan(&cx, &txn, &JobInput { id: job.id }).unwrap();
    assert!(preview.steps[0].description.contains("aborted"));
    let cancelled = CancelJob
        .apply(&cx, &mut txn, JobInput { id: job.id })
        .unwrap()
        .job;
    assert_eq!(cancelled.phase, JobPhase::Cancelled);
    assert_eq!(cancelled.finished_at, Some(START + 2));
    assert_eq!(cancelled.progress_pct, Some(40));
    assert!(cancelled.error.is_none());
    assert_eq!(txn.settlement_calls, 0);
    assert_eq!(
        txn.disks[0],
        Disk {
            last_test: Some(SmartTest {
                kind: SmartTestKind::Long,
                result: SmartTestResult::Aborted,
                finished_at: START + 2,
            }),
            ..disk(DISK_UID)
        }
    );
}

#[test]
fn terminal_shortcuts_return_existing_records_without_touching_the_disk() {
    let profile = Profile::builtin_default();
    let clock = FixedClock::from_unix_ms((START + 10) * 1000);
    let cx = context(&clock, &profile);
    for phase in [JobPhase::Succeeded, JobPhase::Failed, JobPhase::Cancelled] {
        let mut txn = TestTxn::default();
        let mut job = started(&mut txn);
        job.phase = phase;
        job.finished_at = Some(START + 5);
        job.finished_rev = Some(REVISION + 1);
        job.progress_pct = Some(if phase == JobPhase::Succeeded {
            100
        } else {
            99
        });
        txn.jobs[0] = job.clone();
        txn.disks.clear();
        let empty = SettleJob.plan(&cx, &txn, &JobInput { id: job.id }).unwrap();
        assert!(empty.steps.is_empty());
        assert!(empty.affected.is_empty());
        assert_eq!(
            SettleJob
                .apply(&cx, &mut txn, JobInput { id: job.id })
                .unwrap()
                .job,
            job
        );
        let plan = CancelJob.plan(&cx, &txn, &JobInput { id: job.id });
        let output = CancelJob.apply(&cx, &mut txn, JobInput { id: job.id });
        if phase == JobPhase::Cancelled {
            assert!(plan.unwrap().steps.is_empty());
            assert_eq!(output.unwrap().job, job);
        } else {
            let error = plan.unwrap_err();
            assert_eq!(output.unwrap_err(), error);
            assert_eq!(error.reason(), Some(reason::JOB_FINISHED));
        }
        assert_eq!(txn.job_updates, 1);
        assert_eq!(txn.disk_updates, 0);
        assert_eq!(txn.settlement_calls, 0);
    }
}

#[test]
fn both_transitions_report_missing_jobs_before_changing_the_transaction() {
    let profile = Profile::builtin_default();
    let clock = FixedClock::from_unix_ms(START * 1000);
    let cx = context(&clock, &profile);
    let mut txn = TestTxn::default();
    for command in [Transition::Settle, Transition::Cancel] {
        let missing = command.plan(&cx, &txn, JOB_ID).unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound);
        assert_eq!(missing.details["job_id"], JOB_ID);
        assert_eq!(command.apply(&cx, &mut txn, JOB_ID).unwrap_err(), missing);
    }
    assert_eq!(txn.job_updates, 0);
    assert_eq!(txn.disk_updates, 0);
    assert_eq!(txn.settlement_calls, 0);
}

struct InvokerBackend {
    state: Mutex<TestTxn>,
    audit: Mutex<Vec<serde_json::Map<String, Value>>>,
}

impl Backend for InvokerBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "test",
            simulated: true,
            supported: &["storage.smart.test", "job.settle", "job.cancel"],
        }
    }

    fn probe(&self) -> StateProbe {
        StateProbe::Healthy {
            revision: self.state.lock().unwrap().revision(),
        }
    }

    fn init(&self, seed: &str) -> Result<Revision, NasError> {
        UnusedBackend.init(seed)
    }

    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        UnusedBackend.read(f)
    }

    fn write(&self, attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        UnusedBackend.write(attempt)
    }

    fn write_v3(&self, attempt: V3WriteAttempt<'_>) -> Result<V3WriteOutcome, WriteError> {
        let mut state = self.state.lock().unwrap();
        match attempt {
            V3WriteAttempt::DryRun(plan) => {
                plan(&*state).map_err(WriteError::Uncommitted)?;
                Ok(V3WriteOutcome::Planned(state.revision()))
            }
            V3WriteAttempt::Commit(apply) => {
                let mut staged = state.clone();
                match apply(&mut staged).map_err(WriteError::Uncommitted)? {
                    V3WriteDecision::Commit { audit, .. } => {
                        self.audit.lock().unwrap().push(audit);
                        staged.revision += 1;
                        *state = staged;
                        Ok(V3WriteOutcome::Committed(state.revision()))
                    }
                    V3WriteDecision::Unchanged => Ok(V3WriteOutcome::Unchanged(state.revision())),
                    V3WriteDecision::Refuse(_) => panic!("write-level Jobs never audit refusals"),
                }
            }
        }
    }
}

#[test]
fn invoker_uses_authenticated_start_and_one_sample_per_lock() {
    struct CountingClock {
        backend: Arc<InvokerBackend>,
        locked_samples: AtomicUsize,
    }

    impl Clock for CountingClock {
        fn now(&self) -> SystemTime {
            // Request IDs also use the clock, before taking the state lock.
            if self.backend.state.try_lock().is_err() {
                self.locked_samples.fetch_add(1, Ordering::Relaxed);
            }
            FixedClock::from_unix_ms((START - 1) * 1000).now()
        }
    }

    let mut registry = Registry::new();
    register(&mut registry).unwrap();
    let backend = Arc::new(InvokerBackend {
        state: Mutex::new(TestTxn {
            duration: 0,
            ..TestTxn::default()
        }),
        audit: Mutex::new(Vec::new()),
    });
    let clock = Arc::new(CountingClock {
        backend: backend.clone(),
        locked_samples: AtomicUsize::new(0),
    });
    let invoker = LocalInvoker::new(
        Arc::new(registry),
        backend.clone(),
        ResolvedProfile {
            profile: Profile::builtin_default(),
            config_error: None,
        },
    )
    .with_clock(clock.clone())
    .with_os_user("authenticated-user");
    let actor = Actor::new(ActorKind::Agent, "display-client", Via::Mcp);

    let start = invoker.invoke(InvokeRequest::new(
        "storage.smart.test",
        json!({"disk":"disk1","kind":"short"}),
        actor.clone(),
    ));
    assert!(start.ok, "{:?}", start.error);
    let record = &start.data.unwrap()["job"];
    assert_eq!(
        record["started_by"],
        json!({"via":"mcp","os_user":"authenticated-user"})
    );
    assert_eq!(record["start_request_id"], start.request_id);
    assert_eq!(record["started_at"], START);
    assert_eq!(record["started_rev"], REVISION + 1);
    assert_eq!(clock.locked_samples.load(Ordering::Relaxed), 1);

    let settle = InvokeRequest::new("job.settle", json!({"id":JOB_ID}), actor);
    let preview = invoker.invoke(settle.clone().with_dry_run(Some(true)));
    assert!(preview.ok, "{:?}", preview.error);
    assert!(preview.plan.unwrap().confirmation.is_none());
    assert_eq!(backend.state.lock().unwrap().settlement_calls, 0);
    assert_eq!(clock.locked_samples.load(Ordering::Relaxed), 2);

    let first = invoker.invoke(settle.clone());
    assert!(first.ok, "{:?}", first.error);
    assert_eq!(first.data.as_ref().unwrap()["job"]["finished_at"], START);
    assert_eq!(clock.locked_samples.load(Ordering::Relaxed), 3);
    let repeat = invoker.invoke(settle);
    assert!(repeat.ok, "{:?}", repeat.error);
    assert_eq!(repeat.data, first.data);
    assert_eq!(repeat.meta.revision, first.meta.revision);
    assert_eq!(clock.locked_samples.load(Ordering::Relaxed), 4);

    let audit = backend.audit.lock().unwrap();
    assert_eq!(audit.len(), 2);
    assert_eq!(audit[0]["job"], json!({"id":JOB_ID,"event":"started"}));
    assert_eq!(audit[1]["job"], json!({"id":JOB_ID,"event":"succeeded"}));
}
