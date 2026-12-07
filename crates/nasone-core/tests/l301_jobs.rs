//! L3-01: the `LocalInvoker` side of ADR-003 against an in-memory v3
//! backend, a settable clock and Job capabilities that exist only in this
//! test registry (none of them is a product capability):
//!
//! - §5.1 version gate: on a v2 state the second-batch reads work, every
//!   `storage.*`/`job.*` query and every write (dry-run included) answers
//!   `E_STATE_VERSION` `older`, no token, no refusal line, no byte changed;
//! - §6.2 time: one in-lock sample, inclusive due time, clock jumps forward
//!   and backward, the floor;
//! - §6.3 decision order of settle and cancel, K25 origin check before any
//!   shortcut, idempotent terminal replies;
//! - §6.4 one commit per transition with the actual caller and approval,
//!   the nonce consumed with the Job record; §6.5 `resource_busy`.

mod support;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nasone_core::backend::{JobKind, JobSettlement, Txn, View};
use nasone_core::canon::{self, Basis};
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobObservation, JobPhase, JobRepair, Pool, PoolStatus,
    ShareV2, SmartTestKind, Uid,
};
use nasone_core::envelope::{DataLoss, Envelope, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{
    Actor, ActorKind, Approval, ApprovalSource, ApprovalVerdict, Clock, Ctx, EffectiveTime,
    InvokeRequest, Invoker, JobDraft, LocalInvoker, Via, ensure_unclaimed,
};
use nasone_core::policy::{Profile, ResolvedProfile, config_path};
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ReadCapability, Registry, Risk, Stability, WriteCapability,
};
use nasone_core::token;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use support::mem_v3::MemV3;

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

/// Effective "now" of the tests, in Unix seconds.
const T0: u64 = 1_796_605_323;

/// A settable clock shared by the invoker and backend hooks.
struct TestClock(AtomicU64);

impl TestClock {
    fn at(secs: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(secs * 1000)))
    }
    fn set(&self, secs: u64) {
        self.0.store(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------
// Fixture capabilities (test registry only)
// ---------------------------------------------------------------------------

const SUPPORTED: &[&str] = &[
    "share.list",
    "share.create",
    "storage.disk.list",
    "storage.fixture.test",
    "storage.fixture.scrub",
    "storage.fixture.rogue",
    "storage.fixture.repair",
    "storage.fixture.hold",
    "job.get",
    "job.settle",
    "job.cancel",
];

const EX_NONE: &[Example] = &[Example {
    title: "t",
    args: "{}",
    note: "",
}];
const EX_DISK: &[Example] = &[Example {
    title: "t",
    args: r#"{"disk":"disk1"}"#,
    note: "",
}];
const EX_DISK_HIGH: &[Example] = &[Example {
    title: "t",
    args: r#"{"disk":"disk1","dry_run":true}"#,
    note: "",
}];
const EX_ID: &[Example] = &[Example {
    title: "t",
    args: r#"{"id":5}"#,
    note: "",
}];
const EX_SHARE: &[Example] = &[Example {
    title: "t",
    args: r#"{"name":"media"}"#,
    note: "",
}];

const fn spec(
    id: &'static str,
    risk: Risk,
    examples: &'static [Example],
    tags: &'static [&'static str],
) -> CapabilitySpec {
    CapabilitySpec {
        id,
        summary: "fixture",
        description: "fixture",
        risk,
        idempotent: false,
        stability: Stability::Experimental,
        errors: &[],
        examples,
        positional: &[],
        tags,
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DiskIn {
    disk: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct IdIn {
    id: u64,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShareIn {
    name: String,
}

#[derive(Serialize, JsonSchema)]
struct JobOut {
    job: Job,
}

#[derive(Serialize, JsonSchema)]
struct JobView {
    job: Job,
    observed: JobObservation,
}

#[derive(Serialize, JsonSchema)]
struct Shares {
    shares: Vec<ShareV2>,
}

#[derive(Serialize, JsonSchema)]
struct Disks {
    disks: Vec<Disk>,
}

fn step(action: &str, kind: &str, id: &str) -> PlanStep {
    PlanStep {
        action: action.into(),
        target: ResourceRef::new(kind, id),
        description: format!("{action} {kind} {id}"),
    }
}

fn find_disk(view: &dyn View, id: &str) -> Result<Disk, NasError> {
    view.disk(id)?
        .cloned()
        .ok_or_else(|| NasError::not_found(format!("disk `{id}` not found")))
}

/// §6.5 order: target, then busy.
fn disk_plan(view: &dyn View, id: &str, data_loss: DataLoss) -> Result<Plan, NasError> {
    let disk = find_disk(view, id)?;
    ensure_unclaimed(view, &[disk.uid])?;
    Ok(Plan {
        steps: vec![step("start", "disk", id)],
        affected: vec![ResourceRef::new("disk", id)],
        data_loss,
        reversible: false,
        fingerprint: String::new(),
    })
}

/// Starts a Job on one disk; the start effect sets `smart.pending_sectors`
/// to the Job id so its atomicity with the record is visible.
fn start_on_disk(
    cx: &Ctx<'_>,
    txn: &mut dyn Txn,
    capability: &'static str,
    id: &str,
) -> Result<JobOut, NasError> {
    let mut disk = find_disk(&*txn, id)?;
    ensure_unclaimed(&*txn, &[disk.uid])?;
    let duration_secs = txn.job_duration_secs(JobKind::SmartTest(SmartTestKind::Short))?;
    let job = JobDraft {
        capability,
        input: json!({ "disk": id }),
        target: disk.uid,
        claims: vec![disk.uid],
        duration_secs,
        repair: None,
    }
    .start(cx, txn)?;
    disk.smart.pending_sectors = job.id;
    txn.update_disk(disk)?;
    Ok(JobOut { job })
}

/// A write-level Job start (the shape of `storage.smart.test`).
struct FixtureTest;
impl WriteCapability for FixtureTest {
    type Input = DiskIn;
    type Output = JobOut;
    const SPEC: CapabilitySpec = spec("storage.fixture.test", Risk::Write, EX_DISK, &["job"]);
    const STARTS_JOB: bool = true;
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &DiskIn) -> Result<Plan, NasError> {
        Ok(Plan {
            fingerprint: "own".into(),
            ..disk_plan(view, &i.disk, DataLoss::None)?
        })
    }
    fn apply(&self, cx: &Ctx<'_>, txn: &mut dyn Txn, i: DiskIn) -> Result<JobOut, NasError> {
        start_on_disk(cx, txn, Self::SPEC.id, &i.disk)
    }
}

const SCRUB_KEYS: &[&str] = &["target.id", "target.health", "semantics.duration_secs"];

/// A destructive Job start with a plan basis (the shape of
/// `storage.pool.repair`).
struct FixtureScrub;
impl WriteCapability for FixtureScrub {
    type Input = DiskIn;
    type Output = JobOut;
    const SPEC: CapabilitySpec = spec(
        "storage.fixture.scrub",
        Risk::Destructive,
        EX_DISK_HIGH,
        &["job"],
    );
    const STARTS_JOB: bool = true;
    const FACT_KEYS: &'static [&'static str] = SCRUB_KEYS;
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &DiskIn) -> Result<Plan, NasError> {
        disk_plan(view, &i.disk, DataLoss::Certain)
    }
    fn apply(&self, cx: &Ctx<'_>, txn: &mut dyn Txn, i: DiskIn) -> Result<JobOut, NasError> {
        start_on_disk(cx, txn, Self::SPEC.id, &i.disk)
    }
    fn basis(&self, _: &Ctx<'_>, view: &dyn View, i: &DiskIn) -> Result<Basis, NasError> {
        let disk = find_disk(view, &i.disk)?;
        let duration = view.job_duration_secs(JobKind::SmartTest(SmartTestKind::Short))?;
        Ok(Basis {
            target: json!({ "uid": disk.uid, "id": disk.id, "health": disk.health }),
            dependents: Map::new(),
            semantics: json!({ "duration_secs": duration }),
        })
    }
}

/// A plain write that tries to start a Job without declaring it.
struct FixtureRogue;
impl WriteCapability for FixtureRogue {
    type Input = DiskIn;
    type Output = JobOut;
    const SPEC: CapabilitySpec = spec("storage.fixture.rogue", Risk::Write, EX_DISK, &[]);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &DiskIn) -> Result<Plan, NasError> {
        disk_plan(view, &i.disk, DataLoss::None)
    }
    fn apply(&self, cx: &Ctx<'_>, txn: &mut dyn Txn, i: DiskIn) -> Result<JobOut, NasError> {
        start_on_disk(cx, txn, Self::SPEC.id, &i.disk)
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RepairIn {
    pool: String,
    disk: String,
}

const EX_REPAIR: &[Example] = &[Example {
    title: "t",
    args: r#"{"pool":"pool1","disk":"disk4","dry_run":true}"#,
    note: "",
}];

const REPAIR_KEYS: &[&str] = &["target.id", "target.status", "semantics.replacement"];

fn find_pool(view: &dyn View, name: &str) -> Result<Pool, NasError> {
    view.pool(name)?
        .cloned()
        .ok_or_else(|| NasError::not_found(format!("pool `{name}` not found")))
}

/// The claim set of a pool repair (ADR-003 §6.5): the pool, every member
/// (the failed one included), the replacement disk and every volume on the
/// pool.
fn repair_claims(view: &dyn View, pool: &Pool, replacement: Uid) -> Result<Vec<Uid>, NasError> {
    let mut claims = vec![pool.uid];
    claims.extend(pool.disks.iter().copied());
    claims.push(replacement);
    claims.extend(
        view.volumes()?
            .iter()
            .filter(|v| v.pool == pool.uid)
            .map(|v| v.uid),
    );
    Ok(claims)
}

/// A destructive repair-shaped Job start (the shape of M3-2's
/// `storage.pool.repair`, registered only here): claims the whole
/// [`repair_claims`] set, records [`JobRepair`] and stages the start effects
/// (pool `repairing`, the replacement in the failed member's slot,
/// `rebuilding`) in the same commit as the Job and the nonce.
struct FixtureRepair;
impl WriteCapability for FixtureRepair {
    type Input = RepairIn;
    type Output = JobOut;
    const SPEC: CapabilitySpec = spec(
        "storage.fixture.repair",
        Risk::Destructive,
        EX_REPAIR,
        &["job"],
    );
    const STARTS_JOB: bool = true;
    const FACT_KEYS: &'static [&'static str] = REPAIR_KEYS;
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &RepairIn) -> Result<Plan, NasError> {
        let pool = find_pool(view, &i.pool)?;
        let disk = find_disk(view, &i.disk)?;
        ensure_unclaimed(view, &repair_claims(view, &pool, disk.uid)?)?;
        Ok(Plan {
            steps: vec![step("repair", "pool", &i.pool)],
            affected: vec![ResourceRef::new("pool", i.pool.as_str())],
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint: String::new(),
        })
    }
    fn apply(&self, cx: &Ctx<'_>, txn: &mut dyn Txn, i: RepairIn) -> Result<JobOut, NasError> {
        let mut pool = find_pool(&*txn, &i.pool)?;
        let mut replacement = find_disk(&*txn, &i.disk)?;
        let claims = repair_claims(&*txn, &pool, replacement.uid)?;
        ensure_unclaimed(&*txn, &claims)?;
        let mut slot = None;
        for (n, uid) in pool.disks.iter().enumerate() {
            if txn.disk_by_uid(*uid)?.map(|d| d.status) == Some(DiskStatus::Failed) {
                slot = Some(n);
                break;
            }
        }
        let slot = slot.ok_or_else(|| NasError::precondition("no failed member"))?;
        let failed_disk = pool.disks[slot];
        let job = JobDraft {
            capability: Self::SPEC.id,
            input: json!({ "pool": i.pool, "disk": i.disk }),
            target: pool.uid,
            claims,
            duration_secs: txn.job_duration_secs(JobKind::SmartTest(SmartTestKind::Short))?,
            repair: Some(JobRepair {
                pool: pool.uid,
                slot: u32::try_from(slot).unwrap_or(u32::MAX),
                failed_disk,
                replacement: replacement.uid,
                pool_size_bytes: pool.size_bytes,
                replacement_size_bytes: replacement.size_bytes,
            }),
        }
        .start(cx, txn)?;
        pool.disks[slot] = replacement.uid;
        pool.status = PoolStatus::Repairing;
        txn.update_pool(pool.clone())?;
        replacement.pool = Some(pool.uid);
        replacement.status = DiskStatus::Rebuilding;
        txn.update_disk(replacement)?;
        Ok(JobOut { job })
    }
    fn basis(&self, _: &Ctx<'_>, view: &dyn View, i: &RepairIn) -> Result<Basis, NasError> {
        let pool = find_pool(view, &i.pool)?;
        Ok(Basis {
            target: json!({ "uid": pool.uid, "id": i.pool, "status": pool.status }),
            dependents: Map::new(),
            semantics: json!({ "replacement": i.disk }),
        })
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct HoldIn {
    kind: String,
    name: String,
}

#[derive(Serialize, JsonSchema)]
struct Held {
    uid: Uid,
}

const EX_HOLD: &[Example] = &[Example {
    title: "t",
    args: r#"{"kind":"pool","name":"pool1"}"#,
    note: "",
}];

/// A write that needs one pool, volume or disk unclaimed (the §6.5 check
/// every storage write makes on its target) and changes nothing else.
struct FixtureHold;
impl FixtureHold {
    fn uid(view: &dyn View, i: &HoldIn) -> Result<Uid, NasError> {
        match i.kind.as_str() {
            "pool" => Ok(find_pool(view, &i.name)?.uid),
            "volume" => view
                .volumes()?
                .iter()
                .find(|v| v.name.as_str() == i.name)
                .map(|v| v.uid)
                .ok_or_else(|| NasError::not_found("volume")),
            _ => Ok(find_disk(view, &i.name)?.uid),
        }
    }
}
impl WriteCapability for FixtureHold {
    type Input = HoldIn;
    type Output = Held;
    const SPEC: CapabilitySpec = spec("storage.fixture.hold", Risk::Write, EX_HOLD, &[]);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &HoldIn) -> Result<Plan, NasError> {
        ensure_unclaimed(view, &[Self::uid(view, i)?])?;
        Ok(Plan {
            steps: vec![step("hold", &i.kind, &i.name)],
            affected: vec![ResourceRef::new(i.kind.as_str(), i.name.as_str())],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: "own".into(),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: HoldIn) -> Result<Held, NasError> {
        let uid = Self::uid(&*txn, &i)?;
        ensure_unclaimed(&*txn, &[uid])?;
        Ok(Held { uid })
    }
}

fn transition_plan(id: u64, action: &str) -> Plan {
    Plan {
        steps: vec![step(action, "job", &id.to_string())],
        affected: vec![ResourceRef::new("job", id.to_string())],
        data_loss: DataLoss::None,
        reversible: false,
        fingerprint: "own".into(),
    }
}

/// `job.settle`: obtains the result, applies its effect (a failure marks
/// the disk failing), finishes the Job.
struct Settle;
impl WriteCapability for Settle {
    type Input = IdIn;
    type Output = JobOut;
    const SPEC: CapabilitySpec = CapabilitySpec {
        idempotent: true,
        ..spec("job.settle", Risk::Write, EX_ID, &[])
    };
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, i: &IdIn) -> Result<Plan, NasError> {
        Ok(transition_plan(i.id, "settle"))
    }
    fn apply(&self, cx: &Ctx<'_>, txn: &mut dyn Txn, i: IdIn) -> Result<JobOut, NasError> {
        let job = txn
            .job(i.id)?
            .cloned()
            .ok_or_else(|| NasError::internal("checked by the invoker"))?;
        let now = EffectiveTime::read(cx.clock, &*txn)?.now_eff;
        let (phase, error) = match txn.job_settlement(i.id)? {
            JobSettlement::Succeeded => (JobPhase::Succeeded, None),
            JobSettlement::Failed(e) => {
                if let Some(mut disk) = txn.disk_by_uid(job.target)?.cloned() {
                    disk.health = DiskHealth::Failing;
                    txn.update_disk(disk)?;
                }
                (JobPhase::Failed, Some(e))
            }
        };
        Ok(JobOut {
            job: txn.finish_job(i.id, phase, now, error)?,
        })
    }
}

/// `job.cancel`. `finished_at` is deliberately wrong: the invoker records
/// the lock's effective time regardless.
struct Cancel;
impl WriteCapability for Cancel {
    type Input = IdIn;
    type Output = JobOut;
    const SPEC: CapabilitySpec = CapabilitySpec {
        idempotent: true,
        ..spec("job.cancel", Risk::Write, EX_ID, &[])
    };
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, i: &IdIn) -> Result<Plan, NasError> {
        Ok(transition_plan(i.id, "cancel"))
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: IdIn) -> Result<JobOut, NasError> {
        Ok(JobOut {
            job: txn.finish_job(i.id, JobPhase::Cancelled, 1, None)?,
        })
    }
}

struct JobGet;
impl ReadCapability for JobGet {
    type Input = IdIn;
    type Output = JobView;
    const SPEC: CapabilitySpec = spec("job.get", Risk::Read, EX_ID, &[]);
    fn read(&self, cx: &Ctx<'_>, view: &dyn View, i: IdIn) -> Result<JobView, NasError> {
        let job = view
            .job(i.id)?
            .cloned()
            .ok_or_else(|| NasError::not_found("job"))?;
        let now = EffectiveTime::read(cx.clock, view)?.now_eff;
        Ok(JobView {
            observed: job.observe(now)?,
            job,
        })
    }
}

struct DiskList;
impl ReadCapability for DiskList {
    type Input = NoInput;
    type Output = Disks;
    const SPEC: CapabilitySpec = spec("storage.disk.list", Risk::Read, EX_NONE, &[]);
    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<Disks, NasError> {
        Ok(Disks {
            disks: view.disks()?.to_vec(),
        })
    }
}

/// A second-batch query.
struct ShareList;
impl ReadCapability for ShareList {
    type Input = NoInput;
    type Output = Shares;
    const SPEC: CapabilitySpec = spec("share.list", Risk::Read, EX_NONE, &[]);
    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<Shares, NasError> {
        Ok(Shares {
            shares: view.shares_v2()?.to_vec(),
        })
    }
}

/// A second-batch write.
struct ShareCreate;
impl WriteCapability for ShareCreate {
    type Input = ShareIn;
    type Output = ShareV2;
    const SPEC: CapabilitySpec = spec("share.create", Risk::Write, EX_SHARE, &[]);
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, i: &ShareIn) -> Result<Plan, NasError> {
        Ok(Plan {
            steps: vec![step("create", "share", &i.name)],
            affected: vec![ResourceRef::new("share", i.name.as_str())],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: "own".into(),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: ShareIn) -> Result<ShareV2, NasError> {
        txn.create_share_v2(nasone_core::domain::ShareInput {
            name: nasone_core::domain::Name::new(i.name)
                .map_err(|_| NasError::validation("name"))?,
            volume: "volume1".into(),
            description: None,
        })
    }
}

fn registry() -> Registry {
    let mut r = Registry::new();
    r.register_write(FixtureTest).expect("test");
    r.register_write(FixtureScrub).expect("scrub");
    r.register_write(FixtureRogue).expect("rogue");
    r.register_write(FixtureRepair).expect("repair");
    r.register_write(FixtureHold).expect("hold");
    r.register_write(Settle).expect("settle");
    r.register_write(Cancel).expect("cancel");
    r.register_read(JobGet).expect("job.get");
    r.register_read(DiskList).expect("disk.list");
    r.register_read(ShareList).expect("share.list");
    r.register_write(ShareCreate).expect("share.create");
    r
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct World {
    backend: Arc<MemV3>,
    clock: Arc<TestClock>,
}

impl World {
    fn new(schema_version: u32) -> Self {
        Self {
            backend: Arc::new(MemV3::new(schema_version, 4, SUPPORTED)),
            clock: TestClock::at(T0),
        }
    }

    /// An invoker whose profile and process `--max-risk` are `risk`.
    fn invoker(&self, risk: Risk) -> LocalInvoker {
        let profile = Profile {
            max_risk: risk,
            ..Profile::builtin_default()
        };
        LocalInvoker::new(
            Arc::new(registry()),
            self.backend.clone(),
            ResolvedProfile {
                profile,
                config_error: None,
            },
        )
        .with_max_risk(risk)
        .with_clock(self.clock.clone())
        .with_os_user("alex")
    }

    fn files(&self) -> (Vec<u8>, Vec<u8>) {
        self.backend.files()
    }

    fn revision(&self) -> u64 {
        self.backend.state().revision
    }
}

fn agent() -> Actor {
    Actor::new(ActorKind::Agent, "agent", Via::Mcp)
}

fn human() -> Actor {
    Actor::new(ActorKind::Human, "alex", Via::Cli)
}

fn call(inv: &LocalInvoker, cap: &str, input: Value) -> Envelope {
    let env = inv.invoke(InvokeRequest::new(cap, input, agent()));
    assert_eq!(env.check_invariants(), Ok(()), "{env:?}");
    env
}

fn ok_job(env: &Envelope) -> Job {
    assert!(env.ok, "{env:?}");
    serde_json::from_value(env.data.as_ref().expect("data")["job"].clone()).expect("job")
}

fn err(env: &Envelope) -> &NasError {
    assert!(!env.ok, "{env:?}");
    env.error.as_ref().expect("error")
}

fn assert_reason(env: &Envelope, code: ErrorCode, why: &str) {
    let e = err(env);
    assert_eq!((e.code, e.reason()), (code, Some(why)), "{e:?}");
}

/// Starts the write-level fixture Job on `disk`.
fn start(inv: &LocalInvoker, disk: &str) -> Job {
    ok_job(&call(inv, "storage.fixture.test", json!({ "disk": disk })))
}

fn settle(inv: &LocalInvoker, id: u64) -> Envelope {
    call(inv, "job.settle", json!({ "id": id }))
}

fn cancel(inv: &LocalInvoker, id: u64) -> Envelope {
    call(inv, "job.cancel", json!({ "id": id }))
}

/// The `job` member of the newest audit line.
fn last_audit(w: &World) -> Value {
    w.backend.audit_lines().last().cloned().expect("audit line")
}

// ---------------------------------------------------------------------------
// §5.1 version gate
// ---------------------------------------------------------------------------

fn assert_older(env: &Envelope) {
    let e = err(env);
    assert_eq!(e.code, ErrorCode::StateVersion, "{e:?}");
    assert_eq!(e.details["direction"], json!("older"), "{e:?}");
    assert_eq!(e.details["found"], json!(2), "{e:?}");
    assert!(e.hint.as_deref().unwrap_or("").contains("nas migrate"));
    assert!(env.plan.is_none(), "no plan and no token on an old state");
}

#[test]
fn v2_state_keeps_batch2_reads_and_refuses_everything_else_older() {
    let w = World::new(2);
    w.backend.seed_share("media");
    let before = w.files();
    let inv = w.invoker(Risk::Destructive);

    // Second-batch reads keep working on the unmigrated profile.
    let env = call(&inv, "share.list", json!({}));
    assert!(env.ok, "{env:?}");
    assert_eq!(env.data.as_ref().unwrap()["shares"][0]["name"], "media");

    // Storage and Job queries, any write and any dry-run: `older`.
    assert_older(&call(&inv, "storage.disk.list", json!({})));
    assert_older(&call(&inv, "job.get", json!({ "id": 5 })));
    assert_older(&call(&inv, "share.create", json!({ "name": "new" })));
    assert_older(&call(
        &inv,
        "share.create",
        json!({ "name": "new", "dry_run": true }),
    ));
    assert_older(&call(
        &inv,
        "storage.fixture.test",
        json!({ "disk": "disk1" }),
    ));
    assert_older(&call(&inv, "job.settle", json!({ "id": 5 })));
    assert_older(&call(
        &inv,
        "job.cancel",
        json!({ "id": 5, "dry_run": true }),
    ));
    // High-risk: no token is issued, a redemption records no refusal.
    assert_older(&call(
        &inv,
        "storage.fixture.scrub",
        json!({ "disk": "disk1", "dry_run": true }),
    ));
    let env = inv.invoke(
        InvokeRequest::new("storage.fixture.scrub", json!({ "disk": "disk1" }), human())
            .with_approval(Approval::terminal("alex")),
    );
    assert_older(&env);
    assert!(env.warnings.is_empty(), "{env:?}");
    // The read-only verdict answers like the redemption would.
    let req = InvokeRequest::new("storage.fixture.scrub", json!({ "disk": "disk1" }), human())
        .with_confirm_token(format!("nt1.{}.{}", "A".repeat(10), "A".repeat(43)));
    let e = inv.approval_verdict(&req).expect_err("older");
    assert_eq!(e.code, ErrorCode::StateVersion);
    assert_eq!(e.details["direction"], json!("older"));

    assert_eq!(w.files(), before, "no byte changed on the v2 profile");
    assert_eq!(w.backend.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn v3_state_serves_storage_queries_and_writes() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let env = call(&inv, "storage.disk.list", json!({}));
    assert_eq!(
        env.data.as_ref().unwrap()["disks"]
            .as_array()
            .unwrap()
            .len(),
        4
    );
    let env = call(&inv, "share.create", json!({ "name": "media" }));
    assert!(env.ok, "{env:?}");
    assert_eq!(env.meta.revision, Some(1));
    // An ordinary commit carries no `job` member.
    assert!(last_audit(&w).get("job").is_none());
}

// ---------------------------------------------------------------------------
// §6.2 time and §6.4 start record
// ---------------------------------------------------------------------------

#[test]
fn start_records_the_caller_the_lock_time_and_one_audit_line() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let env = call(&inv, "storage.fixture.test", json!({ "disk": "disk2" }));
    let job = ok_job(&env);
    let st = w.backend.state();
    assert_eq!(job.phase, JobPhase::Running);
    assert_eq!(job.capability, "storage.fixture.test");
    assert_eq!(job.input, json!({ "disk": "disk2" }));
    assert_eq!(job.target, 2);
    assert_eq!(job.claims, vec![2]);
    assert_eq!(job.started_at, T0);
    assert_eq!(st.time_floor, T0, "started_at is the committed time_floor");
    assert_eq!(job.duration_secs, 10);
    assert_eq!(job.started_by.via, Via::Mcp);
    assert_eq!(job.started_by.os_user, "alex");
    assert_eq!(job.start_request_id, env.request_id);
    assert_eq!(job.started_rev, 1);
    assert_eq!(st.revision, 1);
    assert!(job.approval.is_none());
    // The start effect committed with the record.
    assert_eq!(st.disks[1].smart.pending_sectors, job.id);
    let line = last_audit(&w);
    assert_eq!(line["kind"], "commit");
    assert_eq!(line["job"], json!({ "id": job.id, "event": "started" }));
    assert_eq!(line["revision"], 1);
    assert_eq!(w.backend.audit_lines().len(), 2);
}

#[test]
fn a_write_that_does_not_declare_a_job_cannot_start_one() {
    let w = World::new(3);
    let before = w.files();
    let env = call(
        &w.invoker(Risk::Write),
        "storage.fixture.rogue",
        json!({ "disk": "disk1" }),
    );
    assert_eq!(err(&env).code, ErrorCode::Internal);
    assert_eq!(w.files(), before);
}

#[test]
fn due_boundaries_one_second_before_and_exactly_at() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    let before = w.files();

    w.clock.set(T0 + 9);
    let env = settle(&inv, job.id);
    assert_reason(&env, ErrorCode::Precondition, "job_running");
    assert_eq!(err(&env).details["eta_secs"], json!(1));
    assert_eq!(w.files(), before, "job_running writes nothing");

    w.clock.set(T0 + 10);
    let done = ok_job(&settle(&inv, job.id));
    assert_eq!(done.phase, JobPhase::Succeeded);
    assert_eq!(done.finished_at, Some(T0 + 10));
    assert_eq!(done.finished_rev, Some(2));
    assert_eq!(done.progress_pct, Some(100));
    let st = w.backend.state();
    assert_eq!((st.revision, st.time_floor), (2, T0 + 10));
    assert_eq!(
        last_audit(&w)["job"],
        json!({ "id": job.id, "event": "succeeded" })
    );
    // The claim is released: the disk can be used again.
    start(&inv, "disk1");
}

#[test]
fn zero_duration_is_due_at_once_but_still_needs_a_settle() {
    let w = World::new(3);
    w.backend.job_secs.store(0, Ordering::SeqCst);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    assert_reason(
        &call(&inv, "storage.fixture.test", json!({ "disk": "disk1" })),
        ErrorCode::Conflict,
        "resource_busy",
    );
    assert_reason(
        &cancel(&inv, job.id),
        ErrorCode::Precondition,
        "job_finished",
    );
    assert_eq!(ok_job(&settle(&inv, job.id)).finished_at, Some(T0));
}

#[test]
fn the_due_judgement_uses_the_sample_taken_inside_the_lock() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    // The request is sent before the due time but gets the lock after it.
    w.clock.set(T0 + 5);
    let clock = w.clock.clone();
    w.backend.set_on_lock(move || clock.set(T0 + 10));
    let done = ok_job(&settle(&inv, job.id));
    w.backend.clear_on_lock();
    assert_eq!(done.finished_at, Some(T0 + 10));
    assert_eq!(w.backend.state().time_floor, T0 + 10);
}

#[test]
fn a_clock_jump_forward_makes_the_job_due_early() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    w.clock.set(T0 + 1_000_000);
    let done = ok_job(&settle(&inv, job.id));
    assert_eq!(done.finished_at, Some(T0 + 1_000_000));
    assert_eq!(done.progress_pct, Some(100));
}

#[test]
fn a_clock_regression_can_make_a_due_job_cancellable_again() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    // A read observes the Job as due (reads never move the floor) ...
    w.clock.set(T0 + 10);
    let env = call(&inv, "job.get", json!({ "id": job.id }));
    assert_eq!(env.data.as_ref().unwrap()["observed"]["due"], json!(true));
    assert_eq!(w.backend.state().time_floor, T0);
    // ... the clock goes back, not below the floor: not due, cancellable.
    w.clock.set(T0 + 5);
    let env = call(&inv, "job.get", json!({ "id": job.id }));
    assert_eq!(env.data.as_ref().unwrap()["observed"]["due"], json!(false));
    let done = ok_job(&cancel(&inv, job.id));
    assert_eq!(done.phase, JobPhase::Cancelled);
    assert_eq!(
        done.finished_at,
        Some(T0 + 5),
        "the lock's now_eff, not the capability's"
    );
    assert_eq!(done.progress_pct, Some(50));
    // The terminal state is irreversible whatever the clock does.
    w.clock.set(T0 + 100);
    assert_eq!(ok_job(&settle(&inv, job.id)).phase, JobPhase::Cancelled);
}

#[test]
fn a_clock_behind_the_floor_judges_at_the_floor() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    w.clock.set(T0 + 4);
    call(&inv, "share.create", json!({ "name": "media" }));
    let job = start(&inv, "disk1");
    assert_eq!(job.started_at, T0 + 4);
    // Back before the floor: now_eff = floor.
    w.clock.set(T0 - 1_000);
    let started = start(&inv, "disk2");
    assert_eq!(started.started_at, T0 + 4);
    let done = ok_job(&cancel(&inv, job.id));
    assert_eq!(done.finished_at, Some(T0 + 4));
    assert_eq!(done.progress_pct, Some(0));
}

// ---------------------------------------------------------------------------
// §6.3 decision order
// ---------------------------------------------------------------------------

#[test]
fn unknown_jobs_are_not_found_for_both_transitions() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    for env in [settle(&inv, 99), cancel(&inv, 99)] {
        assert_eq!(err(&env).code, ErrorCode::NotFound);
        assert_eq!(err(&env).details["id"], json!(99));
    }
}

#[test]
fn settle_first_then_cancel_while_not_due() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    w.clock.set(T0 + 3);
    assert_reason(
        &settle(&inv, job.id),
        ErrorCode::Precondition,
        "job_running",
    );
    let done = ok_job(&cancel(&inv, job.id));
    assert_eq!(
        done.phase,
        JobPhase::Cancelled,
        "settle-first never reports cancelled"
    );
    assert_eq!(
        last_audit(&w)["job"],
        json!({ "id": job.id, "event": "cancelled" })
    );
    assert_eq!(w.backend.settlements.load(Ordering::SeqCst), 0);
}

#[test]
fn cancel_first_then_settle_returns_the_cancelled_record_unchanged() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    w.clock.set(T0 + 3);
    let cancelled = ok_job(&cancel(&inv, job.id));
    let before = w.files();
    let revision = w.revision();

    w.clock.set(T0 + 50);
    let env = settle(&inv, job.id);
    assert_eq!(ok_job(&env), cancelled);
    assert_eq!(env.meta.revision, Some(revision));
    // Cancelling again is idempotent too.
    let env = cancel(&inv, job.id);
    assert_eq!(ok_job(&env), cancelled);
    assert_eq!(env.meta.revision, Some(revision));
    assert_eq!(w.files(), before, "terminal replies write nothing");
    assert_eq!(w.backend.settlements.load(Ordering::SeqCst), 0);
}

#[test]
fn cancel_of_a_due_or_finished_job_is_job_finished() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    w.clock.set(T0 + 10);
    let before = w.files();
    assert_reason(
        &cancel(&inv, job.id),
        ErrorCode::Precondition,
        "job_finished",
    );
    assert_eq!(w.files(), before);
    w.backend.fail_next.store(true, Ordering::SeqCst);
    let failed = ok_job(&settle(&inv, job.id));
    assert_eq!(failed.phase, JobPhase::Failed);
    assert_eq!(failed.progress_pct, Some(99));
    assert!(failed.error.is_some());
    assert_eq!(
        last_audit(&w)["job"],
        json!({ "id": job.id, "event": "failed" })
    );
    // The failure effect committed with the terminal record.
    assert_eq!(w.backend.state().disks[0].health, DiskHealth::Failing);
    let env = cancel(&inv, job.id);
    assert_reason(&env, ErrorCode::Precondition, "job_finished");
    assert_eq!(err(&env).details["phase"], json!("failed"));
}

#[test]
fn two_settles_make_one_commit_and_report_the_same_terminal_state() {
    let w = World::new(3);
    let job = start(&w.invoker(Risk::Write), "disk1");
    w.clock.set(T0 + 10);
    let commits = w.backend.commits.load(Ordering::SeqCst);
    let revision = w.revision();
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let inv = w.invoker(Risk::Write);
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                let env = settle(&inv, job.id);
                (ok_job(&env), env.meta.revision)
            })
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(results[0], results[1]);
    assert_eq!(results[0].0.phase, JobPhase::Succeeded);
    assert_eq!(results[0].1, Some(revision + 1));
    assert_eq!(w.backend.commits.load(Ordering::SeqCst), commits + 1);
    assert_eq!(w.backend.settlements.load(Ordering::SeqCst), 1);
    let settled: Vec<_> = w
        .backend
        .audit_lines()
        .into_iter()
        .filter(|l| l["job"]["event"] == "succeeded")
        .collect();
    assert_eq!(settled.len(), 1);
}

#[test]
fn dry_runs_of_transitions_report_the_same_errors_and_write_nothing() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    let job = start(&inv, "disk1");
    let before = w.files();
    w.clock.set(T0 + 2);
    let env = call(&inv, "job.settle", json!({ "id": job.id, "dry_run": true }));
    assert_reason(&env, ErrorCode::Precondition, "job_running");
    let env = call(&inv, "job.cancel", json!({ "id": job.id, "dry_run": true }));
    assert!(env.ok && env.plan.is_some(), "{env:?}");
    let env = call(&inv, "job.cancel", json!({ "id": 99, "dry_run": true }));
    assert_eq!(err(&env).code, ErrorCode::NotFound);
    w.clock.set(T0 + 10);
    let env = call(&inv, "job.settle", json!({ "id": job.id, "dry_run": true }));
    assert!(env.ok, "{env:?}");
    assert_eq!(w.files(), before);
    assert_eq!(w.backend.settlements.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------------------
// K25: cancel needs the permission to start
// ---------------------------------------------------------------------------

/// A config dir whose `config.toml` is rewritten by the test.
struct ConfigDir(PathBuf);

impl ConfigDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir =
            std::env::temp_dir().join(format!("nasone-l301-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        Self(dir)
    }

    fn write(path: &Path, max_risk: &str, deny: &str) {
        std::fs::write(
            config_path(path),
            format!("[profiles.default]\nmax_risk = \"{max_risk}\"\ndeny = [{deny}]\n"),
        )
        .expect("config.toml");
    }
}

impl Drop for ConfigDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(config_path(&self.0));
        let _ = std::fs::remove_dir(&self.0);
    }
}

/// Starts the destructive fixture Job through the full token path.
fn start_high_risk(w: &World, inv: &LocalInvoker, disk: &str) -> (Job, String) {
    let env = inv.invoke(InvokeRequest::new(
        "storage.fixture.scrub",
        json!({ "disk": disk, "dry_run": true }),
        human(),
    ));
    assert!(env.ok, "{env:?}");
    let token = env.plan.unwrap().confirmation.expect("token").token;
    let env = inv.invoke(
        InvokeRequest::new("storage.fixture.scrub", json!({ "disk": disk }), human())
            .with_confirm_token(token.clone())
            .with_approval(Approval::terminal("alex")),
    );
    let job = ok_job(&env);
    let line = last_audit(w);
    assert_eq!(line["job"], json!({ "id": job.id, "event": "started" }));
    assert_eq!(
        line["approval"],
        json!({ "source": "terminal", "by": "alex" })
    );
    (job, token)
}

#[test]
fn cancel_is_refused_when_the_policy_no_longer_allows_the_origin() {
    let w = World::new(3);
    let admin = w.invoker(Risk::Destructive);
    let (job, _) = start_high_risk(&w, &admin, "disk1");
    assert_eq!(job.started_by.via, Via::Cli);
    let approval = job.approval.clone().expect("approval recorded");
    assert_eq!(
        (approval.source, approval.by.as_str()),
        (ApprovalSource::Terminal, "alex")
    );

    // A write-level process may not cancel a destructive Job.
    let writer = w.invoker(Risk::Write);
    let before = w.files();
    let env = cancel(&writer, job.id);
    assert_reason(
        &env,
        ErrorCode::PermissionDenied,
        "job_origin_not_permitted",
    );
    assert_eq!(err(&env).details["origin"], json!("storage.fixture.scrub"));
    assert!(env.warnings.is_empty());
    assert_eq!(w.files(), before, "no refusal line, no byte changed");
    // settle only needs its own write permission (not due yet here).
    assert_reason(
        &settle(&writer, job.id),
        ErrorCode::Precondition,
        "job_running",
    );

    // The admin cancels; afterwards the origin check still comes first.
    let cancelled = ok_job(&cancel(&admin, job.id));
    assert_eq!(cancelled.phase, JobPhase::Cancelled);
    let before = w.files();
    assert_reason(
        &cancel(&writer, job.id),
        ErrorCode::PermissionDenied,
        "job_origin_not_permitted",
    );
    assert_eq!(ok_job(&cancel(&admin, job.id)), cancelled);
    assert_eq!(ok_job(&settle(&writer, job.id)), cancelled);
    assert_eq!(w.files(), before);
}

#[test]
fn the_origin_policy_is_reread_inside_the_lock() {
    let w = World::new(3);
    let dir = ConfigDir::new("origin");
    ConfigDir::write(&dir.0, "write", "");
    let inv = w.invoker(Risk::Write).with_config_dir(&dir.0);
    let job = start(&inv, "disk1");
    let second = start(&inv, "disk2");

    // Allowed outside the lock; the deny lands while the request queues.
    let path = dir.0.clone();
    w.backend.set_on_lock(move || {
        ConfigDir::write(&path, "write", "\"storage.fixture.*\"");
    });
    let before = w.files();
    let env = cancel(&inv, job.id);
    w.backend.clear_on_lock();
    assert_reason(
        &env,
        ErrorCode::PermissionDenied,
        "job_origin_not_permitted",
    );
    assert_eq!(w.files(), before);

    // A deny on `job.cancel` itself is the ordinary policy refusal.
    ConfigDir::write(&dir.0, "write", "\"job.cancel\"");
    let env = cancel(&inv, second.id);
    assert_eq!(err(&env).code, ErrorCode::PermissionDenied);
    assert_eq!(err(&env).details["rule"], json!("profile.deny"));

    ConfigDir::write(&dir.0, "write", "");
    assert_eq!(ok_job(&cancel(&inv, job.id)).phase, JobPhase::Cancelled);
}

#[test]
fn a_write_level_start_rereads_its_policy_inside_the_lock() {
    let w = World::new(3);
    let dir = ConfigDir::new("start");
    ConfigDir::write(&dir.0, "write", "");
    let inv = w.invoker(Risk::Write).with_config_dir(&dir.0);

    // Allowed outside the lock; the deny lands while the request queues.
    for dry_run in [true, false] {
        let path = dir.0.clone();
        w.backend.set_on_lock(move || {
            ConfigDir::write(&path, "write", "\"storage.fixture.test\"");
        });
        let before = w.files();
        let mut input = json!({ "disk": "disk1" });
        if dry_run {
            input["dry_run"] = json!(true);
        }
        let env = call(&inv, "storage.fixture.test", input);
        w.backend.clear_on_lock();
        assert_eq!(err(&env).code, ErrorCode::PermissionDenied, "{env:?}");
        assert_eq!(err(&env).details["rule"], json!("profile.deny"));
        assert_eq!(w.files(), before, "no Job, no claim, no audit line");
        ConfigDir::write(&dir.0, "write", "");
    }

    // Without the deny the same start commits.
    assert_eq!(start(&inv, "disk1").phase, JobPhase::Running);
}

/// ADR-003 §6.3: the first policy decision of a Job start, settle or cancel
/// comes after step 0, so a profile that denies all three still sees the
/// older state and the broken chain first.
#[test]
fn step_0_errors_come_before_a_denying_policy() {
    const DENY: &str = "\"storage.fixture.test\", \"job.settle\", \"job.cancel\"";

    // Older state: E_STATE_VERSION, not the deny.
    let w = World::new(2);
    let dir = ConfigDir::new("order-v2");
    ConfigDir::write(&dir.0, "write", DENY);
    let inv = w.invoker(Risk::Write).with_config_dir(&dir.0);
    let before = w.files();
    for dry_run in [false, true] {
        let mut start_in = json!({ "disk": "disk1" });
        let mut id_in = json!({ "id": 1 });
        if dry_run {
            start_in["dry_run"] = json!(true);
            id_in["dry_run"] = json!(true);
        }
        assert_older(&call(&inv, "storage.fixture.test", start_in));
        assert_older(&call(&inv, "job.settle", id_in.clone()));
        assert_older(&call(&inv, "job.cancel", id_in));
    }
    assert_eq!(w.files(), before);

    // A bound profile that `config.toml` no longer defines: the lock's
    // re-resolution would be E_CONFIG, but the older state comes first.
    let dir = ConfigDir::new("order-gone");
    ConfigDir::write(&dir.0, "write", "");
    let ops = LocalInvoker::new(
        Arc::new(registry()),
        w.backend.clone(),
        ResolvedProfile {
            profile: Profile {
                name: "ops".to_owned(),
                max_risk: Risk::Write,
                ..Profile::builtin_default()
            },
            config_error: None,
        },
    )
    .with_max_risk(Risk::Write)
    .with_clock(w.clock.clone())
    .with_os_user("alex")
    .with_config_dir(&dir.0);
    for dry_run in [false, true] {
        let mut start_in = json!({ "disk": "disk1" });
        let mut id_in = json!({ "id": 1 });
        if dry_run {
            start_in["dry_run"] = json!(true);
            id_in["dry_run"] = json!(true);
        }
        assert_older(&call(&ops, "storage.fixture.test", start_in));
        assert_older(&call(&ops, "job.settle", id_in.clone()));
        assert_older(&call(&ops, "job.cancel", id_in));
    }
    assert_eq!(w.files(), before);

    // Broken chain: a commit reports audit_chain_broken, not the deny.
    let w = World::new(3);
    let dir = ConfigDir::new("order-broken");
    ConfigDir::write(&dir.0, "write", "");
    let inv = w.invoker(Risk::Write).with_config_dir(&dir.0);
    let job = start(&inv, "disk1");
    w.backend.tamper_audit();
    ConfigDir::write(&dir.0, "write", DENY);
    let before = w.files();
    for env in [
        call(&inv, "storage.fixture.test", json!({ "disk": "disk2" })),
        settle(&inv, job.id),
        cancel(&inv, job.id),
    ] {
        assert_reason(&env, ErrorCode::Precondition, "audit_chain_broken");
    }
    assert_eq!(w.files(), before);
    // A dry-run plans past the broken tail, so there the deny decides.
    let env = call(
        &inv,
        "storage.fixture.test",
        json!({ "disk": "disk2", "dry_run": true }),
    );
    assert_eq!(err(&env).details["rule"], json!("profile.deny"), "{env:?}");
}

// ---------------------------------------------------------------------------
// §6.4 / §6.5: high-risk start, nonce, claims
// ---------------------------------------------------------------------------

#[test]
fn facts_flow_from_the_basis_into_the_verified_summary() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Destructive);
    let env = inv.invoke(InvokeRequest::new(
        "storage.fixture.scrub",
        json!({ "disk": "disk3", "dry_run": true }),
        human(),
    ));
    let token = env.plan.unwrap().confirmation.expect("token").token;
    let req = InvokeRequest::new("storage.fixture.scrub", json!({ "disk": "disk3" }), human())
        .with_confirm_token(token.clone());
    let ApprovalVerdict::Missing(pending) = inv.approval_verdict(&req).expect("verdict") else {
        panic!("an approval is missing");
    };
    let basis = Basis {
        target: json!({ "uid": 3, "id": "disk3", "health": "healthy" }),
        dependents: Map::new(),
        semantics: json!({ "duration_secs": 10 }),
    };
    let sealed = canon::seal_basis("storage.fixture.scrub", &basis, SCRUB_KEYS).expect("seal");
    assert_eq!(pending.summary.facts, sealed.facts);
    let key = support::mem_v3::initial_key();
    let payload = token::verify(&key, &token).expect("verified");
    assert_eq!(payload.summary.facts, sealed.facts);
    assert_eq!(payload.fp, sealed.fingerprint);
}

#[test]
fn a_busy_target_refuses_the_redemption_without_consuming_the_nonce() {
    let w = World::new(3);
    let admin = w.invoker(Risk::Destructive);
    let env = admin.invoke(InvokeRequest::new(
        "storage.fixture.scrub",
        json!({ "disk": "disk1", "dry_run": true }),
        human(),
    ));
    let token = env.plan.unwrap().confirmation.expect("token").token;
    // Another Job claims the target after the token was issued.
    let blocker = start(&w.invoker(Risk::Write), "disk1");
    let before = w.files();
    let redeem = || {
        admin.invoke(
            InvokeRequest::new("storage.fixture.scrub", json!({ "disk": "disk1" }), human())
                .with_confirm_token(token.clone())
                .with_approval(Approval::terminal("alex")),
        )
    };
    let env = redeem();
    assert_reason(&env, ErrorCode::Conflict, "resource_busy");
    assert_eq!(err(&env).details["job_id"], json!(blocker.id));
    assert!(env.warnings.is_empty());
    assert_eq!(w.files(), before, "no refusal line, nonce not consumed");
    assert!(w.backend.state().consumed_nonces.is_empty());

    // Once the blocker is terminal the same token redeems (same basis).
    w.clock.set(T0 + 10);
    ok_job(&settle(&admin, blocker.id));
    let env = redeem();
    let job = ok_job(&env);
    let st = w.backend.state();
    assert_eq!(st.consumed_nonces.len(), 1, "consumed with the Job record");
    assert_eq!(job.started_rev, st.revision);
    assert_eq!(job.started_at, T0 + 10);
    let line = last_audit(&w);
    assert_eq!(line["job"]["event"], "started");
    assert_eq!(line["revision"], json!(st.revision));
}

#[test]
fn a_replay_is_reported_before_the_domain_check() {
    let w = World::new(3);
    let admin = w.invoker(Risk::Destructive);
    let (job, token) = start_high_risk(&w, &admin, "disk1");
    let lines = w.backend.audit_lines().len();
    let revision = w.revision();
    // The target is now claimed by the started Job itself: a re-plan would
    // say `resource_busy`, but step 5 (replay) comes first.
    let env = admin.invoke(
        InvokeRequest::new("storage.fixture.scrub", json!({ "disk": "disk1" }), human())
            .with_confirm_token(token)
            .with_approval(Approval::terminal("alex")),
    );
    assert_reason(&env, ErrorCode::PlanInvalid, "replayed");
    assert_eq!(w.revision(), revision);
    let audit = w.backend.audit_lines();
    assert_eq!(audit.len(), lines + 1, "one refusal line");
    assert_eq!(audit.last().unwrap()["reason"], "replayed");
    assert_eq!(w.backend.state().jobs.len(), 1);
    assert_eq!(w.backend.job(job.id).unwrap().phase, JobPhase::Running);
}

#[test]
fn a_start_that_fails_before_the_commit_point_leaves_nothing() {
    let w = World::new(3);
    let admin = w.invoker(Risk::Destructive);
    let env = admin.invoke(InvokeRequest::new(
        "storage.fixture.scrub",
        json!({ "disk": "disk1", "dry_run": true }),
        human(),
    ));
    let token = env.plan.unwrap().confirmation.expect("token").token;
    let before = w.files();
    w.backend.faults(|f| f.state_persist = true);
    let redeem = || {
        admin.invoke(
            InvokeRequest::new("storage.fixture.scrub", json!({ "disk": "disk1" }), human())
                .with_confirm_token(token.clone())
                .with_approval(Approval::terminal("alex")),
        )
    };
    assert_eq!(err(&redeem()).code, ErrorCode::Backend);
    assert_eq!(w.files(), before, "no Job, no claim, nonce unused");
    // The token is still good.
    ok_job(&redeem());
}

#[test]
fn a_start_committed_before_an_audit_failure_is_partial() {
    let w = World::new(3);
    let inv = w.invoker(Risk::Write);
    w.backend.faults(|f| f.audit_append = true);
    let env = call(&inv, "storage.fixture.test", json!({ "disk": "disk1" }));
    let e = err(&env);
    assert_eq!(e.code, ErrorCode::Partial);
    assert_eq!(env.meta.revision, Some(1));
    // The Job exists and claims its disk.
    let st = w.backend.state();
    assert_eq!(st.jobs.len(), 1);
    assert_eq!(st.jobs[0].phase, JobPhase::Running);
    assert_reason(
        &call(&inv, "storage.fixture.test", json!({ "disk": "disk1" })),
        ErrorCode::Conflict,
        "resource_busy",
    );
}

#[test]
fn concurrent_starts_on_one_disk_commit_exactly_once() {
    let w = World::new(3);
    let barrier = Arc::new(Barrier::new(2));
    let handles: Vec<_> = (0..2)
        .map(|_| {
            let inv = w.invoker(Risk::Write);
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                barrier.wait();
                call(&inv, "storage.fixture.test", json!({ "disk": "disk4" }))
            })
        })
        .collect();
    let envs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let winners: Vec<_> = envs.iter().filter(|e| e.ok).collect();
    assert_eq!(winners.len(), 1);
    let loser = envs.iter().find(|e| !e.ok).unwrap();
    assert_reason(loser, ErrorCode::Conflict, "resource_busy");
    assert_eq!(err(loser).details["job_id"], json!(ok_job(winners[0]).id));
    // Two disks of the same kind can each run one.
    start(&w.invoker(Risk::Write), "disk3");
}

// ---------------------------------------------------------------------------
// J11a: the claims of a repair-shaped Job (in-memory fixture, not a product
// capability)
// ---------------------------------------------------------------------------

/// J11a (ADR-003 §12, §6.5): on the `home-4bay-degraded` shape a repair Job
/// started through the full token path claims exactly the pool, every
/// member (the failed one too), the replacement disk and every volume on the
/// pool; records the repair (pool, slot, failed member, replacement, sizes);
/// commits the Job, its start effects and the consumed nonce in one commit
/// with one audit line. While it runs every claimed resource is
/// `resource_busy` naming the Job (a second repair too, without consuming
/// its nonce or writing a byte); the unclaimed disk is free. A write-level
/// process may not cancel it (`job_origin_not_permitted`, no byte); after
/// the admin's cancel every claim is released.
#[test]
fn j11a_repair_fixture_claims_pool_members_replacement_and_volumes() {
    let w = World {
        backend: Arc::new(support::mem_v3::MemV3::new(3, 5, SUPPORTED)),
        clock: TestClock::at(T0),
    };
    let (pool, volume) = w.backend.seed_degraded_pool();
    let st = w.backend.state();
    let id_of = |uid: Uid| {
        st.disks
            .iter()
            .find(|d| d.uid == uid)
            .map(|d| d.id.clone())
            .expect("disk")
    };
    let members: Vec<String> = pool.disks.iter().map(|u| id_of(*u)).collect();
    assert_eq!(members, ["disk1", "disk2", "disk3"]);
    let replacement = st
        .disks
        .iter()
        .find(|d| d.id == "disk4")
        .expect("disk4")
        .clone();
    let outsider = "disk5";

    let admin = w.invoker(Risk::Destructive);
    let input = json!({ "pool": "pool1", "disk": "disk4" });
    let issue = || {
        let mut dry = input.clone();
        dry["dry_run"] = json!(true);
        let env = admin.invoke(InvokeRequest::new("storage.fixture.repair", dry, human()));
        assert!(env.ok, "{env:?}");
        env.plan.unwrap().confirmation.expect("token").token
    };
    let redeem = |token: &str| {
        admin.invoke(
            InvokeRequest::new("storage.fixture.repair", input.clone(), human())
                .with_confirm_token(token.to_owned())
                .with_approval(Approval::terminal("alex")),
        )
    };
    let token = issue();
    // A second token for the same repair, issued before the first starts.
    let token2 = issue();
    let rev0 = w.revision();
    let lines0 = w.backend.audit_lines().len();
    let job = ok_job(&redeem(&token));

    // The claim set and the repair record.
    let mut want: Vec<Uid> = vec![pool.uid];
    want.extend(pool.disks.iter().copied());
    want.push(replacement.uid);
    want.push(volume.uid);
    let set = |v: &[Uid]| v.iter().copied().collect::<std::collections::BTreeSet<_>>();
    assert_eq!(set(&job.claims), set(&want), "{:?}", job.claims);
    assert_eq!(job.claims.len(), want.len(), "no duplicate claim");
    assert_eq!(job.target, pool.uid);
    assert_eq!(
        job.repair,
        Some(JobRepair {
            pool: pool.uid,
            slot: 1,
            failed_disk: pool.disks[1],
            replacement: replacement.uid,
            pool_size_bytes: pool.size_bytes,
            replacement_size_bytes: replacement.size_bytes,
        })
    );
    // One commit: Job, start effects, consumed nonce, one audit line.
    let st = w.backend.state();
    assert_eq!(st.revision, rev0 + 1);
    assert_eq!(job.started_rev, st.revision);
    assert_eq!(st.consumed_nonces.len(), 1);
    assert_eq!(st.jobs.len(), 1);
    assert_eq!(st.pools[0].status, PoolStatus::Repairing);
    assert_eq!(
        st.pools[0].disks[1], replacement.uid,
        "replacement in the slot"
    );
    let rep = st
        .disks
        .iter()
        .find(|d| d.uid == replacement.uid)
        .expect("disk4");
    assert_eq!(
        (rep.status, rep.pool),
        (DiskStatus::Rebuilding, Some(pool.uid))
    );
    let lines = w.backend.audit_lines();
    assert_eq!(lines.len(), lines0 + 1);
    assert_eq!(
        lines.last().unwrap()["job"],
        json!({ "id": job.id, "event": "started" })
    );

    // Every claimed resource is busy, naming the Job; nothing is written.
    let writer = w.invoker(Risk::Write);
    let before = w.files();
    let mut targets: Vec<(&str, String)> =
        vec![("pool", "pool1".into()), ("volume", "volume1".into())];
    targets.extend(members.iter().map(|m| ("disk", m.clone())));
    targets.push(("disk", "disk4".into()));
    for (kind, name) in &targets {
        let env = call(
            &writer,
            "storage.fixture.hold",
            json!({ "kind": kind, "name": name }),
        );
        assert_reason(&env, ErrorCode::Conflict, "resource_busy");
        assert_eq!(err(&env).details["job_id"], json!(job.id), "{kind} {name}");
        if *kind == "disk" {
            let env = call(&writer, "storage.fixture.test", json!({ "disk": name }));
            assert_reason(&env, ErrorCode::Conflict, "resource_busy");
        }
    }
    assert_eq!(w.files(), before, "busy refusals write nothing");
    // A second repair of the same pool: its dry-run is busy, and the token
    // issued before the first started is busy at redemption, its nonce kept.
    assert!(issue_after_busy(&admin, &input).is_none());
    let env = redeem(&token2);
    assert_reason(&env, ErrorCode::Conflict, "resource_busy");
    assert_eq!(err(&env).details["job_id"], json!(job.id));
    assert_eq!(w.files(), before, "no refusal line, nonce not consumed");
    assert_eq!(w.backend.state().consumed_nonces.len(), 1);
    // The disk outside every claim is free.
    let free = call(
        &writer,
        "storage.fixture.hold",
        json!({ "kind": "disk", "name": outsider }),
    );
    assert!(free.ok, "{free:?}");
    start(&writer, outsider);

    // A write-level process may not cancel the destructive Job.
    let before = w.files();
    assert_reason(
        &cancel(&writer, job.id),
        ErrorCode::PermissionDenied,
        "job_origin_not_permitted",
    );
    assert_eq!(w.files(), before);
    let cancelled = ok_job(&cancel(&admin, job.id));
    assert_eq!(cancelled.phase, JobPhase::Cancelled);
    for (kind, name) in &targets {
        let env = call(
            &writer,
            "storage.fixture.hold",
            json!({ "kind": kind, "name": name }),
        );
        assert!(env.ok, "{kind} {name} released: {env:?}");
    }
}

/// The dry-run of a repair while its pool is claimed: `None` when it is
/// refused `resource_busy` (it issues no token).
fn issue_after_busy(admin: &LocalInvoker, input: &Value) -> Option<String> {
    let mut dry = input.clone();
    dry["dry_run"] = json!(true);
    let env = admin.invoke(InvokeRequest::new("storage.fixture.repair", dry, human()));
    if env.ok {
        return env.plan.and_then(|p| p.confirmation).map(|c| c.token);
    }
    assert_reason(&env, ErrorCode::Conflict, "resource_busy");
    None
}
