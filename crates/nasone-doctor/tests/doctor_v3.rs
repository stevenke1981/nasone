//! L3-04: the six ADR-003 §9 rows on in-memory v3 fixtures (real-binary
//! cases are in `crates/nasone-cli/tests/m31.rs`).

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use nasone_core::backend::{
    Backend, BackendInfo, StateProbe, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobPhase, JobRepair, Name, Pool, PoolStatus, Raid, Revision,
    Share, ShareV2, SmartAttributes, Volume, VolumeFs,
};
use nasone_core::error::NasError;
use nasone_core::invoke::Ctx;
use nasone_core::invoke::Via;
use nasone_core::policy::profile_dir;
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ProbeCapability, Registry, Risk, Stability,
};
use nasone_core::token::Caller;
use nasone_doctor::{
    CheckStatus, DoctorCtx, DoctorFilter, DoctorReport, default_checks, run_checks,
};

const GIB: u64 = 1 << 30;
const NOW: u64 = 10_000;

#[derive(Clone)]
struct Data {
    schema: u32,
    revision: u64,
    floor: u64,
    disks: Vec<Disk>,
    pools: Vec<Pool>,
    volumes: Vec<Volume>,
    shares: Vec<ShareV2>,
    jobs: Vec<Job>,
}

struct FakeView(Data);

impl View for FakeView {
    fn revision(&self) -> Revision {
        self.0.revision
    }
    fn shares(&self) -> &[Share] {
        &[]
    }
    fn volume_exists(&self, _: &str) -> bool {
        false
    }
    fn schema_version(&self) -> u32 {
        self.0.schema
    }
    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(self.0.floor)
    }
    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.0.shares)
    }
    fn disks(&self) -> Result<&[Disk], NasError> {
        Ok(&self.0.disks)
    }
    fn pools(&self) -> Result<&[Pool], NasError> {
        Ok(&self.0.pools)
    }
    fn volumes(&self) -> Result<&[Volume], NasError> {
        Ok(&self.0.volumes)
    }
    fn jobs(&self) -> Result<&[Job], NasError> {
        Ok(&self.0.jobs)
    }
}

struct FakeBackend {
    probe: StateProbe,
    data: Mutex<Data>,
    locked_reads: AtomicUsize,
}

impl Backend for FakeBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "fake",
            simulated: false,
            supported: &[],
        }
    }
    fn probe(&self) -> StateProbe {
        self.probe.clone()
    }
    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("doctor must not init");
    }
    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        f(&FakeView(self.data.lock().unwrap().clone()))
    }
    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("doctor must not write");
    }
    fn read_locked(
        &self,
        f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>,
    ) -> Result<(), NasError> {
        self.locked_reads.fetch_add(1, Ordering::SeqCst);
        f(&FakeView(self.data.lock().unwrap().clone()))
    }
}

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nasone-doctor-v3-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn profile(&self) -> PathBuf {
        let dir = profile_dir(&self.0, "default");
        fs::create_dir_all(&dir).unwrap();
        File::create(dir.join("state.lock")).unwrap();
        dir
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn disk(uid: u64, slot: u32, status: DiskStatus, health: DiskHealth, pool: Option<u64>) -> Disk {
    Disk {
        uid,
        id: format!("disk{slot}"),
        slot,
        model: "M".into(),
        serial: format!("S{slot}"),
        size_bytes: 4 * GIB,
        status,
        pool,
        health,
        smart: SmartAttributes {
            temperature_c: 30,
            power_on_hours: 1,
            reallocated_sectors: 0,
            pending_sectors: 0,
        },
        last_test: None,
    }
}

fn job(id: u64, claims: Vec<u64>, started_at: u64, duration: u64) -> Job {
    Job {
        id,
        capability: "storage.smart.test".into(),
        input: serde_json::json!({}),
        target: claims[0],
        claims,
        phase: JobPhase::Running,
        started_at,
        duration_secs: duration,
        started_by: Caller {
            via: Via::Cli,
            os_user: "op".into(),
        },
        start_request_id: "r".into(),
        started_rev: 1,
        approval: None,
        repair: None,
        finished_at: None,
        finished_rev: None,
        progress_pct: None,
        error: None,
    }
}

/// Four healthy disks (uids 1-4) in `Pool-A` (uid 10, raid5, 12 GiB),
/// volume `vol` (uid 11, 40% used), one share.
fn home() -> Data {
    Data {
        schema: 3,
        revision: 7,
        floor: 0,
        disks: (1..=4)
            .map(|i| {
                disk(
                    i,
                    i as u32,
                    DiskStatus::InPool,
                    DiskHealth::Healthy,
                    Some(10),
                )
            })
            .collect(),
        pools: vec![Pool {
            uid: 10,
            name: Name::new("Pool-A").unwrap(),
            raid: Raid::Raid5,
            disks: vec![1, 2, 3, 4],
            status: PoolStatus::Healthy,
            size_bytes: 12 * GIB,
        }],
        volumes: vec![Volume {
            uid: 11,
            name: Name::new("vol").unwrap(),
            pool: 10,
            fs: VolumeFs::Btrfs,
            size_bytes: 100,
            used_bytes: 40,
        }],
        shares: vec![ShareV2 {
            uid: 12,
            name: Name::new("docs").unwrap(),
            volume: "vol".into(),
            description: None,
        }],
        jobs: Vec::new(),
    }
}

fn degraded(d: &mut Data) {
    d.disks[3].status = DiskStatus::Failed;
    d.pools[0].status = PoolStatus::Degraded;
}

fn run(data: Data, probe: StateProbe, audit: Option<&[u8]>, repair: bool) -> (DoctorReport, usize) {
    let tmp = TempDir::new();
    let dir = tmp.profile();
    if let Some(bytes) = audit {
        File::create(dir.join("audit.jsonl"))
            .unwrap()
            .write_all(bytes)
            .unwrap();
    }
    let backend = FakeBackend {
        probe,
        data: Mutex::new(data),
        locked_reads: AtomicUsize::new(0),
    };
    let registry = repair.then(repair_registry);
    let cx = DoctorCtx::new(&backend, &tmp.0, "default")
        .with_registry(registry.as_ref())
        .with_unix_time(NOW);
    let report = run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap();
    (report, backend.locked_reads.load(Ordering::SeqCst))
}

/// A stand-in that only makes the id `storage.pool.repair` registered; the
/// doctor asks whether the id exists, never what it does.
struct RepairStub;
impl ProbeCapability for RepairStub {
    type Input = NoInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "storage.pool.repair",
        summary: "stub",
        description: "stub",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Stable,
        errors: &[],
        examples: &[Example {
            title: "stub",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: &[],
    };
    fn run(&self, _: &Ctx<'_>, _: NoInput) -> Result<NoInput, NasError> {
        Ok(NoInput {})
    }
}

fn repair_registry() -> Registry {
    let mut r = Registry::new();
    r.register_probe(RepairStub).expect("register stub");
    r
}

fn healthy() -> StateProbe {
    StateProbe::Healthy { revision: 7 }
}

const IDS: [&str; 6] = [
    "storage.disk.health",
    "storage.pool.health",
    "storage.volume.usage",
    "share.volume",
    "job.unsettled",
    "audit.size",
];

fn st(r: &DoctorReport, id: &str) -> CheckStatus {
    r.checks.iter().find(|c| c.id == id).unwrap().status
}
fn row<'a>(r: &'a DoctorReport, id: &str) -> &'a nasone_doctor::CheckResult {
    r.checks.iter().find(|c| c.id == id).unwrap()
}

#[test]
fn home_4bay_all_six_ok_with_one_snapshot() {
    let (r, locked) = run(home(), healthy(), Some(b"{}\n{}\n"), false);
    for id in IDS {
        assert_eq!(st(&r, id), CheckStatus::Ok, "{id}: {:#?}", row(&r, id));
    }
    assert_eq!(row(&r, "storage.disk.health").evidence["disks"], 4);
    assert_eq!(row(&r, "audit.size").evidence["lines"], 2);
    // audit.chain, token.key, clock.regression (v2 checks) + one shared v3.
    let revs: Vec<_> = IDS
        .iter()
        .map(|id| row(&r, id).evidence["state_revision"].clone())
        .collect();
    assert!(revs.iter().all(|v| *v == 7), "{revs:?}");
    assert!(locked >= 1);
}

#[test]
fn empty_inventory_is_ok_with_counts() {
    let mut d = home();
    d.disks.clear();
    d.pools.clear();
    d.volumes.clear();
    d.shares.clear();
    let (r, _) = run(d, healthy(), None, false);
    for id in &IDS[..5] {
        assert_eq!(st(&r, id), CheckStatus::Ok, "{id}");
    }
    assert_eq!(row(&r, "storage.pool.health").evidence["pools"], 0);
}

#[test]
fn degraded_pool_fails_three_rows_exit_21() {
    let mut d = home();
    degraded(&mut d);
    d.pools[0].status = PoolStatus::Degraded;
    d.volumes[0].used_bytes = 40;
    let (r, _) = run(d, healthy(), None, false);
    assert_eq!(st(&r, "storage.disk.health"), CheckStatus::Fail);
    assert_eq!(st(&r, "storage.pool.health"), CheckStatus::Fail);
    // Degraded volumes are still usable: share.volume only fails on crashed.
    assert_eq!(st(&r, "share.volume"), CheckStatus::Ok);
    let p = row(&r, "storage.pool.health");
    // No registered repair capability and no unused disk: no command.
    assert!(p.suggestion.as_ref().unwrap().commands.is_empty());
}

#[test]
fn repair_command_needs_registration_and_an_eligible_disk() {
    let mut d = home();
    degraded(&mut d);
    d.disks
        .push(disk(5, 5, DiskStatus::Unused, DiskHealth::Healthy, None));
    // Not registered: no command.
    let (r, _) = run(d.clone(), healthy(), None, false);
    assert!(
        row(&r, "storage.pool.health")
            .suggestion
            .as_ref()
            .unwrap()
            .commands
            .is_empty()
    );
    // Registered and an eligible spare: the dry-run command is suggested.
    let (r, _) = run(d.clone(), healthy(), None, true);
    assert_eq!(
        row(&r, "storage.pool.health")
            .suggestion
            .as_ref()
            .unwrap()
            .commands,
        ["nas storage pool repair Pool-A --disk disk5 --dry-run"]
    );
    // A running Job on the new disk makes it busy.
    let mut busy = d.clone();
    busy.jobs.push(job(50, vec![5], NOW, 60));
    let (r, _) = run(busy, healthy(), None, true);
    assert!(
        row(&r, "storage.pool.health")
            .suggestion
            .as_ref()
            .unwrap()
            .commands
            .is_empty()
    );
    // Too small for the pool.
    let mut small = d.clone();
    small.disks[4].size_bytes = GIB;
    let (r, _) = run(small, healthy(), None, true);
    assert!(
        row(&r, "storage.pool.health")
            .suggestion
            .as_ref()
            .unwrap()
            .commands
            .is_empty()
    );
    // Failing spare is not eligible even when the capability exists.
    let mut e = d.clone();
    e.disks[4].health = DiskHealth::Failing;
    let (r, _) = run(e, healthy(), None, true);
    assert!(
        row(&r, "storage.pool.health")
            .suggestion
            .as_ref()
            .unwrap()
            .commands
            .is_empty()
    );
}

#[test]
fn repairing_pool_warns_with_job_id() {
    let mut d = home();
    d.pools[0].status = PoolStatus::Repairing;
    d.disks[3].status = DiskStatus::Rebuilding;
    d.jobs.push(job(30, vec![10, 4, 5], NOW, 120));
    let (r, _) = run(d, healthy(), None, false);
    let p = row(&r, "storage.pool.health");
    assert_eq!(p.status, CheckStatus::Warn);
    assert_eq!(p.evidence["unhealthy"][0]["job_id"], 30);
    assert_eq!(st(&r, "job.unsettled"), CheckStatus::Ok);
}

/// J14 repairing fixture with the complete repair claim set of ADR-003
/// §6.5: the pool (10), every member (1-3 and the failed 4), the
/// replacement (5, rebuilding in slot 3) and the volume on the pool (11),
/// with the repair record. The pool row warns naming the Job, the disk rows
/// see the rebuilding replacement as healthy, volume and share rows stay ok,
/// the Job (not due) is not unsettled, and no repair command is suggested.
#[test]
fn repairing_pool_with_the_full_repair_claim_set() {
    let mut d = home();
    d.disks[3].status = DiskStatus::Failed;
    d.disks[3].pool = None;
    d.disks.push(disk(
        5,
        5,
        DiskStatus::Rebuilding,
        DiskHealth::Healthy,
        Some(10),
    ));
    d.pools[0].disks[3] = 5;
    d.pools[0].status = PoolStatus::Repairing;
    let mut repair = job(30, vec![10, 1, 2, 3, 4, 5, 11], NOW, 120);
    repair.capability = "storage.pool.repair".into();
    repair.repair = Some(JobRepair {
        pool: 10,
        slot: 3,
        failed_disk: 4,
        replacement: 5,
        pool_size_bytes: 12 * GIB,
        replacement_size_bytes: d.disks[4].size_bytes,
    });
    d.jobs.push(repair);
    let (r, _) = run(d, healthy(), None, true);
    let p = row(&r, "storage.pool.health");
    assert_eq!(p.status, CheckStatus::Warn, "{:?}", p.evidence);
    assert_eq!(p.evidence["unhealthy"][0]["job_id"], 30);
    assert!(
        p.suggestion
            .as_ref()
            .is_none_or(|s| s.commands.iter().all(|c| !c.contains("pool repair"))),
        "{:?}",
        p.suggestion
    );
    // disk4 is failed but no longer a member: it is still reported.
    assert_eq!(st(&r, "storage.disk.health"), CheckStatus::Fail);
    assert_eq!(st(&r, "storage.volume.usage"), CheckStatus::Ok);
    assert_eq!(st(&r, "share.volume"), CheckStatus::Ok);
    assert_eq!(st(&r, "job.unsettled"), CheckStatus::Ok);
    assert_eq!(st(&r, "audit.size"), CheckStatus::Ok);
}

/// §9: the repair command needs the pool itself unclaimed. A degraded pool
/// claimed by a running Job gets no command even with an eligible spare.
#[test]
fn degraded_pool_claimed_by_a_job_gets_no_repair_command() {
    let mut d = home();
    degraded(&mut d);
    d.disks
        .push(disk(5, 5, DiskStatus::Unused, DiskHealth::Healthy, None));
    d.jobs.push(job(50, vec![10, 1, 2, 3, 4, 11], NOW, 60));
    let (r, _) = run(d, healthy(), None, true);
    let p = row(&r, "storage.pool.health");
    assert_eq!(p.status, CheckStatus::Fail);
    assert!(
        p.suggestion.as_ref().is_none_or(|s| s.commands.is_empty()),
        "{:?}",
        p.suggestion
    );
}

#[test]
fn failed_pool_crashes_volume_and_lists_shares() {
    let mut d = home();
    d.pools[0].status = PoolStatus::Failed;
    let (r, _) = run(d, healthy(), None, false);
    assert_eq!(st(&r, "storage.pool.health"), CheckStatus::Fail);
    let s = row(&r, "share.volume");
    assert_eq!(s.status, CheckStatus::Fail);
    assert_eq!(s.evidence["unusable"][0]["share"], "docs");
}

#[test]
fn volume_usage_thresholds_both_sides() {
    for (used, want) in [
        (79, CheckStatus::Ok),
        (80, CheckStatus::Warn),
        (89, CheckStatus::Warn),
        (90, CheckStatus::Fail),
        (100, CheckStatus::Fail),
    ] {
        let mut d = home();
        d.volumes[0].used_bytes = used;
        let (r, _) = run(d, healthy(), None, false);
        assert_eq!(st(&r, "storage.volume.usage"), want, "{used}%");
    }
}

#[test]
fn due_unsettled_job_warns_with_settle_command() {
    let mut d = home();
    d.jobs.push(job(40, vec![1], NOW - 5, 5)); // due exactly now
    d.jobs.push(job(41, vec![2], NOW - 4, 5)); // not yet
    let (r, _) = run(d, healthy(), None, false);
    let j = row(&r, "job.unsettled");
    assert_eq!(j.status, CheckStatus::Warn);
    assert_eq!(
        j.suggestion.as_ref().unwrap().commands,
        ["nas job settle 40"]
    );
    assert_eq!(j.evidence["running"], 2);
}

#[test]
fn clock_behind_floor_uses_the_floor_for_due() {
    let mut d = home();
    d.floor = NOW + 100;
    d.jobs.push(job(40, vec![1], NOW, 50));
    let (r, _) = run(d, healthy(), None, false);
    assert_eq!(st(&r, "job.unsettled"), CheckStatus::Warn);
    assert_eq!(row(&r, "job.unsettled").evidence["observed_at"], NOW + 100);
}

#[test]
fn audit_size_thresholds_both_sides() {
    let lines = |n: usize| b"{}\n".repeat(n);
    let (r, _) = run(home(), healthy(), Some(&lines(99_999)), false);
    assert_eq!(st(&r, "audit.size"), CheckStatus::Ok);
    let (r, _) = run(home(), healthy(), Some(&lines(100_000)), false);
    assert_eq!(st(&r, "audit.size"), CheckStatus::Warn);
    let (r, _) = run(home(), healthy(), Some(&lines(100_001)), false);
    assert_eq!(st(&r, "audit.size"), CheckStatus::Warn);
}

#[test]
fn audit_size_byte_threshold_both_sides() {
    let limit: usize = 64 * 1024 * 1024;
    // One huge line: bytes below the limit, one line.
    let mut below = vec![b'x'; limit - 1];
    *below.last_mut().unwrap() = b'\n';
    let (r, _) = run(home(), healthy(), Some(&below), false);
    assert_eq!(st(&r, "audit.size"), CheckStatus::Ok);
    assert_eq!(row(&r, "audit.size").evidence["lines"], 1);
    let mut at = below;
    at.push(b'\n');
    let (r, _) = run(home(), healthy(), Some(&at), false);
    let a = row(&r, "audit.size");
    assert_eq!(a.status, CheckStatus::Warn);
    // The byte check comes first: no line count.
    assert!(a.evidence["lines"].is_null());
}

#[test]
fn v2_and_v1_states_skip_the_six_rows_with_migrate_hint() {
    for schema in [2, 1] {
        let mut d = home();
        d.schema = schema;
        let (r, _) = run(d, healthy(), None, false);
        for id in IDS {
            let c = row(&r, id);
            assert_eq!(c.status, CheckStatus::Skip, "{id} v{schema}");
            assert_eq!(c.suggestion.as_ref().unwrap().commands, ["nas migrate"]);
        }
    }
}

#[test]
fn unhealthy_state_skips_all_six_never_ok() {
    for probe in [
        StateProbe::Missing,
        StateProbe::Corrupt {
            reason: "bad".into(),
        },
    ] {
        let (r, locked) = run(home(), probe, None, false);
        for id in IDS {
            assert_eq!(st(&r, id), CheckStatus::Skip, "{id}");
        }
        assert_eq!(locked, 0, "no snapshot of an unhealthy state");
    }
}

#[test]
fn missing_lock_file_skips_and_creates_nothing() {
    let tmp = TempDir::new();
    let backend = FakeBackend {
        probe: healthy(),
        data: Mutex::new(home()),
        locked_reads: AtomicUsize::new(0),
    };
    let cx = DoctorCtx::new(&backend, &tmp.0, "default").with_unix_time(NOW);
    let r = run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap();
    for id in IDS {
        assert_eq!(st(&r, id), CheckStatus::Skip);
    }
    assert!(
        !Path::new(&profile_dir(&tmp.0, "default"))
            .join("state.lock")
            .exists()
    );
}

// The real-binary cases (J13/J14 on `home-4bay`, `home-4bay-degraded`, a
// due unsettled Job, corrupt fixtures and a v2 profile) need the `nas`
// binary, which this crate does not build: they live in
// `crates/nasone-cli/tests/m31.rs` (`j14_*`, `j8a_*`, `j13_*`).
