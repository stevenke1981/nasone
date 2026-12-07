//! L-03: doctor checks, runner, registration and read-only guarantees.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nasone_core::audit::{self, Anchor, LineKind};
use nasone_core::backend::{
    AuditHead, Backend, BackendInfo, LegacyAuditRecord, RevisionRange, StateProbe, View,
    WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{Revision, Share};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{Actor, ActorKind, InvokeRequest, Invoker, LocalInvoker, Via};
use nasone_core::policy::{ResolvedProfile, load_profiles_config, profile_dir, resolve_profile};
use nasone_core::registry::{Registry, Risk, cli_path};
use nasone_core::token::TokenKey;
use nasone_doctor::{
    CheckResult, CheckStatus, DoctorCtx, DoctorEnv, DoctorFilter, DoctorReport, LockProbe,
    default_checks, probe_lock, register, run_checks,
};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Fake backend and temp dirs
// ---------------------------------------------------------------------------

/// What the fake's key looks like to `View::token_key`.
#[derive(Clone)]
enum KeySpec {
    /// Readable key of this generation.
    Ok(u64),
    /// `View::token_key` fails with this reason.
    Err(&'static str),
}

/// Contents of a fake v2 snapshot; `audit.jsonl` is read from disk on demand.
#[derive(Clone)]
struct V2Fixture {
    revision: u64,
    head: AuditHead,
    audit_path: PathBuf,
    time_floor: u64,
    state_generation: u64,
    key: KeySpec,
    /// The migration record (`View::legacy_audit`).
    legacy: Option<LegacyAuditRecord>,
}

/// Secret bytes of the fake key; must never show up in a report.
const FAKE_SECRET: [u8; 32] = [0xAB; 32];

struct FakeView {
    schema: u32,
    v2: Option<V2Fixture>,
}

fn v2_missing() -> NasError {
    NasError::unsupported("fake view has no v2 data")
}

impl View for FakeView {
    fn revision(&self) -> Revision {
        self.v2.as_ref().map_or(0, |v| v.revision)
    }
    fn shares(&self) -> &[Share] {
        &[]
    }
    fn volume_exists(&self, _: &str) -> bool {
        false
    }
    fn schema_version(&self) -> u32 {
        self.schema
    }
    fn audit_head(&self) -> Result<&AuditHead, NasError> {
        self.v2.as_ref().map(|v| &v.head).ok_or_else(v2_missing)
    }
    fn audit_bytes(&self) -> Result<Vec<u8>, NasError> {
        let v = self.v2.as_ref().ok_or_else(v2_missing)?;
        fs::read(&v.audit_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                NasError::not_found("audit.jsonl is missing")
            } else {
                NasError::backend(e.to_string())
            }
        })
    }
    fn legacy_audit(&self) -> Result<Option<LegacyAuditRecord>, NasError> {
        Ok(self.v2.as_ref().ok_or_else(v2_missing)?.legacy.clone())
    }
    fn time_floor(&self) -> Result<u64, NasError> {
        self.v2
            .as_ref()
            .map(|v| v.time_floor)
            .ok_or_else(v2_missing)
    }
    fn key_generation(&self) -> Result<u64, NasError> {
        self.v2
            .as_ref()
            .map(|v| v.state_generation)
            .ok_or_else(v2_missing)
    }
    fn token_key(&self) -> Result<TokenKey, NasError> {
        match self.v2.as_ref().ok_or_else(v2_missing)?.key {
            KeySpec::Ok(g) => Ok(TokenKey::new(g, FAKE_SECRET)),
            KeySpec::Err(r) if r == reason::PLATFORM_NOT_VERIFIED => {
                Err(NasError::unsupported("platform").with_reason(reason::PLATFORM_NOT_VERIFIED))
            }
            KeySpec::Err(r) => Err(NasError::precondition("key").with_detail("reason", r)),
        }
    }
}

struct FakeBackend {
    probe: Mutex<StateProbe>,
    simulated: bool,
    schema: u32,
    v2: Mutex<Option<V2Fixture>>,
    /// Calls to `read_locked`.
    locked_reads: AtomicUsize,
}

impl FakeBackend {
    fn new(probe: StateProbe, simulated: bool) -> Self {
        Self {
            probe: Mutex::new(probe),
            simulated,
            schema: 2,
            v2: Mutex::new(None),
            locked_reads: AtomicUsize::new(0),
        }
    }

    fn v1(mut self) -> Self {
        self.schema = 1;
        self
    }

    fn with_v2(self, fixture: V2Fixture) -> Self {
        *self.v2.lock().unwrap() = Some(fixture);
        self
    }

    fn view(&self) -> FakeView {
        FakeView {
            schema: self.schema,
            v2: self.v2.lock().unwrap().clone(),
        }
    }
}

impl Backend for FakeBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "fake",
            simulated: self.simulated,
            supported: &["doctor.run", "audit.verify"],
        }
    }
    fn probe(&self) -> StateProbe {
        self.probe
            .lock()
            .map(|p| p.clone())
            .unwrap_or(StateProbe::Missing)
    }
    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("doctor must not init");
    }
    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        f(&self.view())
    }
    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("doctor must not write");
    }
    fn read_locked(
        &self,
        f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>,
    ) -> Result<(), NasError> {
        self.locked_reads.fetch_add(1, Ordering::SeqCst);
        if self.schema == 1 {
            return Err(nasone_core::backend::v1_migration_required());
        }
        if self.v2.lock().unwrap().is_none() {
            return Err(v2_missing());
        }
        f(&self.view())
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static N: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nasone-doctor-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn listing(root: &Path) -> BTreeSet<(String, u64)> {
    fn walk(dir: &Path, out: &mut BTreeSet<(String, u64)>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let meta = e.metadata().unwrap();
            out.insert((e.path().display().to_string(), meta.len()));
            if meta.is_dir() {
                walk(&e.path(), out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, &mut out);
    out
}

/// Creates `<root>/profiles/default` with a lock file; returns the profile dir.
fn init_dirs(root: &Path) -> PathBuf {
    let dir = profile_dir(root, "default");
    fs::create_dir_all(&dir).unwrap();
    File::create(dir.join("state.lock")).unwrap();
    dir
}

fn audit_lines(revs: &[u64]) -> String {
    revs.iter()
        .map(|r| format!("{{\"revision\":{r},\"capability\":\"share.create\"}}\n"))
        .collect()
}

fn run_all(
    backend: &dyn Backend,
    root: &Path,
    config_error: Option<&NasError>,
    registry: Option<&Registry>,
) -> DoctorReport {
    let cx = DoctorCtx::new(backend, root, "default")
        .with_config_error(config_error)
        .with_registry(registry);
    run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap()
}

fn find<'a>(report: &'a DoctorReport, id: &str) -> &'a CheckResult {
    report.checks.iter().find(|c| c.id == id).unwrap()
}

fn status(report: &DoctorReport, id: &str) -> CheckStatus {
    find(report, id).status
}

// ---------------------------------------------------------------------------
// Check registry and per-check paths
// ---------------------------------------------------------------------------

#[test]
fn registry_order_and_categories() {
    let ids: Vec<(&str, &str)> = default_checks()
        .iter()
        .map(|c| (c.id(), c.category()))
        .collect();
    assert_eq!(
        ids,
        [
            ("env.platform", "env"),
            ("config.parse", "config"),
            ("state.dir", "state"),
            ("state.file", "state"),
            ("state.lock", "state"),
            ("backend.mode", "backend"),
            ("registry.selfcheck", "registry"),
            ("audit.gap", "audit"),
            ("audit.chain", "audit"),
            ("audit.size", "audit"),
            ("token.key", "token"),
            ("clock.regression", "clock"),
            ("storage.disk.health", "storage"),
            ("storage.pool.health", "storage"),
            ("storage.volume.usage", "storage"),
            ("share.volume", "share"),
            ("job.unsettled", "job"),
        ]
    );
    for c in default_checks() {
        assert!(c.id().starts_with(&format!("{}.", c.category())));
    }
}

#[test]
fn healthy_state_is_all_ok_except_simulation() {
    let tmp = TempDir::new();
    let dir = init_dirs(tmp.path());
    let fixture = chain_fixture(&dir, 2).0;
    let backend = FakeBackend::new(StateProbe::Healthy { revision: 2 }, false).with_v2(fixture);
    let mut registry = Registry::new();
    register(&mut registry, DoctorEnv::new(tmp.path())).unwrap();
    let report = run_all(&backend, tmp.path(), None, Some(&registry));
    // The six ADR-003 §9 rows skip on a v2 state (see doctor_v3.rs).
    assert_eq!(report.summary.ok, 11, "{report:#?}");
    assert_eq!(report.summary.skip, 6, "{report:#?}");
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.checks.len(), 17);
    let platform = find(&report, "env.platform");
    assert_eq!(platform.evidence["backend"], "fake");
    assert!(platform.suggestion.is_none());
}

#[test]
fn backend_mode_warns_when_simulated() {
    let tmp = TempDir::new();
    let backend = FakeBackend::new(StateProbe::Missing, true);
    let report = run_all(&backend, tmp.path(), None, None);
    let c = find(&report, "backend.mode");
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(c.evidence["simulated"], true);
    assert_eq!(status(&report, "backend.mode"), CheckStatus::Warn);
    let real = FakeBackend::new(StateProbe::Missing, false);
    assert_eq!(
        status(&run_all(&real, tmp.path(), None, None), "backend.mode"),
        CheckStatus::Ok
    );
}

#[test]
fn config_parse_ok_missing_and_present_and_fail() {
    let tmp = TempDir::new();
    let backend = FakeBackend::new(StateProbe::Missing, false);
    let r = run_all(&backend, tmp.path(), None, None);
    assert_eq!(status(&r, "config.parse"), CheckStatus::Ok);
    assert_eq!(find(&r, "config.parse").evidence["present"], false);

    fs::write(tmp.path().join("config.toml"), "[profiles.default]\n").unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    assert_eq!(find(&r, "config.parse").evidence["present"], true);

    let err = NasError::config("bad toml at line 1");
    let r = run_all(&backend, tmp.path(), Some(&err), None);
    let c = find(&r, "config.parse");
    assert_eq!(c.status, CheckStatus::Fail);
    assert_eq!(c.evidence["code"], "E_CONFIG");
    assert!(
        c.evidence["file"]
            .as_str()
            .unwrap()
            .ends_with("config.toml")
    );
    assert_eq!(r.exit_code(), 21);
}

#[test]
fn state_dir_paths() {
    let tmp = TempDir::new();
    let backend = FakeBackend::new(StateProbe::Missing, false);
    // missing state dir
    let missing = tmp.path().join("nope");
    let c = find(&run_all(&backend, &missing, None, None), "state.dir").clone();
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(c.suggestion.unwrap().commands, ["nas init --seed empty"]);
    // state dir without profile dir
    assert_eq!(
        status(&run_all(&backend, tmp.path(), None, None), "state.dir"),
        CheckStatus::Warn
    );
    // both exist
    init_dirs(tmp.path());
    assert_eq!(
        status(&run_all(&backend, tmp.path(), None, None), "state.dir"),
        CheckStatus::Ok
    );
    // state dir is a file
    let file = tmp.path().join("afile");
    fs::write(&file, "x").unwrap();
    assert_eq!(
        status(&run_all(&backend, &file, None, None), "state.dir"),
        CheckStatus::Fail
    );
}

#[test]
fn state_file_maps_each_probe() {
    let tmp = TempDir::new();
    let cases = [
        (StateProbe::Healthy { revision: 3 }, CheckStatus::Ok),
        (StateProbe::Missing, CheckStatus::Warn),
        (
            StateProbe::Corrupt {
                reason: "bad".into(),
            },
            CheckStatus::Fail,
        ),
        (
            StateProbe::NewerVersion {
                found: 2,
                supported: 1,
            },
            CheckStatus::Fail,
        ),
        (
            StateProbe::Unsupported {
                reason: "no".into(),
            },
            CheckStatus::Fail,
        ),
    ];
    for (probe, expected) in cases {
        let backend = FakeBackend::new(probe.clone(), false);
        let r = run_all(&backend, tmp.path(), None, None);
        let c = find(&r, "state.file");
        assert_eq!(c.status, expected, "{probe:?}");
        let mut evidence = c.evidence.clone();
        if let Some(o) = evidence.as_object_mut() {
            o.remove("schema_version"); // added for healthy states
        }
        assert_eq!(evidence, serde_json::to_value(&probe).unwrap());
    }
}

#[test]
fn empty_profile_dir_with_lock_after_failed_init_is_warn_not_initialized() {
    let tmp = TempDir::new();
    init_dirs(tmp.path());
    let backend = FakeBackend::new(StateProbe::Missing, false);
    let r = run_all(&backend, tmp.path(), None, None);
    assert_eq!(status(&r, "state.dir"), CheckStatus::Ok);
    let c = find(&r, "state.file");
    assert_eq!(c.status, CheckStatus::Warn);
    assert!(c.title.contains("Not initialized"));
    assert_eq!(status(&r, "state.lock"), CheckStatus::Ok);
    assert_eq!(status(&r, "audit.gap"), CheckStatus::Skip);
    assert_eq!(r.exit_code(), 20);
}

#[test]
fn state_lock_skip_ok_and_held() {
    let tmp = TempDir::new();
    let backend = FakeBackend::new(StateProbe::Missing, false);
    // no lock file: skip, and the probe must not create it
    let lock = profile_dir(tmp.path(), "default").join("state.lock");
    assert_eq!(probe_lock(&lock), LockProbe::NoFile);
    assert_eq!(
        status(&run_all(&backend, tmp.path(), None, None), "state.lock"),
        CheckStatus::Skip
    );
    assert!(!lock.exists());

    // existing but unheld lock file is ok
    init_dirs(tmp.path());
    assert_eq!(probe_lock(&lock), LockProbe::Free);
    assert_eq!(
        status(&run_all(&backend, tmp.path(), None, None), "state.lock"),
        CheckStatus::Ok
    );

    // held by another handle: warn; audit.gap skips instead of guessing
    let holder = File::options().read(true).write(true).open(&lock).unwrap();
    holder.lock().unwrap();
    assert_eq!(probe_lock(&lock), LockProbe::Held);
    let backend = FakeBackend::new(StateProbe::Healthy { revision: 1 }, false);
    let r = run_all(&backend, tmp.path(), None, None);
    assert_eq!(status(&r, "state.lock"), CheckStatus::Warn);
    assert_eq!(status(&r, "audit.gap"), CheckStatus::Skip);
    assert_eq!(r.exit_code(), 20);
    drop(holder);
    assert_eq!(probe_lock(&lock), LockProbe::Free);
}

#[test]
fn registry_selfcheck_skip_ok() {
    let tmp = TempDir::new();
    let backend = FakeBackend::new(StateProbe::Missing, false);
    assert_eq!(
        status(
            &run_all(&backend, tmp.path(), None, None),
            "registry.selfcheck"
        ),
        CheckStatus::Skip
    );
    let mut registry = Registry::new();
    register(&mut registry, DoctorEnv::new(tmp.path())).unwrap();
    let r = run_all(&backend, tmp.path(), None, Some(&registry));
    let c = find(&r, "registry.selfcheck");
    assert_eq!(c.status, CheckStatus::Ok);
    assert_eq!(c.evidence["capabilities"], 2);
}

// ---------------------------------------------------------------------------
// v2 fixtures: a real chain written with the core's audit functions
// ---------------------------------------------------------------------------

fn head_of(a: &Anchor) -> AuditHead {
    AuditHead {
        seq: a.seq,
        hash: a.hash.clone(),
        offset: a.offset,
        unconfirmed: String::from_utf8(a.unconfirmed.clone()).unwrap(),
    }
}

fn record(revision: u64) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("revision".into(), json!(revision));
    m.insert("capability".into(), json!("share.create"));
    m
}

/// `chain_start` (revision 0) plus commits for revisions `1..=revisions`;
/// writes `audit.jsonl` in `dir` and returns the fixture, bytes and anchor.
fn chain_fixture(dir: &Path, revisions: u64) -> (V2Fixture, Vec<u8>, Anchor) {
    let g = audit::genesis(b"", record(0)).unwrap();
    let mut file = g.append.clone();
    let mut head = g.head;
    for n in 1..=revisions {
        let c = audit::commit_append(&file, &head, LineKind::Commit, record(n)).unwrap();
        file.extend_from_slice(&c.append);
        head = c.head;
    }
    fs::write(dir.join("audit.jsonl"), &file).unwrap();
    (fixture_for(dir, &head, revisions), file, head)
}

fn fixture_for(dir: &Path, head: &Anchor, revision: u64) -> V2Fixture {
    V2Fixture {
        revision,
        head: head_of(head),
        audit_path: dir.join("audit.jsonl"),
        time_floor: 1_000,
        state_generation: 1,
        key: KeySpec::Ok(1),
        legacy: None,
    }
}

// ---------------------------------------------------------------------------
// audit.gap (G11)
// ---------------------------------------------------------------------------

fn audit_result(revision: u64, audit: Option<&[u8]>) -> CheckResult {
    let tmp = TempDir::new();
    let dir = init_dirs(tmp.path());
    if let Some(bytes) = audit {
        fs::write(dir.join("audit.jsonl"), bytes).unwrap();
    }
    let backend = FakeBackend::new(StateProbe::Healthy { revision }, false);
    find(&run_all(&backend, tmp.path(), None, None), "audit.gap").clone()
}

#[test]
fn audit_revision_zero_needs_no_line_and_no_file() {
    assert_eq!(audit_result(0, None).status, CheckStatus::Ok);
    assert_eq!(audit_result(0, Some(b"")).status, CheckStatus::Ok);
}

#[test]
fn audit_complete_is_ok() {
    let c = audit_result(3, Some(audit_lines(&[1, 2, 3]).as_bytes()));
    assert_eq!(c.status, CheckStatus::Ok);
    assert_eq!(c.evidence["last_audit_revision"], 3);
}

#[test]
fn audit_missing_file_with_revisions_warns() {
    let c = audit_result(2, None);
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(
        c.evidence["missing_revisions"],
        json!([{"from": 1, "to": 2}])
    );
    assert_eq!(c.evidence["file_present"], false);
}

#[test]
fn audit_deleted_middle_line() {
    let c = audit_result(4, Some(audit_lines(&[1, 2, 4]).as_bytes()));
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(
        c.evidence["missing_revisions"],
        json!([{"from": 3, "to": 3}])
    );
    assert_eq!(c.evidence["truncated_tail"], false);
    assert_eq!(c.suggestion.unwrap().commands, ["nas share list"]);
}

#[test]
fn audit_missing_tail_line() {
    let c = audit_result(3, Some(audit_lines(&[1, 2]).as_bytes()));
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(
        c.evidence["missing_revisions"],
        json!([{"from": 3, "to": 3}])
    );
}

#[test]
fn audit_truncated_last_line() {
    let mut bytes = audit_lines(&[1, 2]).into_bytes();
    bytes.extend_from_slice(b"{\"revision\":3,\"capabi");
    let c = audit_result(3, Some(&bytes));
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(c.evidence["truncated_tail"], true);
    assert_eq!(c.evidence["invalid_lines"][0]["line"], 3);
    assert_eq!(
        c.evidence["missing_revisions"],
        json!([{"from": 3, "to": 3}])
    );
}

#[test]
fn audit_valid_last_line_without_newline_is_flagged() {
    let mut text = audit_lines(&[1, 2]);
    text.pop();
    let c = audit_result(2, Some(text.as_bytes()));
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(c.evidence["truncated_tail"], true);
    assert_eq!(c.evidence["missing_revisions"], json!([]));
}

#[test]
fn audit_invalid_middle_line_duplicates_and_ahead() {
    let text = format!(
        "{}garbage\n{}{}",
        audit_lines(&[1]),
        audit_lines(&[3, 3]),
        audit_lines(&[9])
    );
    let c = audit_result(3, Some(text.as_bytes()));
    assert_eq!(c.status, CheckStatus::Warn);
    assert_eq!(c.evidence["invalid_lines"][0]["line"], 2);
    assert_eq!(c.evidence["truncated_tail"], false);
    assert_eq!(
        c.evidence["missing_revisions"],
        json!([{"from": 2, "to": 2}])
    );
    assert_eq!(c.evidence["duplicate_revisions"], json!([3]));
    assert_eq!(c.evidence["revisions_ahead_of_state"], json!([9]));
}

#[test]
fn audit_skips_unless_state_is_healthy() {
    let tmp = TempDir::new();
    let dir = init_dirs(tmp.path());
    fs::write(dir.join("audit.jsonl"), "garbage").unwrap();
    for probe in [
        StateProbe::Missing,
        StateProbe::Corrupt { reason: "x".into() },
    ] {
        let backend = FakeBackend::new(probe, false);
        let r = run_all(&backend, tmp.path(), None, None);
        assert_eq!(status(&r, "audit.gap"), CheckStatus::Skip);
    }
}

// ---------------------------------------------------------------------------
// Runner, exit codes, filters
// ---------------------------------------------------------------------------

#[test]
fn exit_code_mapping() {
    let mk = |statuses: &[CheckStatus]| {
        DoctorReport::from_checks(
            statuses
                .iter()
                .map(|s| CheckResult::new("a.b", "a", *s, "t"))
                .collect(),
        )
    };
    use CheckStatus::{Fail, Ok, Skip, Warn};
    assert_eq!(mk(&[Ok, Skip]).exit_code(), 0);
    assert_eq!(mk(&[Ok, Warn, Skip]).exit_code(), 20);
    assert_eq!(mk(&[Warn, Fail]).exit_code(), 21);
    assert_eq!(mk(&[Fail]).exit_code(), 21);
    let r = mk(&[Ok, Warn, Warn, Fail, Skip]);
    assert_eq!(
        serde_json::to_value(r.summary).unwrap(),
        json!({"ok": 1, "warn": 2, "fail": 1, "skip": 1})
    );
    let data = serde_json::to_value(&r).unwrap();
    assert_eq!(DoctorReport::exit_code_from_data(&data), Some(21));
    assert_eq!(DoctorReport::exit_code_from_data(&json!({"x": 1})), None);
}

#[test]
fn report_wire_shape() {
    let tmp = TempDir::new();
    let backend = FakeBackend::new(StateProbe::Missing, true);
    let r = run_all(&backend, tmp.path(), None, None);
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["summary"].as_object().unwrap().len(), 4);
    for c in v["checks"].as_array().unwrap() {
        let keys: BTreeSet<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            BTreeSet::from([
                "id",
                "category",
                "status",
                "title",
                "evidence",
                "suggestion"
            ])
        );
    }
    assert_eq!(v["checks"][0]["status"], "ok");
}

#[test]
fn filters_select_and_reject() {
    let tmp = TempDir::new();
    let backend = FakeBackend::new(StateProbe::Missing, false);
    let cx = DoctorCtx::new(&backend, tmp.path(), "default");
    let checks = default_checks();
    let by_cat = run_checks(
        &cx,
        &checks,
        &DoctorFilter {
            category: Some("state".into()),
            check: None,
        },
    )
    .unwrap();
    let ids: Vec<&str> = by_cat.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, ["state.dir", "state.file", "state.lock"]);
    let one = run_checks(
        &cx,
        &checks,
        &DoctorFilter {
            category: None,
            check: Some("audit.gap".into()),
        },
    )
    .unwrap();
    assert_eq!(one.checks.len(), 1);
    for bad in [
        DoctorFilter {
            category: Some("nope".into()),
            check: None,
        },
        DoctorFilter {
            category: None,
            check: Some("nope.x".into()),
        },
        DoctorFilter {
            category: Some("env".into()),
            check: Some("audit.gap".into()),
        },
    ] {
        let e = run_checks(&cx, &checks, &bad).unwrap_err();
        assert_eq!(e.code, ErrorCode::Validation);
    }
}

// ---------------------------------------------------------------------------
// Registration and end-to-end through LocalInvoker
// ---------------------------------------------------------------------------

#[test]
fn registers_as_probe_with_cli_and_mcp_names() {
    let tmp = TempDir::new();
    let mut registry = Registry::new();
    register(&mut registry, DoctorEnv::new(tmp.path())).unwrap();
    let cap = registry.get("doctor.run").unwrap();
    assert_eq!(cap.kind(), nasone_core::registry::CapabilityKind::Probe);
    assert_eq!(cap.spec().risk, Risk::Read);
    assert_eq!(cap.cli_path(), ["doctor", "run"]);
    assert_eq!(cli_path("doctor.run"), ["doctor", "run"]);
    assert_eq!(cap.mcp_tool(), "nas_doctor_run");
    assert!(registry.by_mcp_tool("nas_doctor_run").is_some());
    assert!(registry.by_cli_path(&["doctor", "run"]).is_some());
    assert!(cap.is_executable());
    let fields: Vec<&str> = cap.fields().iter().map(|f| f.name.as_str()).collect();
    assert_eq!(fields, ["category", "check"]);
    assert!(
        register(&mut registry, DoctorEnv::new(tmp.path())).is_err(),
        "duplicate registration is rejected"
    );
}

fn invoker(
    root: &Path,
    probe: StateProbe,
    config: Result<Option<nasone_core::policy::ProfilesConfig>, NasError>,
) -> LocalInvoker {
    let resolved: ResolvedProfile = resolve_profile("default", config).unwrap();
    let env = DoctorEnv::new(root).with_config_error(resolved.config_error.clone());
    let handle = env.registry.clone();
    let mut registry = Registry::new();
    register(&mut registry, env).unwrap();
    let registry = Arc::new(registry);
    handle.set(registry.clone()).unwrap();
    LocalInvoker::new(registry, Arc::new(FakeBackend::new(probe, true)), resolved)
}

fn call(inv: &LocalInvoker, input: Value) -> nasone_core::envelope::Envelope {
    inv.invoke(InvokeRequest::new(
        "doctor.run",
        input,
        Actor::new(ActorKind::Agent, "test", Via::Mcp),
    ))
}

#[test]
fn doctor_runs_through_invoker_even_with_corrupt_config_and_state() {
    let tmp = TempDir::new();
    fs::write(tmp.path().join("config.toml"), "this is = = not toml").unwrap();
    let config = load_profiles_config(tmp.path());
    assert!(config.is_err());
    let before = listing(tmp.path());
    let inv = invoker(
        tmp.path(),
        StateProbe::Corrupt {
            reason: "bad json".into(),
        },
        config,
    );
    assert!(inv.config_error().is_some());
    let env = call(&inv, json!({}));
    assert!(env.ok, "{env:#?}");
    let data = env.data.unwrap();
    let report: DoctorReport = serde_json::from_value(data.clone()).unwrap();
    assert_eq!(status(&report, "config.parse"), CheckStatus::Fail);
    assert_eq!(status(&report, "state.file"), CheckStatus::Fail);
    assert_eq!(status(&report, "registry.selfcheck"), CheckStatus::Ok);
    assert_eq!(DoctorReport::exit_code_from_data(&data), Some(21));
    assert_eq!(
        listing(tmp.path()),
        before,
        "doctor created or changed files"
    );
}

#[test]
fn doctor_input_filter_and_validation_via_invoker() {
    let tmp = TempDir::new();
    let inv = invoker(tmp.path(), StateProbe::Missing, Ok(None));
    let env = call(&inv, json!({"check": "state.file"}));
    assert!(env.ok);
    let report: DoctorReport = serde_json::from_value(env.data.unwrap()).unwrap();
    assert_eq!(report.checks.len(), 1);
    assert_eq!(report.checks[0].id, "state.file");

    let env = call(&inv, json!({"check": "nope.x"}));
    assert!(!env.ok);
    assert_eq!(env.error.unwrap().code, ErrorCode::Validation);
    let env = call(&inv, json!({"bogus": 1}));
    assert_eq!(env.error.unwrap().code, ErrorCode::Validation);
}

#[test]
fn doctor_creates_no_files_in_any_state() {
    let backend_states = [
        StateProbe::Missing,
        StateProbe::Healthy { revision: 2 },
        StateProbe::Corrupt { reason: "x".into() },
    ];
    for probe in backend_states {
        // missing root
        let tmp = TempDir::new();
        let root = tmp.path().join("absent");
        let backend = FakeBackend::new(probe.clone(), true);
        run_all(&backend, &root, None, None);
        assert!(!root.exists(), "doctor created the state dir");

        // populated root, including a held lock
        let dir = init_dirs(tmp.path());
        fs::write(dir.join("audit.jsonl"), audit_lines(&[1])).unwrap();
        fs::write(tmp.path().join("config.toml"), "").unwrap();
        let before = listing(tmp.path());
        run_all(&backend, tmp.path(), None, None);
        assert_eq!(listing(tmp.path()), before);

        // empty root with nothing in it
        let empty = TempDir::new();
        run_all(&backend, empty.path(), None, None);
        assert!(listing(empty.path()).is_empty());
    }
}

// ---------------------------------------------------------------------------
// Real mock backend: snapshot consistency and profile keys
// ---------------------------------------------------------------------------

use nasone_backend_mock::MockBackend;
use nasone_core::domain::ShareName;

fn commit_share(backend: &MockBackend, name: &str) {
    let share = Share {
        name: ShareName::new(name).unwrap(),
        volume: "volume1".into(),
        description: None,
    };
    let mut share = Some(share);
    backend
        .write(WriteAttempt::Commit {
            apply: &mut |txn| txn.create_share(share.take().unwrap()),
            audit: &mut |_| {
                std::thread::sleep(std::time::Duration::from_millis(1));
                Ok(serde_json::Map::new())
            },
        })
        .unwrap();
}

/// A v2 commit (`write_v2`, a `commit` audit line chained by the mock).
fn commit_share_v2(backend: &MockBackend, name: &str) {
    use nasone_core::backend::{CommitKind, V2WriteAttempt, V2WriteDecision, V2WriteOutcome};
    let outcome = backend
        .write_v2(V2WriteAttempt::Commit(&mut |txn| {
            txn.create_share_v2(Share {
                name: ShareName::new(name).unwrap(),
                volume: "volume1".into(),
                description: None,
            })?;
            let audit = json!({"capability": "share.create", "input": {"name": name}});
            Ok(V2WriteDecision::Commit {
                kind: CommitKind::Change,
                audit: audit.as_object().unwrap().clone(),
            })
        }))
        .unwrap();
    assert!(
        matches!(outcome, V2WriteOutcome::Committed(_)),
        "{outcome:?}"
    );
}

/// Like `commit_share`, but hands the error back to the caller.
fn try_commit_share(backend: &MockBackend, name: &str) -> Result<(), WriteError> {
    let mut share = Some(Share {
        name: ShareName::new(name).unwrap(),
        volume: "volume1".into(),
        description: None,
    });
    backend
        .write(WriteAttempt::Commit {
            apply: &mut |txn| txn.create_share(share.take().unwrap()),
            audit: &mut |_| {
                std::thread::sleep(std::time::Duration::from_millis(1));
                Ok(serde_json::Map::new())
            },
        })
        .map(|_| ())
}

#[test]
fn concurrent_writer_never_causes_a_false_audit_gap() {
    let tmp = TempDir::new();
    let backend = Arc::new(MockBackend::new(tmp.path(), "default").unwrap());
    backend.init("home-4bay").unwrap();
    let progress = Arc::new(AtomicUsize::new(0));
    let busy_retries = Arc::new(AtomicUsize::new(0));
    let writer = {
        let (backend, progress, busy_retries) =
            (backend.clone(), progress.clone(), busy_retries.clone());
        std::thread::spawn(move || -> Result<(), String> {
            for i in 0..60 {
                // The doctor's snapshots hold `state.lock` shared, so under
                // load the writer's 1 s exclusive wait can time out with the
                // retryable `E_BUSY`. An uncommitted write changed nothing, so
                // a caller retries it; any other failure is fatal.
                let mut attempts = 0;
                loop {
                    match try_commit_share(&backend, &format!("s{i}")) {
                        Ok(()) => break,
                        Err(WriteError::Uncommitted(e))
                            if e.code == ErrorCode::Busy && attempts < 60 =>
                        {
                            attempts += 1;
                            busy_retries.fetch_add(1, Ordering::SeqCst);
                        }
                        Err(e) => {
                            return Err(format!(
                                "write s{i} failed after {attempts} busy retries (cap 60), {} writes done, {} busy retries in total: {e:?}",
                                progress.load(Ordering::SeqCst),
                                busy_retries.load(Ordering::SeqCst)
                            ));
                        }
                    }
                }
                progress.store(i + 1, Ordering::SeqCst);
            }
            Ok(())
        })
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let (mut iterations, mut oks) = (0, 0);
    while iterations < 20 || !writer.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "timed out: writer stuck at revision {} of 60 ({} busy retries, finished: {})",
            progress.load(Ordering::SeqCst),
            busy_retries.load(Ordering::SeqCst),
            writer.is_finished()
        );
        let cx = DoctorCtx::new(backend.as_ref(), tmp.path(), "default");
        let filter = DoctorFilter {
            category: None,
            check: Some("audit.gap".into()),
        };
        let state = || {
            format!(
                "iteration {iterations}, writer revision {} of 60, {} busy retries, {oks} ok so far, writer finished: {}",
                progress.load(Ordering::SeqCst),
                busy_retries.load(Ordering::SeqCst),
                writer.is_finished()
            )
        };
        let r = match run_checks(&cx, &default_checks(), &filter) {
            Ok(r) => r,
            Err(e) => panic!("run_checks failed ({}): {e:#?}", state()),
        };
        let c = &r.checks[0];
        assert_ne!(
            c.status,
            CheckStatus::Warn,
            "false gap ({}): {c:#?}",
            state()
        );
        if c.status == CheckStatus::Ok {
            oks += 1;
        }
        iterations += 1;
    }
    match writer.join() {
        Ok(Ok(())) => {}
        Ok(Err(msg)) => panic!("writer failed: {msg}"),
        Err(panic) => panic!("writer panicked: {panic:?}"),
    }
    eprintln!(
        "writer done: {iterations} doctor runs, {oks} ok, {} busy retries",
        busy_retries.load(Ordering::SeqCst)
    );
    assert!(
        oks > 0,
        "doctor never obtained a snapshot in {iterations} runs ({} busy retries)",
        busy_retries.load(Ordering::SeqCst)
    );
    // Quiescent: all 60 audit lines match revision 60.
    let cx = DoctorCtx::new(backend.as_ref(), tmp.path(), "default");
    let r = match run_checks(&cx, &default_checks(), &DoctorFilter::default()) {
        Ok(r) => r,
        Err(e) => panic!("quiescent run_checks failed: {e:#?}"),
    };
    let gap = find(&r, "audit.gap");
    assert_eq!(
        gap.status,
        CheckStatus::Ok,
        "quiescent audit.gap after {iterations} runs, {} busy retries: {gap:#?}",
        busy_retries.load(Ordering::SeqCst)
    );
    assert_eq!(
        gap.evidence["state_revision"], 60,
        "quiescent audit.gap evidence: {gap:#?}"
    );
}

#[test]
fn audit_gap_skips_with_reason_while_exclusive_lock_is_held() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "default").unwrap();
    backend.init("empty").unwrap();
    let lock = profile_dir(tmp.path(), "default").join("state.lock");
    let holder = File::options().read(true).write(true).open(&lock).unwrap();
    holder.lock().unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    let c = find(&r, "audit.gap");
    assert_eq!(c.status, CheckStatus::Skip);
    assert_eq!(c.evidence["reason"], "write in progress");
}

#[test]
fn mixed_case_profile_uses_the_same_directory_as_the_mock() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "Default").unwrap();
    backend.init("home-4bay").unwrap();
    commit_share(&backend, "media");
    let lower = profile_dir(tmp.path(), "default");
    assert!(lower.join("state.json").is_file());
    for name in ["Default", "DEFAULT", "default"] {
        let cx = DoctorCtx::new(&backend, tmp.path(), name);
        assert_eq!(cx.profile_dir(), lower, "{name}");
        let r = run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap();
        assert_eq!(status(&r, "state.dir"), CheckStatus::Ok, "{name}");
        assert_eq!(status(&r, "state.lock"), CheckStatus::Ok, "{name}");
        let gap = find(&r, "audit.gap");
        assert_eq!(gap.status, CheckStatus::Ok, "{name}: {gap:#?}");
        assert_eq!(gap.evidence["state_revision"], 1);
    }
}

/// Regression (codex review of `71901b5`): without `state.lock` there is no
/// consistent snapshot, because another process may be initialising and
/// committing between the probe and the audit read. Skip instead of guessing.
#[test]
fn audit_gap_skips_when_state_lock_is_missing() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "default").unwrap();
    backend.init("home-4bay").unwrap();
    commit_share(&backend, "media");
    let lock = profile_dir(tmp.path(), "default").join("state.lock");
    fs::remove_file(&lock).unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    let c = find(&r, "audit.gap");
    assert_eq!(c.status, CheckStatus::Skip, "{c:#?}");
    assert_eq!(c.evidence["reason"], "no lock file");
    assert!(!lock.exists(), "doctor must not recreate state.lock");
}

// ---------------------------------------------------------------------------
// Second batch: audit.chain, token.key, clock.regression, state.file hint
// ---------------------------------------------------------------------------

/// A v2 profile on disk with a fake backend over it.
struct V2Env {
    tmp: TempDir,
    dir: PathBuf,
    backend: FakeBackend,
    bytes: Vec<u8>,
    head: Anchor,
}

fn v2_env(revisions: u64) -> V2Env {
    let tmp = TempDir::new();
    let dir = init_dirs(tmp.path());
    let (fixture, bytes, head) = chain_fixture(&dir, revisions);
    let backend = FakeBackend::new(
        StateProbe::Healthy {
            revision: revisions,
        },
        false,
    )
    .with_v2(fixture);
    V2Env {
        tmp,
        dir,
        backend,
        bytes,
        head,
    }
}

impl V2Env {
    fn check(&self, id: &str) -> CheckResult {
        let cx = DoctorCtx::new(&self.backend, self.tmp.path(), "default").with_unix_time(2_000);
        let filter = DoctorFilter {
            category: None,
            check: Some(id.into()),
        };
        run_checks(&cx, &default_checks(), &filter)
            .unwrap()
            .checks
            .remove(0)
    }

    fn write_audit(&self, bytes: &[u8]) {
        fs::write(self.dir.join("audit.jsonl"), bytes).unwrap();
    }
}

fn lines_keep(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes
        .split_inclusive(|b| *b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

#[test]
fn audit_chain_ok_reports_the_chain() {
    let env = v2_env(3);
    let c = env.check("audit.chain");
    assert_eq!(c.status, CheckStatus::Ok, "{c:#?}");
    assert_eq!(c.evidence["status"], "complete");
    assert_eq!(c.evidence["complete"], true);
    assert_eq!(c.evidence["tail"], "valid");
    assert_eq!(c.evidence["state_revision"], 3);
    assert_eq!(c.evidence["chained_lines"], 4);
    assert_eq!(c.evidence["last_seq"], 4);
    assert_eq!(c.evidence["anchor_seq"], 4);
    assert_eq!(c.evidence["findings"], json!([]));
    assert_eq!(c.evidence["first_break"], Value::Null);
    assert_eq!(c.evidence["not_detectable"].as_array().unwrap().len(), 3);
    assert!(
        c.evidence["file"]
            .as_str()
            .unwrap()
            .ends_with("audit.jsonl")
    );
    assert!(c.suggestion.is_none());
}

#[test]
fn audit_chain_pending_tail_is_a_warning_never_complete() {
    let env = v2_env(3);
    let cut = env.head.offset as usize + 20;
    env.write_audit(&env.bytes[..cut]);
    let c = env.check("audit.chain");
    assert_eq!(c.status, CheckStatus::Warn, "{c:#?}");
    assert_eq!(c.evidence["status"], "pending_tail");
    assert_eq!(c.evidence["complete"], false);
    assert_eq!(c.evidence["findings"][0]["code"], "pending_tail");
    let s = c.suggestion.unwrap();
    assert!(s.commands.contains(&"nas audit repair".to_owned()));
    // The whole last line missing is pending too.
    env.write_audit(&env.bytes[..env.head.offset as usize]);
    assert_eq!(env.check("audit.chain").status, CheckStatus::Warn);
}

#[test]
fn audit_chain_broken_names_the_first_break() {
    let env = v2_env(4);
    let mut ls = lines_keep(&env.bytes);
    ls[2] = String::from_utf8(ls[2].clone())
        .unwrap()
        .replace("\"revision\":2", "\"revision\":9")
        .into_bytes();
    env.write_audit(&ls.concat());
    let c = env.check("audit.chain");
    assert_eq!(c.status, CheckStatus::Fail, "{c:#?}");
    assert_eq!(c.evidence["status"], "broken");
    let b = &c.evidence["first_break"];
    assert_eq!(
        (b["code"].as_str(), b["line"].as_u64()),
        (Some("prev_mismatch"), Some(4))
    );
    assert_eq!(b["seq"], 4);
    assert!(
        c.suggestion
            .unwrap()
            .commands
            .contains(&"nas audit reanchor".to_owned())
    );
    assert_eq!(c_exit(&env), 21);

    // Deleted line and truncated history are breaks as well.
    let mut ls = lines_keep(&env.bytes);
    ls.remove(1);
    env.write_audit(&ls.concat());
    assert_eq!(env.check("audit.chain").status, CheckStatus::Fail);
    env.write_audit(&env.bytes[..10]);
    assert_eq!(env.check("audit.chain").status, CheckStatus::Fail);
}

fn c_exit(env: &V2Env) -> i32 {
    let cx = DoctorCtx::new(&env.backend, env.tmp.path(), "default");
    run_checks(&cx, &default_checks(), &DoctorFilter::default())
        .unwrap()
        .exit_code()
}

#[test]
fn audit_chain_torn_refusal_completed_by_a_commit_warns_with_its_line() {
    let env = v2_env(2);
    let mut file = env.bytes.clone();
    let mut head = env.head.clone();
    let (_, refusal) = audit::refusal_append(&file, &head, {
        let mut m = serde_json::Map::new();
        m.insert("capability".into(), json!("share.delete"));
        m
    })
    .unwrap();
    file.extend_from_slice(&refusal[..refusal.len() / 2]);
    let c = audit::commit_append(&file, &head, LineKind::Commit, record(3)).unwrap();
    file.extend_from_slice(&c.append);
    head = c.head;
    env.write_audit(&file);
    *env.backend.v2.lock().unwrap() = Some(fixture_for(&env.dir, &head, 3));
    let r = env.check("audit.chain");
    assert_eq!(r.status, CheckStatus::Warn, "{r:#?}");
    assert_eq!(r.evidence["status"], "complete");
    let f = &r.evidence["findings"][0];
    assert_eq!(f["code"], "torn_unanchored_line");
    assert_eq!(f["severity"], "warn");
    assert_eq!((f["line"].as_u64(), f["seq"].as_u64()), (Some(4), Some(4)));
}

#[test]
fn audit_chain_missing_or_unreadable_log_is_never_complete() {
    let env = v2_env(2);
    fs::remove_file(env.dir.join("audit.jsonl")).unwrap();
    let c = env.check("audit.chain");
    assert_eq!(c.status, CheckStatus::Fail, "{c:#?}");
    assert_eq!(c.evidence["error"]["code"], "E_NOT_FOUND");
    // A directory where the file should be: unreadable, not "ok".
    fs::create_dir(env.dir.join("audit.jsonl")).unwrap();
    let c = env.check("audit.chain");
    assert_eq!(c.status, CheckStatus::Warn, "{c:#?}");
    assert!(c.evidence["error"]["code"].is_string());
}

#[test]
fn audit_chain_reports_pre_migration_gaps_without_endorsing_them() {
    let tmp = TempDir::new();
    let dir = init_dirs(tmp.path());
    // Legacy log with revision 2 missing and no final LF.
    let legacy = audit_lines(&[1, 3]).trim_end().as_bytes().to_vec();
    let g = audit::genesis(&legacy, record(3)).unwrap();
    let mut file = legacy.clone();
    file.extend_from_slice(&g.append);
    fs::write(dir.join("audit.jsonl"), &file).unwrap();
    let backend = FakeBackend::new(StateProbe::Healthy { revision: 3 }, false)
        .with_v2(migrated_fixture(&dir, &g.head, 3, &legacy, &[(2, 2)]));
    let r = run_all(&backend, tmp.path(), None, None);
    let c = find(&r, "audit.chain");
    assert_eq!(c.status, CheckStatus::Ok, "{c:#?}");
    assert_eq!(c.evidence["pre_chain_gaps"]["source"], "migration_record");
    assert_eq!(c.evidence["pre_chain_gaps"]["through_revision"], 3);
    assert_eq!(c.evidence["pre_chain_gaps"]["current"]["hash"], "match");
    assert_eq!(c.evidence["legacy"]["hash_ok"], true);
    assert_eq!(c.evidence["legacy"]["bytes"], legacy.len());
    assert_eq!(
        c.evidence["pre_chain_gaps"]["missing_revisions"],
        json!([{"from": 2, "to": 2}])
    );
    assert_eq!(
        c.evidence["pre_chain_gaps"]["note"],
        "before the chain start; not verified"
    );
    // The first-batch check keeps reporting the gap; the chain line itself
    // does not disturb it.
    let gap = find(&r, "audit.gap");
    assert_eq!(gap.status, CheckStatus::Warn);
    assert_eq!(
        gap.evidence["missing_revisions"],
        json!([{"from": 2, "to": 2}])
    );
    assert_eq!(gap.evidence["duplicate_revisions"], json!([]));

    // Tampering with the legacy bytes breaks the chain.
    let mut t = file.clone();
    t[3] ^= 1;
    fs::write(dir.join("audit.jsonl"), &t).unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    assert_eq!(status(&r, "audit.chain"), CheckStatus::Fail);
    assert_eq!(
        find(&r, "audit.chain").evidence["first_break"]["code"],
        "legacy_hash_mismatch"
    );
}

/// A fixture for a profile migrated from v1 with `legacy` bytes, recording
/// `gaps` as the migration did.
fn migrated_fixture(
    dir: &Path,
    head: &Anchor,
    revision: u64,
    legacy: &[u8],
    gaps: &[(u64, u64)],
) -> V2Fixture {
    let mut f = fixture_for(dir, head, revision);
    f.legacy = Some(LegacyAuditRecord {
        bytes: legacy.len() as u64,
        hash: nasone_core::canon::sha256_hex(legacy),
        lines: legacy.split_inclusive(|b| *b == b'\n').count() as u64,
        missing_lf: !legacy.ends_with(b"\n"),
        missing_revisions: gaps
            .iter()
            .map(|&(from, to)| RevisionRange { from, to })
            .collect(),
    });
    f
}

/// Legacy lines for revisions 1 and 3 (2 missing), migrated at revision 3;
/// returns the temp dir, profile dir, backend, legacy bytes and file bytes.
fn migrated_env() -> (TempDir, PathBuf, FakeBackend, Vec<u8>, Vec<u8>) {
    let tmp = TempDir::new();
    let dir = init_dirs(tmp.path());
    let legacy = audit_lines(&[1, 3]).into_bytes();
    let g = audit::genesis(&legacy, record(3)).unwrap();
    let mut file = legacy.clone();
    file.extend_from_slice(&g.append);
    fs::write(dir.join("audit.jsonl"), &file).unwrap();
    let backend = FakeBackend::new(StateProbe::Healthy { revision: 3 }, false)
        .with_v2(migrated_fixture(&dir, &g.head, 3, &legacy, &[(2, 2)]));
    (tmp, dir, backend, legacy, file)
}

#[test]
fn recorded_migration_gaps_survive_an_altered_legacy_line() {
    let (tmp, dir, backend, legacy, file) = migrated_env();
    // Rewrite legacy line 1 as revision 2: recomputing would now report
    // revision 1 missing instead of 2.
    let mut t = file.clone();
    let at = legacy
        .windows(12)
        .position(|w| w == b"\"revision\":1")
        .unwrap();
    t[at + 11] = b'2';
    fs::write(dir.join("audit.jsonl"), &t).unwrap();

    let c = find(&run_all(&backend, tmp.path(), None, None), "audit.chain").clone();
    let gaps = &c.evidence["pre_chain_gaps"];
    assert_eq!(
        gaps["missing_revisions"],
        json!([{"from": 2, "to": 2}]),
        "{c:#?}"
    );
    assert_eq!(gaps["legacy_bytes"], legacy.len());
    assert_eq!(gaps["legacy_lines"], 2);
    assert_eq!(gaps["current"]["hash"], "mismatch");
    assert_eq!(
        gaps["current"]["recorded_hash"],
        nasone_core::canon::sha256_hex(&legacy)
    );
    assert_eq!(
        gaps["current"]["current_hash"],
        nasone_core::canon::sha256_hex(&t[..legacy.len()])
    );
    assert_eq!(gaps["current"]["note"], "computed from the current bytes");

    // audit.verify reads the same record.
    let inv = verify_invoker(tmp.path(), backend);
    let d = verify(&inv).data.unwrap();
    assert_eq!(
        d["pre_chain_gaps"]["missing_revisions"],
        json!([{"from": 2, "to": 2}])
    );
    assert_eq!(d["pre_chain_gaps"]["current"]["hash"], "mismatch");
    assert_eq!(d["status"], "broken");
}

#[test]
fn recorded_migration_gaps_survive_a_lost_chain_start() {
    let tmp = TempDir::new();
    let dir = init_dirs(tmp.path());
    let legacy = audit_lines(&[1, 3]).into_bytes();
    let g = audit::genesis(&legacy, record(3)).unwrap();
    let mut chained = legacy.clone();
    chained.extend_from_slice(&g.append);
    let c4 = audit::commit_append(&chained, &g.head, LineKind::Commit, record(4)).unwrap();
    let backend = FakeBackend::new(StateProbe::Healthy { revision: 4 }, false)
        .with_v2(migrated_fixture(&dir, &c4.head, 4, &legacy, &[(2, 2)]));
    // The chain_start line is gone; the legacy bytes and the commit remain.
    let mut file = legacy.clone();
    file.extend_from_slice(&c4.append);
    fs::write(dir.join("audit.jsonl"), &file).unwrap();
    let c = find(&run_all(&backend, tmp.path(), None, None), "audit.chain").clone();
    assert_eq!(c.status, CheckStatus::Fail, "{c:#?}");
    assert_eq!(c.evidence["legacy"], Value::Null, "no chain_start: {c:#?}");
    let gaps = &c.evidence["pre_chain_gaps"];
    assert_eq!(
        gaps["missing_revisions"],
        json!([{"from": 2, "to": 2}]),
        "{c:#?}"
    );
    assert_eq!(gaps["through_revision"], Value::Null);
    // The legacy bytes themselves are intact.
    assert_eq!(gaps["current"]["hash"], "match");
    assert_eq!(gaps["current"]["invalid_lines"], json!([]));

    // Also when the legacy bytes are cut short: still reported, mismatch.
    fs::write(dir.join("audit.jsonl"), &legacy[..legacy.len() - 4]).unwrap();
    let inv = verify_invoker(tmp.path(), backend);
    let d = verify(&inv).data.unwrap();
    let gaps = &d["pre_chain_gaps"];
    assert_eq!(gaps["missing_revisions"], json!([{"from": 2, "to": 2}]));
    assert_eq!(gaps["current"]["hash"], "mismatch");
    assert_eq!(gaps["current"]["current_hash"], Value::Null);
    assert_eq!(gaps["current"]["available_bytes"], legacy.len() - 4);
    assert_eq!(gaps["current"]["invalid_lines"][0]["line"], 2);
}

#[test]
fn audit_gap_ignores_refusal_and_chain_start_lines() {
    let env = v2_env(2);
    let (_, refusal) = audit::refusal_append(&env.bytes, &env.head, {
        let mut m = serde_json::Map::new();
        m.insert("capability".into(), json!("share.delete"));
        m
    })
    .unwrap();
    let mut file = env.bytes.clone();
    file.extend_from_slice(&refusal);
    env.write_audit(&file);
    assert_eq!(env.check("audit.gap").status, CheckStatus::Ok);
    assert_eq!(env.check("audit.chain").status, CheckStatus::Ok);
}

#[test]
fn v2_checks_skip_without_a_snapshot() {
    let ids = ["audit.chain", "token.key", "clock.regression"];
    // No lock file: skip with the reason, create nothing.
    let env = v2_env(1);
    let lock = env.dir.join("state.lock");
    fs::remove_file(&lock).unwrap();
    let before = listing(env.tmp.path());
    for id in ids {
        let c = env.check(id);
        assert_eq!(c.status, CheckStatus::Skip, "{id}: {c:#?}");
        assert_eq!(c.evidence["reason"], "no lock file", "{id}");
    }
    assert_eq!(listing(env.tmp.path()), before);
    assert!(!lock.exists());
    assert_eq!(env.backend.locked_reads.load(Ordering::SeqCst), 0);

    // A write in progress (exclusive lock held): skip without reading.
    File::create(&lock).unwrap();
    let holder = File::options().read(true).write(true).open(&lock).unwrap();
    holder.lock().unwrap();
    for id in ids {
        let c = env.check(id);
        assert_eq!(c.status, CheckStatus::Skip, "{id}: {c:#?}");
        assert_eq!(c.evidence["reason"], "write in progress", "{id}");
    }
    assert_eq!(env.backend.locked_reads.load(Ordering::SeqCst), 0);
    drop(holder);
    assert_eq!(env.check("audit.chain").status, CheckStatus::Ok);

    // No healthy state, and a backend without v2 snapshots.
    for probe in [
        StateProbe::Missing,
        StateProbe::Corrupt { reason: "x".into() },
    ] {
        let backend = FakeBackend::new(probe, false);
        let cx = DoctorCtx::new(&backend, env.tmp.path(), "default");
        for id in ids {
            let f = DoctorFilter {
                category: None,
                check: Some(id.into()),
            };
            let r = run_checks(&cx, &default_checks(), &f).unwrap();
            assert_eq!(r.checks[0].status, CheckStatus::Skip, "{id}");
        }
    }
    let plain = FakeBackend::new(StateProbe::Healthy { revision: 1 }, false);
    let cx = DoctorCtx::new(&plain, env.tmp.path(), "default");
    let r = run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap();
    for id in ids {
        assert_eq!(status(&r, id), CheckStatus::Skip, "{id}");
        assert_eq!(find(&r, id).evidence["reason"], "no v2 snapshot");
    }
}

#[test]
fn v1_state_warns_with_the_migrate_hint_and_v2_checks_skip() {
    let tmp = TempDir::new();
    init_dirs(tmp.path());
    let backend = FakeBackend::new(StateProbe::Healthy { revision: 2 }, false).v1();
    let before = listing(tmp.path());
    let r = run_all(&backend, tmp.path(), None, None);
    let c = find(&r, "state.file");
    assert_eq!(c.status, CheckStatus::Warn, "{c:#?}");
    assert_eq!(c.evidence["schema_version"], 1);
    assert_eq!(c.evidence["upgrade_to"], 2);
    assert_eq!(c.evidence["status"], "healthy");
    assert_eq!(c.suggestion.as_ref().unwrap().commands, ["nas migrate"]);
    for id in ["audit.chain", "token.key", "clock.regression"] {
        assert_eq!(status(&r, id), CheckStatus::Skip, "{id}");
        assert_eq!(find(&r, id).evidence["reason"], "state_v1");
    }
    assert_eq!(r.exit_code(), 20);
    assert_eq!(
        listing(tmp.path()),
        before,
        "doctor created or changed files"
    );
}

#[test]
fn token_key_ok_never_prints_key_bytes() {
    let env = v2_env(1);
    fs::write(env.dir.join("token.key"), b"present").unwrap();
    let c = env.check("token.key");
    assert_eq!(c.status, CheckStatus::Ok, "{c:#?}");
    assert_eq!(c.evidence["key_generation"], 1);
    assert_eq!(c.evidence["state_key_generation"], 1);
    assert_eq!(c.evidence["generation_match"], true);
    assert_eq!(c.evidence["protection"], "ok");
    assert_eq!(c.evidence["file_present"], true);
    let cx = DoctorCtx::new(&env.backend, env.tmp.path(), "default");
    let all = serde_json::to_string(
        &run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap(),
    )
    .unwrap()
    .to_lowercase();
    let hex = "ab".repeat(32);
    assert!(!all.contains(&hex) && !all.contains("0xab") && !all.contains("171,171"));
}

#[test]
fn token_key_failures_are_fail_with_the_rotate_recovery() {
    let env = v2_env(1);
    for (spec, reason, protection) in [
        (reason::KEY_MISSING, "key_missing", "not_checked"),
        (reason::KEY_UNPROTECTED, "key_unprotected", "failed"),
        (
            reason::KEY_GENERATION_MISMATCH,
            "key_generation_mismatch",
            "not_reported",
        ),
    ] {
        env.backend.v2.lock().unwrap().as_mut().unwrap().key = KeySpec::Err(spec);
        let c = env.check("token.key");
        assert_eq!(c.status, CheckStatus::Fail, "{reason}: {c:#?}");
        assert_eq!(c.evidence["reason"], reason);
        assert_eq!(c.evidence["protection"], protection);
        assert_eq!(c.evidence["generation_match"], Value::Null);
        assert_eq!(c.suggestion.unwrap().commands, ["nas key rotate"]);
    }
    // A readable key of another generation.
    env.backend.v2.lock().unwrap().as_mut().unwrap().key = KeySpec::Ok(2);
    let c = env.check("token.key");
    assert_eq!(c.status, CheckStatus::Fail);
    assert_eq!(c.evidence["generation_match"], false);
    assert_eq!(c.evidence["key_generation"], 2);
    assert_eq!(c.evidence["state_key_generation"], 1);
    // Unverified platform is a warning, not a failure.
    env.backend.v2.lock().unwrap().as_mut().unwrap().key =
        KeySpec::Err(reason::PLATFORM_NOT_VERIFIED);
    let c = env.check("token.key");
    assert_eq!(c.status, CheckStatus::Warn, "{c:#?}");
    assert_eq!(c.evidence["protection"], "not_verified");
}

#[test]
fn clock_regression_warns_only_below_the_time_floor() {
    let env = v2_env(1); // time_floor = 1000, check() uses clock 2000
    let c = env.check("clock.regression");
    assert_eq!(c.status, CheckStatus::Ok, "{c:#?}");
    assert_eq!(c.evidence["time_floor"], 1_000);
    assert_eq!(c.evidence["system_time"], 2_000);
    assert_eq!(c.evidence["behind_secs"], 0);
    let cx = |t: u64| DoctorCtx::new(&env.backend, env.tmp.path(), "default").with_unix_time(t);
    let filter = DoctorFilter {
        category: Some("clock".into()),
        check: None,
    };
    let run = |t: u64| {
        run_checks(&cx(t), &default_checks(), &filter)
            .unwrap()
            .checks
            .remove(0)
    };
    assert_eq!(
        run(1_000).status,
        CheckStatus::Ok,
        "equal is not a regression"
    );
    let c = run(400);
    assert_eq!(c.status, CheckStatus::Warn, "{c:#?}");
    assert_eq!(c.evidence["behind_secs"], 600);
    assert_eq!(c.evidence["system_time"], 400);
    // Real clock: the fixture floor is far in the past.
    let real = DoctorCtx::new(&env.backend, env.tmp.path(), "default");
    let r = run_checks(&real, &default_checks(), &filter).unwrap();
    assert_eq!(r.checks[0].status, CheckStatus::Ok);
}

#[test]
fn v2_checks_create_and_change_no_files() {
    let env = v2_env(3);
    fs::write(env.dir.join("token.key"), b"present").unwrap();
    let before = listing(env.tmp.path());
    let bytes = fs::read(env.dir.join("audit.jsonl")).unwrap();
    for _ in 0..2 {
        let cx = DoctorCtx::new(&env.backend, env.tmp.path(), "default");
        run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap();
    }
    assert_eq!(listing(env.tmp.path()), before);
    assert_eq!(fs::read(env.dir.join("audit.jsonl")).unwrap(), bytes);
}

// ---------------------------------------------------------------------------
// audit.verify through the invoker
// ---------------------------------------------------------------------------

fn verify_invoker(root: &Path, backend: FakeBackend) -> LocalInvoker {
    let resolved: ResolvedProfile = resolve_profile("default", Ok(None)).unwrap();
    let mut registry = Registry::new();
    register(&mut registry, DoctorEnv::new(root)).unwrap();
    LocalInvoker::new(Arc::new(registry), Arc::new(backend), resolved)
}

fn verify(inv: &LocalInvoker) -> nasone_core::envelope::Envelope {
    inv.invoke(InvokeRequest::new(
        "audit.verify",
        json!({}),
        Actor::new(ActorKind::Agent, "test", Via::Mcp),
    ))
}

#[test]
fn audit_verify_registers_as_a_read_probe() {
    let tmp = TempDir::new();
    let mut registry = Registry::new();
    register(&mut registry, DoctorEnv::new(tmp.path())).unwrap();
    let cap = registry.get("audit.verify").unwrap();
    assert_eq!(cap.kind(), nasone_core::registry::CapabilityKind::Probe);
    assert_eq!(cap.spec().risk, Risk::Read);
    assert_eq!(cap.cli_path(), ["audit", "verify"]);
    assert_eq!(cap.mcp_tool(), "nas_audit_verify");
    assert!(cap.fields().is_empty());
    let schema = serde_json::to_string(cap.output_schema()).unwrap();
    for key in [
        "status",
        "first_break",
        "findings",
        "pre_chain_gaps",
        "not_detectable",
    ] {
        assert!(schema.contains(key), "output schema lacks {key}");
    }
}

#[test]
fn audit_verify_reports_complete_pending_and_broken() {
    let env = v2_env(3);
    let inv = verify_invoker(
        env.tmp.path(),
        FakeBackend::new(StateProbe::Healthy { revision: 3 }, false)
            .with_v2(env.backend.v2.lock().unwrap().clone().unwrap()),
    );
    let e = verify(&inv);
    assert!(e.ok, "{e:#?}");
    let d = e.data.unwrap();
    assert_eq!(d["status"], "complete");
    assert_eq!(d["complete"], true);
    assert_eq!(d["state_revision"], 3);
    assert_eq!(d["chained_lines"], 4);
    assert_eq!(d["pre_chain_gaps"], Value::Null);

    env.write_audit(&env.bytes[..env.head.offset as usize + 5]);
    let d = verify(&inv).data.unwrap();
    assert_eq!(
        (d["status"].as_str(), d["complete"].as_bool()),
        (Some("pending_tail"), Some(false))
    );
    assert!(d["hint"].as_str().unwrap().contains("nas audit repair"));

    let mut ls = lines_keep(&env.bytes);
    ls.swap(1, 2);
    env.write_audit(&ls.concat());
    let e = verify(&inv);
    assert!(e.ok, "a broken chain is data, not an error: {e:#?}");
    let d = e.data.unwrap();
    assert_eq!(d["status"], "broken");
    assert_eq!(d["first_break"]["line"], 2);
    assert_eq!(d["first_break"]["seq"], 3);
}

#[test]
fn audit_verify_never_reports_complete_when_it_cannot_verify() {
    let env = v2_env(2);
    let fixture = env.backend.v2.lock().unwrap().clone().unwrap();
    let mk = |b: FakeBackend| verify_invoker(env.tmp.path(), b);
    let err = |inv: &LocalInvoker| verify(inv).error.expect("an error");

    // v1: E_STATE_VERSION older, with the migrate hint.
    let e = err(&mk(FakeBackend::new(
        StateProbe::Healthy { revision: 2 },
        false,
    )
    .v1()));
    assert_eq!(e.code, ErrorCode::StateVersion);
    assert_eq!(e.details["direction"], "older");
    assert!(e.hint.unwrap().contains("nas migrate"));
    // No state, corrupt state.
    assert_eq!(
        err(&mk(FakeBackend::new(StateProbe::Missing, false))).code,
        ErrorCode::NotInitialized
    );
    assert_eq!(
        err(&mk(FakeBackend::new(
            StateProbe::Corrupt { reason: "x".into() },
            false
        )))
        .code,
        ErrorCode::StateCorrupt
    );
    // Audit log missing or unreadable.
    let healthy =
        || FakeBackend::new(StateProbe::Healthy { revision: 2 }, false).with_v2(fixture.clone());
    fs::remove_file(env.dir.join("audit.jsonl")).unwrap();
    assert_eq!(err(&mk(healthy())).code, ErrorCode::NotFound);
    fs::create_dir(env.dir.join("audit.jsonl")).unwrap();
    assert_eq!(err(&mk(healthy())).code, ErrorCode::Backend);
    fs::remove_dir(env.dir.join("audit.jsonl")).unwrap();
    env.write_audit(&env.bytes);
    // A write in progress: E_BUSY, retryable.
    let lock = env.dir.join("state.lock");
    let holder = File::options().read(true).write(true).open(&lock).unwrap();
    holder.lock().unwrap();
    let e = err(&mk(healthy()));
    assert_eq!((e.code, e.retryable), (ErrorCode::Busy, true));
    drop(holder);
    // No lock file at all: no consistent snapshot.
    fs::remove_file(&lock).unwrap();
    assert_eq!(err(&mk(healthy())).code, ErrorCode::Backend);
    assert!(!lock.exists());
    assert_eq!(
        err(&mk(FakeBackend::new(StateProbe::Missing, false))).code,
        ErrorCode::NotInitialized
    );
}

// ---------------------------------------------------------------------------
// Real mock backend
// ---------------------------------------------------------------------------

#[test]
fn mock_v1_profile_warns_with_the_migrate_hint_and_creates_nothing() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "default").unwrap();
    backend.init("home-4bay").unwrap();
    commit_share(&backend, "media");
    let before = listing(tmp.path());
    let r = run_all(&backend, tmp.path(), None, None);
    let c = find(&r, "state.file");
    assert_eq!(c.status, CheckStatus::Warn, "{c:#?}");
    assert_eq!(c.suggestion.as_ref().unwrap().commands, ["nas migrate"]);
    assert_eq!(c.evidence["schema_version"], 1);
    for id in ["audit.chain", "token.key", "clock.regression"] {
        assert_eq!(status(&r, id), CheckStatus::Skip, "{id}");
        assert_eq!(find(&r, id).evidence["reason"], "state_v1", "{id}");
    }
    assert_eq!(status(&r, "audit.gap"), CheckStatus::Ok);
    assert_eq!(listing(tmp.path()), before);
}

/// `MockBackend::info().supported` does not list `audit.verify` yet (Codex
/// owns it), so the invoker answers E_UNSUPPORTED before the capability runs.
#[test]
fn mock_v1_audit_verify_is_state_version_older() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "default").unwrap();
    backend.init("home-4bay").unwrap();
    let before = listing(tmp.path());
    let resolved = resolve_profile("default", Ok(None)).unwrap();
    let mut registry = Registry::new();
    register(&mut registry, DoctorEnv::new(tmp.path())).unwrap();
    let inv = LocalInvoker::new(Arc::new(registry), Arc::new(backend), resolved);
    let e = verify(&inv).error.expect("error");
    assert_eq!(e.code, ErrorCode::StateVersion);
    assert_eq!(e.details["direction"], "older");
    assert_eq!(listing(tmp.path()), before);
}

/// The v2 mock (C2-01 state and keys, C2-02 anchor and commit path), end
/// to end.
#[test]
fn mock_v2_fresh_profile_is_all_ok() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "default").unwrap();
    backend.init_v2("home-4bay").unwrap(); // chain_start + key
    let r = run_all(&backend, tmp.path(), None, None);
    for id in [
        "state.file",
        "audit.gap",
        "audit.chain",
        "token.key",
        "clock.regression",
    ] {
        assert_eq!(status(&r, id), CheckStatus::Ok, "{id}: {:#?}", find(&r, id));
    }
    assert_eq!(find(&r, "audit.chain").evidence["chained_lines"], 1);
    assert_eq!(find(&r, "token.key").evidence["generation_match"], true);
}

/// The single-line chain of a fresh v2 profile: a modified chain_start
/// fails `audit.chain`; a lost key fails `token.key` with the rotate
/// recovery while the chain stays ok.
#[test]
fn mock_v2_tampered_chain_start_and_lost_key() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "default").unwrap();
    backend.init_v2("home-4bay").unwrap();
    let dir = profile_dir(tmp.path(), "default");
    let audit_path = dir.join("audit.jsonl");
    let good = fs::read(&audit_path).unwrap();
    assert_eq!(
        status(&run_all(&backend, tmp.path(), None, None), "audit.chain"),
        CheckStatus::Ok
    );
    let mut bad = good.clone();
    let q = bad.iter().position(|b| *b == b'"').unwrap();
    bad[q + 1] ^= 1;
    fs::write(&audit_path, &bad).unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    assert_eq!(status(&r, "audit.chain"), CheckStatus::Fail);
    fs::write(&audit_path, &good).unwrap();
    fs::remove_file(dir.join("token.key")).unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    let c = find(&r, "token.key");
    assert_eq!(c.status, CheckStatus::Fail);
    assert_eq!(c.evidence["reason"], "key_missing");
    assert_eq!(status(&r, "audit.chain"), CheckStatus::Ok);
}

#[test]
fn mock_v2_tampered_audit_and_lost_key() {
    let tmp = TempDir::new();
    let backend = MockBackend::new(tmp.path(), "default").unwrap();
    backend.init_v2("home-4bay").unwrap();
    commit_share_v2(&backend, "a");
    commit_share_v2(&backend, "b");
    commit_share_v2(&backend, "c");
    let dir = profile_dir(tmp.path(), "default");
    let audit_path = dir.join("audit.jsonl");
    let good = fs::read(&audit_path).unwrap();
    assert_eq!(
        status(&run_all(&backend, tmp.path(), None, None), "audit.chain"),
        CheckStatus::Ok
    );
    // Modify a middle line: the break is at its successor.
    let mut bad = good.clone();
    let first_nl = bad.iter().position(|b| *b == b'\n').unwrap();
    bad[first_nl + 10] ^= 1;
    fs::write(&audit_path, &bad).unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    assert_eq!(status(&r, "audit.chain"), CheckStatus::Fail);
    fs::write(&audit_path, &good).unwrap();
    // Key lost: fail with the rotate recovery; state and audit untouched.
    fs::remove_file(dir.join("token.key")).unwrap();
    let r = run_all(&backend, tmp.path(), None, None);
    let c = find(&r, "token.key");
    assert_eq!(c.status, CheckStatus::Fail);
    assert_eq!(c.evidence["reason"], "key_missing");
    assert_eq!(status(&r, "audit.chain"), CheckStatus::Ok);
}
