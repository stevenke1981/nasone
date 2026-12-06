//! L-03: doctor checks, runner, registration and read-only guarantees.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use nasone_core::backend::{
    Backend, BackendInfo, StateProbe, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::Revision;
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{Actor, ActorKind, InvokeRequest, Invoker, LocalInvoker, Via};
use nasone_core::policy::{ResolvedProfile, load_profiles_config, profile_dir, resolve_profile};
use nasone_core::registry::{Registry, Risk, cli_path};
use nasone_doctor::{
    CheckResult, CheckStatus, DoctorCtx, DoctorEnv, DoctorFilter, DoctorReport, LockProbe,
    default_checks, probe_lock, register, run_checks,
};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Fake backend and temp dirs
// ---------------------------------------------------------------------------

struct FakeBackend {
    probe: Mutex<StateProbe>,
    simulated: bool,
}

impl FakeBackend {
    fn new(probe: StateProbe, simulated: bool) -> Self {
        Self {
            probe: Mutex::new(probe),
            simulated,
        }
    }
}

impl Backend for FakeBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "fake",
            simulated: self.simulated,
            supported: &["doctor.run"],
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
    fn read(&self, _: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        panic!("doctor must not read state through Backend::read here");
    }
    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("doctor must not write");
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
    fs::write(dir.join("audit.jsonl"), audit_lines(&[1, 2])).unwrap();
    let backend = FakeBackend::new(StateProbe::Healthy { revision: 2 }, false);
    let mut registry = Registry::new();
    register(&mut registry, DoctorEnv::new(tmp.path())).unwrap();
    let report = run_all(&backend, tmp.path(), None, Some(&registry));
    assert_eq!(report.summary.ok, 8, "{report:#?}");
    assert_eq!(report.exit_code(), 0);
    assert_eq!(report.checks.len(), 8);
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
        assert_eq!(c.evidence, serde_json::to_value(&probe).unwrap());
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
    assert_eq!(c.evidence["capabilities"], 1);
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
use nasone_core::domain::{Share, ShareName};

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

#[test]
fn concurrent_writer_never_causes_a_false_audit_gap() {
    let tmp = TempDir::new();
    let backend = Arc::new(MockBackend::new(tmp.path(), "default").unwrap());
    backend.init("home-4bay").unwrap();
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (backend, done) = (backend.clone(), done.clone());
        std::thread::spawn(move || {
            for i in 0..60 {
                commit_share(&backend, &format!("s{i}"));
            }
            done.store(true, Ordering::SeqCst);
        })
    };
    let (mut iterations, mut oks) = (0, 0);
    while iterations < 20 || !done.load(Ordering::SeqCst) {
        let cx = DoctorCtx::new(backend.as_ref(), tmp.path(), "default");
        let filter = DoctorFilter {
            category: None,
            check: Some("audit.gap".into()),
        };
        let r = run_checks(&cx, &default_checks(), &filter).unwrap();
        let c = &r.checks[0];
        assert_ne!(c.status, CheckStatus::Warn, "false gap: {c:#?}");
        if c.status == CheckStatus::Ok {
            oks += 1;
        }
        iterations += 1;
    }
    writer.join().unwrap();
    assert!(oks > 0, "doctor never obtained a snapshot");
    // Quiescent: all 60 audit lines match revision 60.
    let cx = DoctorCtx::new(backend.as_ref(), tmp.path(), "default");
    let r = run_checks(&cx, &default_checks(), &DoctorFilter::default()).unwrap();
    assert_eq!(status(&r, "audit.gap"), CheckStatus::Ok);
    assert_eq!(find(&r, "audit.gap").evidence["state_revision"], 60);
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
