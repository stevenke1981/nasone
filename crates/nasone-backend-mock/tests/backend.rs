use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nasone_backend_mock::MockBackend;
use nasone_core::backend::{Backend, StateProbe, WriteAttempt, WriteError, WriteOutcome};
use nasone_core::domain::{Revision, Share, ShareName};
use nasone_core::error::{ErrorCode, NasError};
use serde_json::{Map, Value, json};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);
const CHILD_TIMEOUT: Duration = Duration::from_secs(10);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let parent = fs::canonicalize(std::env::temp_dir()).unwrap();
        loop {
            let sequence = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!("nasone-mock-{}-{sequence}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(error) => panic!("Could not create {}: {error}", path.display()),
            }
        }
    }

    fn root(&self) -> PathBuf {
        self.0.join("state-root")
    }

    fn profile(&self) -> PathBuf {
        self.root().join("profiles/default")
    }

    fn backend(&self) -> MockBackend {
        MockBackend::new(self.root(), "Default").unwrap()
    }

    fn initialized(&self) -> MockBackend {
        let backend = self.backend();
        assert_eq!(backend.init("home-4bay").unwrap(), 0);
        backend
    }

    fn state_path(&self) -> PathBuf {
        self.profile().join("state.json")
    }

    fn audit_path(&self) -> PathBuf {
        self.profile().join("audit.jsonl")
    }

    fn files(&self) -> Vec<(String, Vec<u8>)> {
        let mut files: Vec<_> = fs::read_dir(self.profile())
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name().into_string().unwrap(),
                    fs::read(entry.path()).unwrap(),
                )
            })
            .collect();
        files.sort();
        files
    }

    fn audit_revisions(&self) -> Vec<Revision> {
        let contents = fs::read_to_string(self.audit_path()).unwrap();
        assert!(contents.ends_with('\n'));
        contents
            .lines()
            .map(|line| {
                serde_json::from_str::<Value>(line).unwrap()["revision"]
                    .as_u64()
                    .unwrap()
            })
            .collect()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn share(name: &str) -> Share {
    Share {
        name: ShareName::new(name).unwrap(),
        volume: "volume1".into(),
        description: Some("測試資料夾\nmetadata".into()),
    }
}

fn audit_entry(revision: Revision) -> Result<Map<String, Value>, NasError> {
    Ok(Map::from_iter([("revision".into(), json!(revision))]))
}

fn create(backend: &MockBackend, name: &str) -> Result<WriteOutcome, WriteError> {
    backend.write(WriteAttempt::Commit {
        apply: &mut |state| state.create_share(share(name)),
        audit: &mut audit_entry,
    })
}

fn dry_run(backend: &MockBackend) -> Result<WriteOutcome, WriteError> {
    backend.write(WriteAttempt::DryRun(&mut |_| Ok(())))
}

fn assert_uncommitted(result: Result<WriteOutcome, WriteError>, code: ErrorCode) {
    assert!(
        matches!(&result, Err(WriteError::Uncommitted(error)) if error.code == code),
        "{result:?}"
    );
}

fn list(backend: &MockBackend) -> (Revision, Vec<Share>) {
    let mut result = None;
    backend
        .read(&mut |view| {
            result = Some((view.revision(), view.shares().to_vec()));
            Ok(())
        })
        .unwrap();
    result.unwrap()
}

#[test]
fn missing_state_and_invalid_inputs_leave_the_explicit_root_absent() {
    let temp = TempDir::new();
    let backend = temp.backend();
    for name in ["..", "A/B", "A\\B", "C:A", "/A", "\\\\server\\share", "nUl"] {
        assert_eq!(
            MockBackend::new(temp.root(), name).unwrap_err().code,
            ErrorCode::Validation
        );
    }
    assert_eq!(
        MockBackend::new("", "default").unwrap_err().code,
        ErrorCode::Validation
    );
    assert_eq!(backend.probe(), StateProbe::Missing);
    assert_eq!(
        backend
            .read(&mut |_| panic!("No callback on missing state"))
            .unwrap_err()
            .code,
        ErrorCode::NotInitialized
    );
    assert_uncommitted(dry_run(&backend), ErrorCode::NotInitialized);
    assert_uncommitted(create(&backend, "Test"), ErrorCode::NotInitialized);
    assert_eq!(
        backend.init("invalid").unwrap_err().code,
        ErrorCode::Validation
    );
    assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
}

#[test]
fn explicit_seeds_are_isolated_and_profiles_fold_case() {
    let temp = TempDir::new();
    let first = temp.backend();
    let second = MockBackend::new(temp.root(), "HoMe").unwrap();
    assert!(first.info().simulated);
    assert_eq!(first.init("empty").unwrap(), 0);
    assert_eq!(second.init("home-4bay").unwrap(), 0);
    assert_eq!(
        first.init("home-4bay").unwrap_err().code,
        ErrorCode::AlreadyExists
    );
    assert_uncommitted(create(&first, "Photos"), ErrorCode::NotFound);
    assert_eq!(list(&first), (0, Vec::new()));
    assert!(!temp.audit_path().exists());
    assert_eq!(
        temp.files()
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        ["state.json", "state.lock"]
    );
    assert_eq!(
        create(&second, "Photos").unwrap(),
        WriteOutcome::Committed(1)
    );
    assert_eq!(
        list(&MockBackend::new(temp.root(), "HOME").unwrap()),
        (1, vec![share("Photos")])
    );
    assert_eq!(list(&first), (0, Vec::new()));
}

#[test]
fn reads_plans_and_uncommitted_changes_preserve_all_files() {
    let temp = TempDir::new();
    let backend = temp.initialized();
    create(&backend, "Photos").unwrap();
    let snapshot = temp.files();
    assert_eq!(backend.probe(), StateProbe::Healthy { revision: 1 });
    assert_eq!(list(&backend), (1, vec![share("Photos")]));
    let mut plan_count = 0;
    let outcome = backend
        .write(WriteAttempt::DryRun(&mut |state| {
            plan_count += 1;
            assert_eq!(state.shares(), &[share("Photos")]);
            assert!(state.volume_exists("volume1"));
            Ok(())
        }))
        .unwrap();
    assert_eq!(plan_count, 1);
    assert_eq!(outcome, WriteOutcome::Planned(1));
    assert_uncommitted(create(&backend, "pHOTOS"), ErrorCode::AlreadyExists);
    assert_uncommitted(
        backend.write(WriteAttempt::Commit {
            apply: &mut |state| {
                state.create_share(share("NotCommitted"))?;
                Err(NasError::validation("Rejected after staging"))
            },
            audit: &mut |_| panic!("Uncommitted changes cannot be audited"),
        }),
        ErrorCode::Validation,
    );
    assert_eq!(temp.files(), snapshot);
}

#[test]
fn damaged_and_newer_state_are_distinct_and_preserved_with_or_without_a_lock() {
    let temp = TempDir::new();
    let backend = temp.initialized();
    let corrupt: [&[u8]; 5] = [
        b"{",
        br#"{"schema_version":0}"#,
        br#"{"schema_version":1,"schema_version":2}"#,
        br#"{"schema_version":1,"revision":3,"volumes":["volume1"],"shares":[{"name":"NUL","volume":"volume1"}]}"#,
        br#"{"schema_version":1,"revision":3,"volumes":["volume1"],"shares":[{"name":"Photos","volume":"volume1"},{"name":"photos","volume":"volume1"}]}"#,
    ];
    let newer = br#"{"schema_version":3,"future_layout":{"data":[1,2,3]}}"#;
    for with_lock in [true, false] {
        if !with_lock {
            fs::remove_file(temp.profile().join("state.lock")).unwrap();
        }
        for (bytes, code) in corrupt
            .into_iter()
            .map(|bytes| (bytes, ErrorCode::StateCorrupt))
            .chain([(newer.as_slice(), ErrorCode::StateVersion)])
        {
            fs::write(temp.state_path(), bytes).unwrap();
            let snapshot = temp.files();
            match backend.probe() {
                StateProbe::Corrupt { .. } => assert_eq!(code, ErrorCode::StateCorrupt),
                StateProbe::NewerVersion {
                    found: 3,
                    supported: 2,
                } => assert_eq!(code, ErrorCode::StateVersion),
                probe => panic!("Unexpected state probe: {probe:?}"),
            }
            assert_eq!(
                backend
                    .read(&mut |_| panic!("Unreadable state"))
                    .unwrap_err()
                    .code,
                code
            );
            assert_uncommitted(dry_run(&backend), code);
            assert_uncommitted(create(&backend, "Test"), code);
            assert_eq!(
                backend.init("empty").unwrap_err().code,
                ErrorCode::AlreadyExists
            );
            assert_eq!(temp.files(), snapshot);
        }
    }
}

#[test]
fn healthy_state_without_a_lock_is_readable_and_write_does_not_recreate_the_lock() {
    let temp = TempDir::new();
    let backend = temp.initialized();
    fs::remove_file(temp.profile().join("state.lock")).unwrap();
    let snapshot = temp.files();
    assert_eq!(list(&backend), (0, Vec::new()));
    assert_uncommitted(dry_run(&backend), ErrorCode::Backend);
    assert_uncommitted(create(&backend, "Test"), ErrorCode::Backend);
    assert_eq!(temp.files(), snapshot);
}

#[test]
fn init_preserves_audit_history_when_the_state_file_is_missing() {
    let temp = TempDir::new();
    let backend = temp.initialized();
    assert_eq!(
        create(&backend, "Photos").unwrap(),
        WriteOutcome::Committed(1)
    );
    fs::remove_file(temp.state_path()).unwrap();

    for with_lock in [true, false] {
        if !with_lock {
            fs::remove_file(temp.profile().join("state.lock")).unwrap();
        }
        let snapshot = temp.files();
        let error = backend.init("home-4bay").unwrap_err();
        assert_eq!(error.code, ErrorCode::Precondition);
        assert!(error.hint.is_some());
        assert_eq!(backend.probe(), StateProbe::Missing);
        assert_eq!(temp.files(), snapshot);
    }
}

#[test]
fn audit_failure_reports_the_committed_revision_and_preserves_the_share() {
    let temp = TempDir::new();
    let backend = temp.initialized();
    fs::create_dir(temp.audit_path()).unwrap();
    let competing_lock = File::options()
        .read(true)
        .write(true)
        .open(temp.profile().join("state.lock"))
        .unwrap();
    let error = backend
        .write(WriteAttempt::Commit {
            apply: &mut |txn| txn.create_share(share("Committed")),
            audit: &mut |revision| {
                assert!(matches!(
                    competing_lock.try_lock(),
                    Err(fs::TryLockError::WouldBlock)
                ));
                audit_entry(revision)
            },
        })
        .unwrap_err();
    assert!(
        matches!(error, WriteError::Committed { revision: 1, source } if source.code == ErrorCode::Backend && !source.retryable)
    );
    assert!(temp.audit_path().is_dir());
    assert_eq!(list(&temp.backend()), (1, vec![share("Committed")]));
    assert_uncommitted(create(&backend, "COMMITTED"), ErrorCode::AlreadyExists);
    fs::remove_dir(temp.audit_path()).unwrap();
    assert_eq!(
        create(&backend, "Next").unwrap(),
        WriteOutcome::Committed(2)
    );
    assert_eq!(temp.audit_revisions(), [2]);
}

#[test]
fn a_truncated_audit_record_does_not_swallow_the_next_revision() {
    let temp = TempDir::new();
    let backend = temp.initialized();
    create(&backend, "First").unwrap();
    let truncated = br#"{"revision":1"#;
    fs::write(temp.audit_path(), truncated).unwrap();
    assert_eq!(
        create(&backend, "Second").unwrap(),
        WriteOutcome::Committed(2)
    );
    let audit = fs::read(temp.audit_path()).unwrap();
    let mut records = audit.splitn(2, |&byte| byte == b'\n');
    assert_eq!(records.next().unwrap(), truncated);
    assert_eq!(
        serde_json::from_slice::<Value>(records.next().unwrap()).unwrap(),
        json!({"revision": 2})
    );
}

#[cfg(windows)]
#[test]
fn failed_windows_replacement_retains_the_old_state_audit_and_no_temp_file() {
    use std::os::windows::fs::OpenOptionsExt;

    let temp = TempDir::new();
    let backend = temp.initialized();
    create(&backend, "First").unwrap();
    let snapshot = temp.files();
    // A real Windows sharing violation on the already existing destination.
    let open = File::options()
        .read(true)
        .share_mode(0x1 | 0x2)
        .open(temp.state_path())
        .unwrap();
    assert_uncommitted(create(&backend, "Failed"), ErrorCode::Backend);
    assert_eq!(temp.files(), snapshot);
    drop(open);
    assert_eq!(
        create(&backend, "Second").unwrap(),
        WriteOutcome::Committed(2)
    );
    assert_eq!(
        list(&temp.backend()),
        (2, vec![share("First"), share("Second")])
    );
    assert_eq!(temp.audit_revisions(), [1, 2]);
}

#[test]
fn an_initialized_state_survives_a_process_exit_and_restart() {
    let temp = TempDir::new();
    temp.initialized();
    let started = Instant::now();
    let result = Worker::start(&temp, "writer", "Photos");
    result.wait_ready();
    fs::write(temp.0.join("go"), b"").unwrap();
    assert_eq!(result.finish(), "committed");
    println!(
        "process start plus one synced commit: {:?}",
        started.elapsed()
    );

    let reader = Worker::start(&temp, "reader", "read");
    assert_eq!(reader.finish(), "Photos@1");
    let backend = temp.backend();
    assert_eq!(list(&backend), (1, vec![share("Photos")]));
    assert_eq!(temp.audit_revisions(), [1]);

    let mut samples = [Duration::ZERO; 32];
    for sample in &mut samples {
        let start = Instant::now();
        backend
            .read(&mut |state| {
                assert_eq!(state.revision(), 1);
                assert_eq!(state.shares().len(), 1);
                Ok(())
            })
            .unwrap();
        *sample = start.elapsed();
    }
    samples.sort_unstable();
    println!(
        "warm one-share reads (n={}): p50={:?}, max={:?}",
        samples.len(),
        samples[samples.len() / 2],
        samples.last().unwrap()
    );
}

#[test]
fn concurrent_processes_keep_distinct_shares_and_reject_case_insensitive_duplicates() {
    for (names, expected_revisions, mut expected_results) in [
        (
            ["Photos", "Music"],
            vec![1, 2],
            vec!["committed", "committed"],
        ),
        (
            ["Photos", "PHOTOS"],
            vec![1],
            vec!["committed", "duplicate"],
        ),
    ] {
        let temp = TempDir::new();
        let backend = temp.initialized();
        let first = Worker::start(&temp, "first", names[0]);
        let second = Worker::start(&temp, "second", names[1]);
        first.wait_ready();
        second.wait_ready();
        fs::write(temp.0.join("go"), b"").unwrap();
        let mut result = vec![first.finish(), second.finish()];
        result.sort();
        expected_results.sort();
        assert_eq!(result, expected_results);
        assert_eq!(temp.audit_revisions(), expected_revisions);
        let (revision, shares) = list(&backend);
        assert_eq!(revision, *expected_revisions.last().unwrap());
        assert_eq!(shares.len(), expected_revisions.len());
        assert!(
            shares
                .iter()
                .all(|share| names.contains(&share.name.as_str()))
        );
    }
}

#[test]
fn a_separate_process_holding_the_os_lock_causes_bounded_busy_without_writes() {
    let temp = TempDir::new();
    let backend = temp.initialized();
    let snapshot = temp.files();
    let holder = Worker::start(&temp, "holder", "lock");
    holder.wait_ready();
    assert_eq!(list(&backend), (0, Vec::new()));

    let start = Instant::now();
    assert_uncommitted(dry_run(&backend), ErrorCode::Busy);
    let elapsed = start.elapsed();
    assert!(
        elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(3),
        "{elapsed:?}"
    );
    println!("contended dry-run: {elapsed:?}");
    assert_uncommitted(create(&backend, "Busy"), ErrorCode::Busy);

    fs::write(temp.0.join("go"), b"").unwrap();
    assert_eq!(holder.finish(), "released");
    assert_eq!(temp.files(), snapshot);
    assert_eq!(
        create(&backend, "Recovered").unwrap(),
        WriteOutcome::Committed(1)
    );
}

struct Worker {
    child: Child,
    ready: PathBuf,
    result: PathBuf,
}

impl Worker {
    fn start(temp: &TempDir, id: &str, operation: &str) -> Self {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "mock_child_process"])
            .env("NASONE_MOCK_TEST_DIR", &temp.0)
            .env("NASONE_MOCK_TEST_ID", id)
            .env("NASONE_MOCK_TEST_OPERATION", operation)
            .spawn()
            .unwrap();
        Self {
            child,
            ready: temp.0.join(format!("{id}.ready")),
            result: temp.0.join(format!("{id}.result")),
        }
    }

    fn wait_ready(&self) {
        wait_for(&self.ready);
    }

    fn finish(mut self) -> String {
        let start = Instant::now();
        let exit = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                start.elapsed() < CHILD_TIMEOUT,
                "Timed out waiting for {:?}",
                self.result
            );
            thread::sleep(Duration::from_millis(5));
        };
        assert!(exit.success(), "Child exited with {exit}");
        fs::read_to_string(&self.result).unwrap()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn wait_for(path: &Path) {
    let start = Instant::now();
    while !path.exists() {
        assert!(
            start.elapsed() < CHILD_TIMEOUT,
            "Timed out waiting for {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn mock_child_process() {
    let Some(directory) = std::env::var_os("NASONE_MOCK_TEST_DIR").map(PathBuf::from) else {
        return;
    };
    let id = std::env::var("NASONE_MOCK_TEST_ID").unwrap();
    let operation = std::env::var("NASONE_MOCK_TEST_OPERATION").unwrap();
    let backend = MockBackend::new(directory.join("state-root"), "DEFAULT").unwrap();
    let ready = directory.join(format!("{id}.ready"));
    let result = match operation.as_str() {
        "lock" => {
            let lock = File::options()
                .read(true)
                .write(true)
                .open(directory.join("state-root/profiles/default/state.lock"))
                .unwrap();
            lock.try_lock().unwrap();
            fs::write(ready, b"").unwrap();
            wait_for(&directory.join("go"));
            drop(lock);
            "released".to_owned()
        }
        "read" => {
            let (revision, shares) = list(&backend);
            assert_eq!(shares.len(), 1);
            format!("{}@{revision}", shares[0].name)
        }
        name => {
            fs::write(ready, b"").unwrap();
            wait_for(&directory.join("go"));
            match backend.write(WriteAttempt::Commit {
                apply: &mut |txn| {
                    if matches!(id.as_str(), "first" | "second") {
                        thread::sleep(Duration::from_millis(30));
                    }
                    txn.create_share(share(name))
                },
                audit: &mut audit_entry,
            }) {
                Ok(WriteOutcome::Committed(_)) => "committed".to_owned(),
                Err(WriteError::Uncommitted(error)) if error.code == ErrorCode::AlreadyExists => {
                    "duplicate".to_owned()
                }
                other => panic!("Unexpected child result: {other:?}"),
            }
        }
    };
    fs::write(directory.join(format!("{id}.result")), result).unwrap();
}

#[cfg(windows)]
mod v2_maintenance {
    use super::*;
    use nasone_core::backend::{
        AuditRepair, AuditTailStatus, LegacyAuditRecord, RevisionRange, View,
    };
    use nasone_core::canon::sha256_hex;
    use nasone_core::domain::Principal;
    use nasone_core::error::reason;
    use nasone_core::invoke::{Actor, ActorKind, Via};

    #[test]
    fn v2_init_attaches_the_cli_identity_and_offers_a_locked_snapshot() {
        let temp = TempDir::new();
        let actor = Actor::new(ActorKind::Agent, "fixture-cli", Via::Cli);
        let backend = temp
            .backend()
            .with_maintenance_request("init-fixture", actor.clone());
        assert_eq!(backend.init_v2("home-4bay").unwrap(), 0);
        assert_eq!(backend.probe(), StateProbe::Healthy { revision: 0 });

        let line: Value = serde_json::from_slice(&fs::read(temp.audit_path()).unwrap()).unwrap();
        assert_eq!(line["kind"], "chain_start");
        assert_eq!(line["revision"], 0);
        assert_eq!(line["request_id"], "init-fixture");
        assert_eq!(line["actor"], serde_json::to_value(actor).unwrap());

        backend
            .read(&mut |view| {
                assert_eq!(view.schema_version(), 2);
                assert_eq!(view.token_key().unwrap_err().code, ErrorCode::Precondition);
                assert_eq!(
                    view.audit_bytes().unwrap_err().code,
                    ErrorCode::Precondition
                );
                Ok(())
            })
            .unwrap();
        let state_before = fs::read(temp.state_path()).unwrap();
        let audit_before = fs::read(temp.audit_path()).unwrap();
        backend
            .read_locked(&mut |view| {
                assert_eq!(view.audit_tail_status()?, AuditTailStatus::Valid);
                assert_eq!(view.audit_head()?.offset, 0);
                assert!(view.legacy_audit()?.is_none());
                assert_eq!(view.token_key()?.generation(), 1);
                let admin = &view.users()?[0];
                assert!(view.principal_is_builtin(Principal::User(admin.uid)));
                assert_eq!(
                    view.share_acl(u64::MAX).unwrap_err().code,
                    ErrorCode::NotFound
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(fs::read(temp.state_path()).unwrap(), state_before);
        assert_eq!(fs::read(temp.audit_path()).unwrap(), audit_before);

        fs::remove_file(temp.audit_path()).unwrap();
        backend
            .read_locked(&mut |view| {
                assert_eq!(view.audit_bytes().unwrap_err().code, ErrorCode::NotFound);
                // The missing file contained only the exact genesis row that
                // is still recoverable from the committed state.
                assert_eq!(view.audit_tail_status()?, AuditTailStatus::Pending);
                Ok(())
            })
            .unwrap();
        assert!(!temp.audit_path().exists());
        assert_eq!(fs::read(temp.state_path()).unwrap(), state_before);
        assert_eq!(
            backend.repair_audit().unwrap(),
            AuditRepair::Repaired {
                bytes: audit_before.len() as u64,
            }
        );
        assert_eq!(fs::read(temp.state_path()).unwrap(), state_before);
        assert_eq!(fs::read(temp.audit_path()).unwrap(), audit_before);
    }

    #[test]
    fn legacy_audit_reads_the_migration_record_after_current_history_changes() {
        let temp = TempDir::new();
        let backend = temp.initialized();
        backend
            .read(&mut |view| {
                let error = view.legacy_audit().unwrap_err();
                assert_eq!(error.code, ErrorCode::StateVersion);
                assert_eq!(error.details["direction"], "older");
                Ok(())
            })
            .unwrap();
        assert_eq!(
            create(&backend, "Media").unwrap(),
            WriteOutcome::Committed(1)
        );
        assert_eq!(
            create(&backend, "Public").unwrap(),
            WriteOutcome::Committed(2)
        );
        let original = "{\"revision\":1,\"note\":\"舊資料\"}".as_bytes();
        fs::write(temp.audit_path(), original).unwrap();
        assert_eq!(backend.migrate().unwrap(), 2);
        let state = fs::read(temp.state_path()).unwrap();
        let expected = LegacyAuditRecord {
            bytes: original.len() as u64,
            hash: sha256_hex(original),
            lines: 1,
            missing_lf: true,
            missing_revisions: vec![RevisionRange { from: 2, to: 2 }],
        };
        let mut check_record = |view: &dyn View| {
            assert_eq!(view.legacy_audit()?.as_ref(), Some(&expected));
            Ok(())
        };
        backend.read_locked(&mut check_record).unwrap();
        fs::write(temp.audit_path(), b"{\"revision\":2}\n").unwrap();
        backend.read_locked(&mut check_record).unwrap();
        fs::remove_file(temp.audit_path()).unwrap();
        backend.read_locked(&mut check_record).unwrap();
        assert_eq!(fs::read(temp.state_path()).unwrap(), state);
        assert!(!temp.audit_path().exists());
    }

    #[test]
    fn partial_init_keeps_the_cli_identity_in_the_committed_anchor() {
        let temp = TempDir::new();
        fs::create_dir_all(temp.profile()).unwrap();
        let audit_path = temp.audit_path();
        fs::write(&audit_path, []).unwrap();
        let original_permissions = fs::metadata(&audit_path).unwrap().permissions();
        let mut permissions = original_permissions.clone();
        permissions.set_readonly(true);
        fs::set_permissions(&audit_path, permissions.clone()).unwrap();

        let actor = Actor::new(ActorKind::Human, "fixture-cli", Via::Cli);
        let backend = temp
            .backend()
            .with_maintenance_request("partial-fixture", actor.clone());
        let outcome = backend.init_v2("empty");
        fs::set_permissions(&audit_path, original_permissions).unwrap();

        assert!(matches!(
            outcome,
            Err(WriteError::Committed { revision: 0, .. })
        ));
        assert!(fs::read(&audit_path).unwrap().is_empty());
        backend
            .read_locked(&mut |view| {
                assert_eq!(view.audit_tail_status()?, AuditTailStatus::Pending);
                let saved: Value = serde_json::from_str(&view.audit_head()?.unconfirmed).unwrap();
                assert_eq!(saved["request_id"], "partial-fixture");
                assert_eq!(saved["actor"], serde_json::to_value(actor.clone()).unwrap());
                assert_eq!(saved["revision"], 0);
                assert_eq!(view.token_key()?.generation(), 1);
                Ok(())
            })
            .unwrap();
    }

    #[test]
    fn v1_migration_preserves_utf8_history_and_leaves_a_missing_key_for_rotation() {
        let temp = TempDir::new();
        let legacy = temp.initialized();
        assert!(matches!(
            create(&legacy, "Media"),
            Ok(WriteOutcome::Committed(1))
        ));
        let old_audit = "{\"revision\":1,\"note\":\"舊資料\"}".as_bytes();
        fs::write(temp.audit_path(), old_audit).unwrap();

        let legacy_files = temp.files();
        let error = legacy
            .read_locked(&mut |_| panic!("v1 reached the v2 snapshot"))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::StateVersion);
        assert_eq!(error.details["direction"], "older");
        assert_eq!(temp.files(), legacy_files);

        let backend = temp.backend().with_maintenance_request(
            "migrate-fixture",
            Actor::new(ActorKind::Agent, "fixture-cli", Via::Cli),
        );
        assert_eq!(backend.migrate().unwrap(), 1);
        backend
            .read_locked(&mut |view| {
                assert_eq!(view.audit_tail_status()?, AuditTailStatus::Valid);
                assert_eq!(view.audit_head()?.offset, old_audit.len() as u64);
                assert_eq!(view.shares()[0], share("Media"));
                let current = &view.shares_v2()?[0];
                assert_eq!(current.name.as_str(), "Media");
                assert!(current.uid > 0);
                assert!(view.share_acl(current.uid)?.is_empty());
                assert_eq!(view.token_key()?.generation(), 1);
                Ok(())
            })
            .unwrap();

        let migrated_audit = fs::read(temp.audit_path()).unwrap();
        assert!(migrated_audit.starts_with(old_audit));
        assert_eq!(migrated_audit[old_audit.len()], b'\n');
        let genesis: Value =
            serde_json::from_slice(&migrated_audit[old_audit.len() + 1..]).unwrap();
        assert_eq!(genesis["request_id"], "migrate-fixture");
        assert_eq!(genesis["revision"], 1);
        let migrated_state = fs::read(temp.state_path()).unwrap();
        assert_eq!(backend.migrate().unwrap(), 1);
        assert_eq!(fs::read(temp.state_path()).unwrap(), migrated_state);
        assert_eq!(fs::read(temp.audit_path()).unwrap(), migrated_audit);

        let key_path = temp.profile().join("token.key");
        fs::remove_file(&key_path).unwrap();
        match backend.migrate() {
            Err(WriteError::Uncommitted(error)) => {
                assert_eq!(error.code, ErrorCode::Precondition);
                assert_eq!(error.reason(), Some(reason::KEY_MISSING));
            }
            result => panic!("Expected missing key from a migration retry: {result:?}"),
        }
        assert!(!key_path.exists());
        assert_eq!(fs::read(temp.state_path()).unwrap(), migrated_state);
        assert_eq!(fs::read(temp.audit_path()).unwrap(), migrated_audit);

        let actor = Actor::new(ActorKind::Human, "fixture-approver", Via::Cli);
        let backend = temp
            .backend()
            .with_maintenance_request("rotate-fixture", actor.clone());
        assert_eq!(backend.rotate_key().unwrap(), 2);
        let new_audit = fs::read(temp.audit_path()).unwrap();
        assert!(new_audit.starts_with(&migrated_audit));
        let rekey: Value = serde_json::from_slice(&new_audit[migrated_audit.len()..]).unwrap();
        assert_eq!(rekey["kind"], "rekey");
        assert_eq!(rekey["request_id"], "rotate-fixture");
        assert_eq!(rekey["actor"], serde_json::to_value(actor).unwrap());
        assert_eq!(rekey["revision"], 2);
        backend
            .read_locked(&mut |view| {
                assert_eq!(view.token_key()?.generation(), 2);
                Ok(())
            })
            .unwrap();
    }
}
