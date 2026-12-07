use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::{self, TryLockError};
use std::path::PathBuf;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::SystemTime;

use nasone_core::audit::VerifyStatus;
use nasone_core::backend::{
    ApprovalRecord, AuditReanchorPreview, AuditRepair, AuditTailStatus, Backend, CommitKind,
    ConsumedNonce, Txn, V2WriteAttempt, V2WriteDecision, V2WriteOutcome, V3WriteAttempt,
    WriteAttempt, WriteOutcome,
};
use nasone_core::canon::sha256_hex;
use nasone_core::domain::{AclAccess, Name, Principal, Share};
use nasone_core::error::{ErrorCode, reason};
use nasone_core::invoke::{Actor, ActorKind, FixedClock, Via, format_rfc3339_ms};
use nasone_core::registry::Risk;
use serde_json::json;

use super::*;
use crate::MockBackend;
use crate::files::{LOCK_FILE, open_lock, test_support::Fixture};

struct Case {
    root: Fixture,
    backend: MockBackend,
}

impl Case {
    fn new() -> Self {
        let root = Fixture::new("c301");
        let backend = Self::backend(&root, Faults::default());
        Self { root, backend }
    }

    fn backend(root: &Fixture, faults: Faults) -> MockBackend {
        MockBackend::with_faults(root.path().to_path_buf(), "default".into(), faults)
            .with_maintenance_request(
                "c301-fixture",
                Actor::new(ActorKind::Human, "operator", Via::Cli),
            )
    }

    fn fault(&self, fault: &str) -> MockBackend {
        Self::backend(&self.root, Faults::parse(Some(OsStr::new(fault))).unwrap())
    }

    fn path(&self, name: &str) -> PathBuf {
        self.backend.profile_dir.join(name)
    }

    fn files(&self) -> BTreeMap<OsString, Vec<u8>> {
        fs::read_dir(&self.backend.profile_dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect()
    }

    fn state(&self) -> Value {
        serde_json::from_slice(&fs::read(self.path(STATE_FILE)).unwrap()).unwrap()
    }

    fn set_state(&self, state: &Value) {
        fs::write(self.path(STATE_FILE), serde_json::to_vec(state).unwrap()).unwrap();
    }

    fn audit(&self) -> Vec<u8> {
        fs::read(self.path(AUDIT_FILE)).unwrap()
    }

    fn chain_status(&self) -> VerifyStatus {
        let mut status = None;
        self.backend
            .read_locked(&mut |view| {
                let head = view.audit_head()?;
                let anchor = Anchor {
                    seq: head.seq,
                    hash: head.hash.clone(),
                    offset: head.offset,
                    unconfirmed: head.unconfirmed.as_bytes().to_vec(),
                };
                status = Some(audit::verify_chain(&view.audit_bytes()?, &anchor).status);
                Ok(())
            })
            .unwrap();
        status.unwrap()
    }

    fn preview(&self) -> AuditReanchorPreview {
        let mut preview = None;
        self.backend
            .read_locked(&mut |view| {
                preview = Some(AuditReanchorPreview::new(
                    view.schema_version(),
                    view.audit_head()?,
                    Some(&view.audit_bytes()?),
                ));
                Ok(())
            })
            .unwrap();
        preview.unwrap()
    }
}

fn change(
    backend: &MockBackend,
    version: u32,
    mut apply: impl FnMut(&mut dyn Txn) -> Result<(), NasError>,
) -> Result<V2WriteOutcome, WriteError> {
    let mut callback = |txn: &mut dyn Txn| {
        apply(txn)?;
        Ok(V2WriteDecision::Commit {
            kind: CommitKind::Change,
            audit: backend.maintenance_record_at(
                "share.create",
                Risk::Write,
                json!({"label": "保留原資料"}),
                1_000,
            )?,
        })
    };
    match version {
        2 => backend.write_v2(V2WriteAttempt::Commit(&mut callback)),
        3 => backend.write_v3(V3WriteAttempt::Commit(&mut callback)),
        _ => panic!("test requires a chained schema"),
    }
}

fn share(name: &str, volume: &str) -> Share {
    Share {
        name: Name::new(name).unwrap(),
        volume: volume.into(),
        description: Some("資料".into()),
    }
}

fn uncommitted(error: WriteError) -> NasError {
    let WriteError::Uncommitted(source) = error else {
        panic!("expected an uncommitted error: {error:?}");
    };
    source
}

fn assert_partial(
    error: MigrationError,
    expected_schema: u32,
    expected_revision: u64,
    expected_reason: &str,
) {
    let MigrationError::Committed {
        schema_version,
        revision,
        source,
    } = error
    else {
        panic!("expected a committed migration step: {error:?}");
    };
    assert_eq!(
        (schema_version, revision),
        (expected_schema, expected_revision)
    );
    assert_eq!(source.reason(), Some(expected_reason));
    assert!(!source.retryable);
}

fn assert_older(error: NasError, found: u32) {
    assert_eq!(error.code, ErrorCode::StateVersion);
    assert_eq!(error.details["direction"], "older");
    assert_eq!(error.details["found"], found);
    assert_eq!(error.details["supported"], 3);
}

fn audit_rows(bytes: &[u8]) -> Vec<Value> {
    bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| serde_json::from_slice(line).unwrap())
        .collect()
}

#[test]
fn v3_initializer_and_operations_have_explicit_legacy_version_boundaries() {
    for version in [1, 2] {
        let case = Case::new();
        if version == 1 {
            assert_eq!(case.backend.init("home-4bay").unwrap(), 0);
        } else {
            assert_eq!(case.backend.init_v2("home-4bay").unwrap(), 0);
        }
        let initial = case.files();

        case.backend
            .read_consistent(&mut |view| {
                assert_eq!(view.schema_version(), version);
                assert!(view.volume_exists("volume1"));
                let competing = open_lock(&case.path(LOCK_FILE), false)?.unwrap();
                assert!(matches!(
                    competing.try_lock(),
                    Err(TryLockError::WouldBlock)
                ));
                Ok(())
            })
            .unwrap();
        assert_older(
            case.backend
                .read_v3(&mut |_| panic!("legacy layout"))
                .unwrap_err(),
            version,
        );
        assert_older(
            uncommitted(
                case.backend
                    .write_v3(V3WriteAttempt::DryRun(&mut |_| panic!("legacy dry-run")))
                    .unwrap_err(),
            ),
            version,
        );
        assert_older(
            uncommitted(
                case.backend
                    .write_v3(V3WriteAttempt::Commit(&mut |_| panic!("legacy commit")))
                    .unwrap_err(),
            ),
            version,
        );
        assert_older(
            uncommitted(case.backend.rotate_key_v3().unwrap_err()),
            version,
        );
        assert_older(
            uncommitted(case.backend.repair_audit_v3().unwrap_err()),
            version,
        );
        assert_eq!(case.files(), initial);
    }

    let case = Case::new();
    assert_eq!(case.backend.init_v3("home-4bay").unwrap(), 0);
    let initial = case.files();
    let rows = audit_rows(&case.audit());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["kind"], "chain_start");
    assert_eq!(rows[0]["revision"], 0);
    case.backend
        .read_v3(&mut |view| {
            assert_eq!(view.schema_version(), 3);
            assert_eq!(view.token_key()?.generation(), 1);
            assert_eq!(view.audit_tail_status()?, AuditTailStatus::Valid);
            Ok(())
        })
        .unwrap();
    for error in [
        case.backend
            .write_v2(V2WriteAttempt::DryRun(&mut |_| panic!("v3 in v2 dry-run")))
            .unwrap_err(),
        case.backend.migrate().unwrap_err(),
        case.backend.rotate_key().unwrap_err(),
        case.backend.repair_audit().unwrap_err(),
        case.backend.reanchor_audit().unwrap_err(),
    ] {
        let error = uncommitted(error);
        assert_eq!(error.code, ErrorCode::StateVersion);
        assert_eq!(error.details["found"], 3);
        assert_eq!(error.details["supported"], 2);
    }
    let error = case
        .backend
        .write_v3(V3WriteAttempt::Commit(&mut |_| {
            Ok(V2WriteDecision::Commit {
                kind: CommitKind::Migrate,
                audit: Map::new(),
            })
        }))
        .unwrap_err();
    assert_eq!(uncommitted(error).code, ErrorCode::Precondition);
    assert_eq!(case.files(), initial);

    let outcome = change(&case.backend, 3, |txn| {
        txn.create_share(share("Photo", "VOLUME1"))
    });
    assert!(matches!(outcome, Ok(V2WriteOutcome::Committed(1))));
    case.backend
        .read_locked(&mut |view| {
            assert_eq!(view.shares_v2()?[0].volume, "volume1");
            Ok(())
        })
        .unwrap();
    assert_eq!(case.chain_status(), VerifyStatus::Complete);
}

#[test]
fn pending_v2_history_and_ledger_survive_v3_replacement_and_retry() {
    for fault in ["audit_append", "audit_flush"] {
        let case = Case::new();
        case.backend.init_v2("home-4bay").unwrap();
        let consumed = "0".repeat(32);
        let approved = "1".repeat(32);
        let next_approval = "2".repeat(32);
        change(&case.backend, 2, |txn| {
            let user = txn.create_user(Name::new("ordinary").unwrap(), None)?;
            let group = txn.create_group(Name::new("group1").unwrap(), Some("固定成員".into()))?;
            txn.set_group_member(group.uid, user.uid, true)?;
            let share = txn.create_share_v2(share("Media", "volume1"))?;
            txn.set_share_permission(share.uid, Principal::Group(group.uid), Some(AclAccess::Ro))?;
            txn.advance_time_floor(30)?;
            txn.consume_nonce(ConsumedNonce {
                nonce: consumed.clone(),
                exp: 90,
            })?;
            for (nonce, exp) in [(&approved, 90), (&next_approval, 120)] {
                txn.record_approval(ApprovalRecord {
                    token_digest: "a".repeat(64),
                    nonce: nonce.clone(),
                    kg: 1,
                    approved_by: "operator".into(),
                    approved_at: 30,
                    exp,
                })?;
            }
            Ok(())
        })
        .unwrap();
        let old_state = case.state();
        let old_log = case.audit();
        let prefix = &old_log[..old_log.len() - 7];
        fs::write(case.path(AUDIT_FILE), prefix).unwrap();
        let before = case.files();
        let err = case.fault("state_persist").migrate_v3().unwrap_err();
        assert!(
            matches!(err, MigrationError::Uncommitted(error) if error.reason() == Some("state_persist"))
        );
        assert_eq!(case.files(), before);

        let backend = case.fault(fault);
        let sample_ms = 100_123;
        let err = migrate_v3(
            &backend.profile_dir,
            |ms| backend.maintenance_record_at("cli.migrate", Risk::Write, json!({}), ms),
            backend.faults,
            &FixedClock::from_unix_ms(sample_ms),
        )
        .unwrap_err();
        assert_partial(err, 3, 2, fault);
        let saved = case.state();
        assert_eq!(saved["schema_version"], 3);
        assert_eq!(saved["revision"], 2);
        assert_eq!(saved["time_floor"], 100);
        for field in [
            "shares",
            "users",
            "groups",
            "permissions",
            "consumed_nonces",
            "approvals",
            "key_generation",
            "legacy_audit",
        ] {
            assert_eq!(saved[field], old_state[field], "{field}");
        }
        let next = old_state["next_uid"].as_u64().unwrap();
        assert_eq!(saved["next_uid"], next + 6);
        for (slot, disk) in saved["disks"].as_array().unwrap().iter().enumerate() {
            assert_eq!(disk["uid"], next + slot as u64);
        }
        assert_eq!(saved["pools"][0]["uid"], next + 4);
        assert_eq!(saved["volumes"][0]["uid"], next + 5);
        assert_eq!(
            case.files()[OsStr::new("token.key")],
            before[OsStr::new("token.key")]
        );

        let anchor = &saved["audit_head"];
        let offset = anchor["offset"].as_u64().unwrap() as usize;
        let expected = [
            &prefix[..offset],
            anchor["unconfirmed"].as_str().unwrap().as_bytes(),
        ]
        .concat();
        if fault == "audit_append" {
            assert_eq!(case.audit(), prefix);
        } else {
            assert_eq!(case.audit(), expected);
        }
        assert_eq!(case.backend.migrate_v3().unwrap(), 2);
        let complete = case.files();
        assert_eq!(case.audit(), expected);
        assert!(case.audit().starts_with(&old_log));
        let rows = audit_rows(&case.audit());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2]["kind"], "migrate");
        assert_eq!(rows[2]["from"], 2);
        assert_eq!(rows[2]["to"], 3);
        assert_eq!(rows[2]["ts"], format_rfc3339_ms(sample_ms));
        assert_eq!(case.chain_status(), VerifyStatus::Complete);
        assert_eq!(
            case.backend.repair_audit_v3().unwrap(),
            AuditRepair::Unchanged
        );
        assert_eq!(case.backend.migrate_v3().unwrap(), 2);
        assert_eq!(case.files(), complete);

        change(&case.backend, 3, |txn| txn.advance_time_floor(100)).unwrap();
        let pruned = case.state();
        assert!(pruned["consumed_nonces"].as_array().unwrap().is_empty());
        assert_eq!(pruned["approvals"].as_array().unwrap().len(), 1);
        assert_eq!(pruned["approvals"][0]["nonce"], next_approval);
    }
}

#[test]
fn chained_migration_keeps_v1_prefix_and_samples_once_inside_the_lock() {
    struct LockClock {
        lock_path: PathBuf,
        calls: AtomicUsize,
    }

    impl Clock for LockClock {
        fn now(&self) -> SystemTime {
            self.calls.fetch_add(1, Ordering::Relaxed);
            let competitor = open_lock(&self.lock_path, false).unwrap().unwrap();
            assert!(matches!(
                competitor.try_lock_shared(),
                Err(TryLockError::WouldBlock)
            ));
            FixedClock::from_unix_ms(12_345).0
        }
    }

    let case = Case::new();
    case.backend.init("home-4bay").unwrap();
    assert_eq!(
        case.backend
            .write(WriteAttempt::Commit {
                apply: &mut |txn| txn.create_share(share("Retain", "volume1")),
                audit: &mut |_| Ok(Map::new()),
            })
            .unwrap(),
        WriteOutcome::Committed(1),
    );
    let prefix = "{\"revision\":1,\"note\":\"舊紀錄\"}".as_bytes();
    fs::write(case.path(AUDIT_FILE), prefix).unwrap();
    let clock = LockClock {
        lock_path: case.path(LOCK_FILE),
        calls: AtomicUsize::new(0),
    };
    assert_eq!(
        migrate_v3(
            &case.backend.profile_dir,
            |ms| case
                .backend
                .maintenance_record_at("cli.migrate", Risk::Write, json!({}), ms),
            Faults::default(),
            &clock,
        )
        .unwrap(),
        2,
    );
    assert_eq!(clock.calls.load(Ordering::Relaxed), 1);
    let state = case.state();
    assert_eq!(state["revision"], 2);
    assert_eq!(state["time_floor"], 12);
    assert_eq!(state["shares"][0]["uid"], 4);
    assert_eq!(state["shares"][0]["name"], "Retain");
    assert_eq!(state["disks"][0]["uid"], 5);
    assert!(state["users"].as_array().unwrap().is_empty());
    assert_eq!(state["legacy_audit"]["bytes"], prefix.len());
    assert_eq!(state["legacy_audit"]["hash"], sha256_hex(prefix));
    assert_eq!(state["legacy_audit"]["missing_lf"], true);
    let bytes = case.audit();
    assert!(bytes.starts_with(prefix));
    assert_eq!(bytes[prefix.len()], b'\n');
    let rows = audit_rows(&bytes[prefix.len() + 1..]);
    assert_eq!(rows.len(), 2);
    for (index, kind) in ["chain_start", "migrate"].into_iter().enumerate() {
        assert_eq!(rows[index]["kind"], kind);
        assert_eq!(rows[index]["revision"], index + 1);
        assert_eq!(rows[index]["ts"], format_rfc3339_ms(12_345));
    }
    assert_eq!(case.chain_status(), VerifyStatus::Complete);
}

#[test]
fn migration_stops_at_the_committed_schema_and_leaves_key_creation_to_rotation() {
    for fault in ["audit_append", "audit_flush", "key_create"] {
        let case = Case::new();
        case.backend.init("empty").unwrap();
        let legacy = case.files();
        assert!(matches!(
            case.fault("state_persist").migrate_v3().unwrap_err(),
            MigrationError::Uncommitted(error) if error.reason() == Some("state_persist"),
        ));
        assert_eq!(case.files(), legacy);

        let error = case.fault(fault).migrate_v3().unwrap_err();
        assert_partial(error, 2, 0, fault);
        assert_eq!(case.state()["schema_version"], 2);
        match fault {
            "audit_append" => assert!(!case.path(AUDIT_FILE).exists()),
            _ => assert_eq!(audit_rows(&case.audit())[0]["kind"], "chain_start"),
        }
        if fault == "key_create" {
            assert!(!case.path("token.key").exists());
            assert_partial(
                case.backend.migrate_v3().unwrap_err(),
                3,
                1,
                reason::KEY_MISSING,
            );
            let missing_key = case.files();
            assert!(matches!(
                case.backend.migrate_v3().unwrap_err(),
                MigrationError::Uncommitted(error) if error.reason() == Some(reason::KEY_MISSING),
            ));
            assert_eq!(case.files(), missing_key);
            assert_eq!(case.backend.rotate_key_v3().unwrap(), 2);
            assert_eq!(case.backend.migrate_v3().unwrap(), 2);
        } else {
            assert_eq!(case.backend.migrate_v3().unwrap(), 1);
        }
        assert_eq!(case.state()["schema_version"], 3);
        assert!(case.state()["disks"].as_array().unwrap().is_empty());
        assert!(case.path("token.key").exists());
        let rows = audit_rows(&case.audit());
        assert_eq!(
            rows.iter().filter(|row| row["kind"] == "migrate").count(),
            1
        );
        assert_eq!(case.chain_status(), VerifyStatus::Complete);
    }
}

#[test]
fn unknown_legacy_layouts_stop_before_the_v3_commit() {
    for version in [1, 2] {
        let case = Case::new();
        if version == 1 {
            case.backend.init("empty").unwrap();
        } else {
            case.backend.init_v2("empty").unwrap();
        }
        let mut legacy = case.state();
        legacy["volumes"] = json!(["manual"]);
        case.set_state(&legacy);
        let before = case.files();
        let err = case.backend.migrate_v3().unwrap_err();
        if version == 1 {
            assert_partial(err, 2, 0, reason::UNKNOWN_VOLUME_LAYOUT);
            assert_eq!(case.state()["volumes"], legacy["volumes"]);
            assert_eq!(case.state()["schema_version"], 2);
            assert_eq!(audit_rows(&case.audit()).len(), 1);
        } else {
            assert!(matches!(
                err,
                MigrationError::Uncommitted(error) if error.reason() == Some(reason::UNKNOWN_VOLUME_LAYOUT),
            ));
            assert_eq!(case.files(), before);
        }
    }
}

#[test]
fn concurrent_migrations_commit_once_and_preserve_the_prior_legacy_writer() {
    let case = Case::new();
    case.backend.init_v2("home-4bay").unwrap();
    assert!(matches!(
        change(&case.backend, 2, |txn| txn
            .create_share(share("Legacy", "volume1"))),
        Ok(V2WriteOutcome::Committed(1))
    ));
    let start = Barrier::new(3);
    let backend = &case.backend;
    thread::scope(|scope| {
        let first = scope.spawn(|| {
            start.wait();
            backend.migrate_v3().unwrap()
        });
        let second = scope.spawn(|| {
            start.wait();
            backend.migrate_v3().unwrap()
        });
        start.wait();
        assert_eq!(first.join().unwrap(), 2);
        assert_eq!(second.join().unwrap(), 2);
    });
    let after = case.files();
    let rows = audit_rows(&case.audit());
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2]["kind"], "migrate");
    assert_eq!(case.state()["shares"][0]["name"], "Legacy");
    let error = uncommitted(
        change(&case.backend, 2, |_| panic!("legacy write after promotion")).unwrap_err(),
    );
    assert_eq!(error.code, ErrorCode::StateVersion);
    assert_eq!(error.details["found"], 3);
    assert_eq!(error.details["supported"], 2);
    assert_eq!(case.files(), after);
}

#[test]
fn checked_reanchor_rejects_stale_history_and_leaves_schema_unchanged() {
    let case = Case::new();
    case.backend.init_v2("home-4bay").unwrap();
    for name in ["First", "Second", "Third"] {
        change(&case.backend, 2, |txn| {
            txn.create_share(share(name, "volume1"))
        })
        .unwrap();
    }
    let marker = b"c301-fixture";
    let mut broken = case.audit();
    let position = broken
        .windows(marker.len())
        .position(|bytes| bytes == marker)
        .unwrap();
    broken[position] = b'x';
    fs::write(case.path(AUDIT_FILE), &broken).unwrap();
    assert_eq!(case.chain_status(), VerifyStatus::Broken);
    let before = case.files();
    assert!(matches!(
        case.backend.migrate_v3().unwrap_err(),
        MigrationError::Uncommitted(error) if error.reason() == Some(reason::AUDIT_CHAIN_BROKEN),
    ));
    assert_eq!(case.files(), before);
    let preview = case.preview();

    let mut changed = broken.clone();
    changed[position] = b'y';
    fs::write(case.path(AUDIT_FILE), changed).unwrap();
    let changed = case.files();
    assert_eq!(
        uncommitted(case.backend.reanchor_audit_checked(&preview).unwrap_err()).code,
        ErrorCode::Precondition
    );
    assert_eq!(case.files(), changed);
    fs::write(case.path(AUDIT_FILE), &broken).unwrap();

    let error = uncommitted(
        case.fault("state_persist")
            .reanchor_audit_checked(&preview)
            .unwrap_err(),
    );
    assert_eq!(error.reason(), Some("state_persist"));
    assert_eq!(case.files(), before);

    assert!(matches!(
        case.fault("audit_append").reanchor_audit_checked(&preview),
        Err(WriteError::Committed { revision: 3, source }) if source.reason() == Some("audit_append"),
    ));
    let committed = case.state();
    assert_eq!(committed["schema_version"], 2);
    assert_eq!(committed["revision"], 3);
    assert_eq!(case.audit(), broken);
    let pending = case.files();
    assert_eq!(
        uncommitted(case.backend.reanchor_audit_checked(&preview).unwrap_err()).code,
        ErrorCode::Precondition
    );
    assert_eq!(case.files(), pending);

    // The migration must verify against the complete committed history,
    // including a reanchor line that is only staged in the v2 state.
    assert_eq!(case.backend.migrate_v3().unwrap(), 4);
    let audit = case.audit();
    assert!(audit.starts_with(&broken));
    let rows = audit_rows(&audit);
    assert_eq!(rows[4]["kind"], "reanchor");
    assert_eq!(rows[4]["break"]["seq"], 2);
    assert_eq!(rows[4]["break"]["reason"], "prev_mismatch");
    assert_eq!(rows[4]["history_hash"], sha256_hex(&broken));
    assert_eq!(rows[5]["kind"], "migrate");
    assert_eq!(case.chain_status(), VerifyStatus::Complete);
    let migrated = case.files();
    assert_eq!(
        uncommitted(case.backend.reanchor_audit_checked(&preview).unwrap_err()).code,
        ErrorCode::Precondition
    );
    assert_eq!(case.files(), migrated);

    let mut v3_break = audit;
    let position = v3_break
        .windows(marker.len())
        .rposition(|bytes| bytes == marker)
        .unwrap();
    v3_break[position] = b'z';
    fs::write(case.path(AUDIT_FILE), &v3_break).unwrap();
    let preview = case.preview();
    assert_eq!(preview.schema_version, 3);
    assert_eq!(
        case.backend.reanchor_audit_checked(&preview).unwrap().seq,
        7
    );
    assert_eq!(case.state()["schema_version"], 3);
    assert_eq!(case.state()["revision"], 4);
    assert!(case.audit().starts_with(&v3_break));
    assert_eq!(case.chain_status(), VerifyStatus::Complete);
}

#[test]
fn checked_reanchor_replays_a_pending_commit_without_losing_or_duplicating_bytes() {
    for version in [2, 3] {
        for fault in ["audit_append", "audit_flush"] {
            let case = Case::new();
            if version == 2 {
                case.backend.init_v2("home-4bay").unwrap();
            } else {
                case.backend.init_v3("home-4bay").unwrap();
            }
            for name in ["First", "Second", "Pending"] {
                change(&case.backend, version, |txn| {
                    txn.create_share(share(name, "volume1"))
                })
                .unwrap();
            }
            let mut history = case.audit();
            let cutoff = if version == 3 && fault == "audit_append" {
                case.state()["audit_head"]["offset"].as_u64().unwrap() as usize
            } else {
                history.len() - 7
            };

            fs::write(case.path(AUDIT_FILE), &history[..cutoff]).unwrap();
            let pending = case.files();
            let error = uncommitted(
                case.backend
                    .reanchor_audit_checked(&case.preview())
                    .unwrap_err(),
            );
            assert_eq!(error.reason(), Some(reason::AUDIT_TAIL_PENDING));
            assert_eq!(case.files(), pending);

            // The earlier line is outside the tail window. Its damage is
            // visible only to full-chain verification, while bytes of the
            // latest committed line are still owed.
            let marker = b"c301-fixture";
            let position = history
                .windows(marker.len())
                .position(|bytes| bytes == marker)
                .unwrap();
            history[position] = b'x';
            fs::write(case.path(AUDIT_FILE), &history[..cutoff]).unwrap();
            case.backend
                .read_locked(&mut |view| {
                    assert_eq!(view.audit_tail_status()?, AuditTailStatus::Pending);
                    Ok(())
                })
                .unwrap();
            assert_eq!(case.chain_status(), VerifyStatus::Broken);
            let broken = case.files();
            assert!(matches!(
                case.backend.migrate_v3().unwrap_err(),
                MigrationError::Uncommitted(error) if error.reason() == Some(reason::AUDIT_CHAIN_BROKEN),
            ));
            assert_eq!(case.files(), broken);
            let preview = case.preview();
            let mut altered = history[..cutoff].to_vec();
            altered[position] = b'y';
            fs::write(case.path(AUDIT_FILE), altered).unwrap();
            let stale = case.files();
            let error = uncommitted(case.backend.reanchor_audit_checked(&preview).unwrap_err());
            assert_eq!(error.code, ErrorCode::Precondition);
            assert_eq!(case.files(), stale);
            fs::write(case.path(AUDIT_FILE), &history[..cutoff]).unwrap();

            let error = uncommitted(
                case.fault("state_persist")
                    .reanchor_audit_checked(&preview)
                    .unwrap_err(),
            );
            assert_eq!(error.reason(), Some("state_persist"));
            assert_eq!(case.files(), broken);
            assert!(matches!(
                case.fault(fault).reanchor_audit_checked(&preview),
                Err(WriteError::Committed { revision: 3, source }) if source.reason() == Some(fault),
            ));
            let state = case.state();
            assert_eq!(state["schema_version"], version);
            assert_eq!(state["revision"], 3);
            assert_eq!(state["audit_head"]["seq"], 5);
            let unconfirmed = state["audit_head"]["unconfirmed"].as_str().unwrap();
            assert_eq!(audit_rows(unconfirmed.as_bytes()).len(), 2);
            if fault == "audit_append" {
                assert_eq!(case.audit(), &history[..cutoff]);
                assert_eq!(case.chain_status(), VerifyStatus::PendingTail);
            } else {
                assert_eq!(case.chain_status(), VerifyStatus::Complete);
            }
            let saved = case.files();
            let error = uncommitted(case.backend.reanchor_audit_checked(&preview).unwrap_err());
            assert_eq!(error.code, ErrorCode::Precondition);
            assert_eq!(case.files(), saved);

            if version == 2 {
                assert_eq!(case.backend.migrate_v3().unwrap(), 4);
            } else {
                let repair = case.backend.repair_audit_v3().unwrap();
                if fault == "audit_append" {
                    assert!(matches!(repair, AuditRepair::Repaired { .. }));
                } else {
                    assert_eq!(repair, AuditRepair::Unchanged);
                }
            }
            let recovered = case.audit();
            assert!(recovered.starts_with(&history));
            let rows = audit_rows(&recovered);
            assert_eq!(rows.len(), if version == 2 { 6 } else { 5 });
            assert_eq!(rows[4]["kind"], "reanchor");
            assert_eq!(rows[4]["break"]["seq"], 2);
            assert_eq!(rows[4]["break"]["reason"], "prev_mismatch");
            assert_eq!(rows[4]["history_bytes"], history.len());
            assert_eq!(rows[4]["history_hash"], sha256_hex(&history));
            let last = history
                .strip_suffix(b"\n")
                .unwrap()
                .rsplit(|b| *b == b'\n')
                .next()
                .unwrap();
            assert_eq!(rows[4]["prev"], sha256_hex(last));
            assert_eq!(case.chain_status(), VerifyStatus::Complete);
            let complete = case.files();
            assert_eq!(
                case.backend.migrate_v3().unwrap(),
                if version == 2 { 4 } else { 3 }
            );
            assert_eq!(case.files(), complete);
        }
    }
}
