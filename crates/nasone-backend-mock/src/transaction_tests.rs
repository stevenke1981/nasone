use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::windows::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::Barrier;
use std::thread;

use nasone_core::audit::{self, VerifyStatus};
use nasone_core::backend::{
    ApprovalRecord, AuditTailStatus, CommitKind, ConsumedNonce, RefusalContext, Txn,
    V2WriteDecision,
};
use nasone_core::canon::sha256_hex;
use nasone_core::domain::{AclAccess, Name, Principal, Share, Uid};
use nasone_core::envelope::Plan;
use nasone_core::error::{ErrorCode, reason};
use nasone_core::invoke::{AUDIT_FILE, Ctx};
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, Registry, Stability, WriteCapability,
};
use nasone_core::token::Caller;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

use super::*;
use crate::files::test_support::Fixture;

const NONCE: &str = "11111111111111111111111111111111";

struct Case {
    directory: Fixture,
    backend: MockBackend,
}

impl Case {
    fn new() -> Self {
        let case = Self::uninitialized();
        assert_eq!(case.backend.init_v2("home-4bay").unwrap(), 0);
        case
    }

    fn uninitialized() -> Self {
        let directory = Fixture::new("txn");
        let backend = MockBackend::with_faults(
            directory.path().join("state"),
            "default".into(),
            Faults::default(),
        );
        Self { directory, backend }
    }

    fn fault(&self, point: &str) -> MockBackend {
        MockBackend::with_faults(
            self.directory.path().join("state"),
            "default".into(),
            Faults::parse(Some(OsStr::new(point))).unwrap(),
        )
    }

    fn state_path(&self) -> PathBuf {
        self.backend.profile_dir.join(STATE_FILE)
    }

    fn audit_path(&self) -> PathBuf {
        self.backend.profile_dir.join(AUDIT_FILE)
    }

    fn bytes(&self) -> (Vec<u8>, Vec<u8>) {
        (
            fs::read(self.state_path()).unwrap(),
            fs::read(self.audit_path()).unwrap(),
        )
    }

    fn check_chain(&self, status: VerifyStatus) {
        let anchor = match self.backend.load_state() {
            Ok(ProfileState::V2(state)) => state.audit_anchor(),
            Ok(ProfileState::V3(state)) => state.audit_anchor(),
            _ => panic!("expected a chained fixture"),
        };
        let report = audit::verify_chain(&fs::read(self.audit_path()).unwrap(), &anchor);
        assert_eq!(report.status, status, "{report:#?}");
    }
}

fn commit(kind: CommitKind) -> V2WriteDecision {
    V2WriteDecision::Commit {
        kind,
        audit: json!({"input":{"label":"台灣"}})
            .as_object()
            .unwrap()
            .clone(),
    }
}

fn change(
    backend: &MockBackend,
    mut apply: impl FnMut(&mut dyn Txn) -> Result<(), NasError>,
) -> Result<V2WriteOutcome, WriteError> {
    backend.write_v2(V2WriteAttempt::Commit(&mut |txn| {
        apply(txn)?;
        Ok(commit(CommitKind::Change))
    }))
}

fn add_share(txn: &mut dyn Txn, name: &str) -> Result<Uid, NasError> {
    txn.create_share_v2(Share {
        name: Name::new(name).unwrap(),
        volume: "volume1".into(),
        description: None,
    })
    .map(|share| share.uid)
}

fn entry(line: &[u8]) -> Value {
    serde_json::from_slice(line).unwrap()
}

fn last_entry(audit: &[u8]) -> Value {
    entry(
        audit
            .strip_suffix(b"\n")
            .unwrap()
            .rsplit(|byte| *byte == b'\n')
            .next()
            .unwrap(),
    )
}

fn alter_genesis(history: &mut [u8]) {
    let offset = history
        .windows(b"cli.init".len())
        .position(|window| window == b"cli.init")
        .unwrap();
    history[offset] = b'x';
}

fn uncommitted(error: WriteError) -> NasError {
    match error {
        WriteError::Uncommitted(error) => error,
        other => panic!("Expected uncommitted but got {other:?}"),
    }
}

fn assert_committed(error: WriteError, expected_revision: Revision, point: &str) {
    match error {
        WriteError::Committed { revision, source } => {
            assert_eq!(revision, expected_revision);
            assert!(!source.retryable);
            assert_eq!(source.reason(), Some(point));
        }
        other => panic!("Expected committed but got {other:?}"),
    }
}

#[test]
fn approval_and_nonce_share_the_state_commit_and_expiry_floor() {
    let case = Case::new();
    change(&case.backend, |txn| add_share(txn, "Media").map(|_| ())).unwrap();
    let approval = ApprovalRecord {
        nonce: NONCE.into(),
        token_digest: "ab".repeat(32),
        kg: 1,
        approved_by: "operator".into(),
        approved_at: 10,
        exp: 20,
    };
    let worker = |txn: &mut dyn Txn| {
        if txn.approval(NONCE)?.is_some() {
            return Ok(V2WriteDecision::Unchanged);
        }
        txn.record_approval(approval.clone())?;
        txn.advance_time_floor(10)?;
        Ok(commit(CommitKind::Approval))
    };
    let results = thread::scope(|scope| {
        let first = scope.spawn(|| case.backend.write_v2(V2WriteAttempt::Commit(&mut &worker)));
        let second = scope.spawn(|| case.backend.write_v2(V2WriteAttempt::Commit(&mut &worker)));
        [
            first.join().unwrap().unwrap(),
            second.join().unwrap().unwrap(),
        ]
    });
    assert_eq!(
        results
            .iter()
            .filter(|outcome| matches!(outcome, V2WriteOutcome::Committed(2)))
            .count(),
        1
    );
    assert_eq!(
        results
            .iter()
            .filter(|outcome| matches!(outcome, V2WriteOutcome::Unchanged(2)))
            .count(),
        1
    );
    let approved = case.bytes();
    assert_eq!(last_entry(&approved.1)["kind"], "approval");
    assert!(matches!(
        case.backend
            .write_v2(V2WriteAttempt::Commit(&mut &worker))
            .unwrap(),
        V2WriteOutcome::Unchanged(2)
    ));
    assert_eq!(case.bytes(), approved);

    let consumed = ConsumedNonce {
        nonce: NONCE.into(),
        exp: 20,
    };
    let redeem = |txn: &mut dyn Txn| {
        txn.consume_nonce(consumed.clone())?;
        let uid = txn.shares_v2()?[0].uid;
        txn.delete_share(uid)?;
        txn.advance_time_floor(12)
    };
    let fault = case.fault("audit_append");
    assert_committed(change(&fault, redeem).unwrap_err(), 3, "audit_append");
    let pending = case.bytes();
    assert_ne!(pending.0, approved.0);
    assert_eq!(pending.1, approved.1);
    case.backend
        .read_locked(&mut |view| {
            assert_eq!(view.revision(), 3);
            assert!(view.shares_v2()?.is_empty());
            assert_eq!(view.approval(NONCE)?, None);
            assert_eq!(view.consumed_nonce(NONCE)?, Some(&consumed));
            assert_eq!(view.time_floor()?, 12);
            assert_eq!(view.audit_tail_status()?, AuditTailStatus::Pending);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        uncommitted(change(&case.backend, redeem).unwrap_err()).reason(),
        Some(reason::REPLAYED)
    );
    assert_eq!(case.bytes(), pending);
    change(&case.backend, |txn| txn.advance_time_floor(20)).unwrap();
    case.backend
        .read_locked(&mut |view| {
            assert_eq!(view.consumed_nonce(NONCE)?, None);
            assert_eq!(view.time_floor()?, 20);
            Ok(())
        })
        .unwrap();
    assert_eq!(
        uncommitted(
            change(&case.backend, |txn| {
                txn.advance_time_floor(9)?;
                txn.consume_nonce(consumed.clone())
            })
            .unwrap_err()
        )
        .reason(),
        Some(reason::EXPIRED)
    );
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn pending_tail_only_changes_on_commit_or_explicit_repair() {
    let case = Case::new();
    change(&case.backend, |txn| add_share(txn, "First").map(|_| ())).unwrap();
    let full = case.bytes();
    let utf8 = full
        .1
        .windows("台".len())
        .rposition(|window| window == "台".as_bytes())
        .unwrap();
    fs::write(case.audit_path(), &full.1[..utf8 + 1]).unwrap();
    let pending = case.bytes();

    let unrelated = |txn: &mut dyn Txn| add_share(txn, "Second").map(|_| ());
    assert!(matches!(
        case.backend
            .write_v2(V2WriteAttempt::DryRun(&mut |view| {
                assert_eq!(view.audit_tail_status()?, AuditTailStatus::Pending);
                Ok(())
            }))
            .unwrap(),
        V2WriteOutcome::Planned(1)
    ));
    assert_eq!(case.bytes(), pending);
    assert!(matches!(
        case.backend
            .write_v2(V2WriteAttempt::Commit(&mut |txn| {
                unrelated(txn)?;
                Ok(V2WriteDecision::Unchanged)
            }))
            .unwrap(),
        V2WriteOutcome::Unchanged(1)
    ));
    assert_eq!(case.bytes(), pending);

    let refused = case
        .backend
        .write_v2(V2WriteAttempt::Commit(&mut |txn| {
            unrelated(txn)?;
            Ok(V2WriteDecision::Refuse(make_refusal()))
        }))
        .unwrap();
    assert!(
        matches!(refused, V2WriteOutcome::Refused { error, audit: RefusalOutcome::NotRecorded(audit) }
        if error.reason() == Some(reason::APPROVAL_PENDING) && audit.reason() == Some(reason::AUDIT_TAIL_PENDING))
    );
    assert_eq!(case.bytes(), pending);
    assert_eq!(
        uncommitted(change(&case.fault("state_persist"), unrelated).unwrap_err()).reason(),
        Some("state_persist")
    );
    assert_eq!(case.bytes(), pending);
    assert_eq!(
        uncommitted(case.backend.reanchor_audit().unwrap_err()).reason(),
        Some(reason::AUDIT_TAIL_PENDING)
    );
    assert_eq!(case.bytes(), pending);

    let missing = full.1.len() - pending.1.len();
    assert_eq!(
        case.backend.repair_audit().unwrap(),
        AuditRepair::Repaired {
            bytes: missing as u64
        }
    );
    assert_eq!(case.bytes(), full);
    assert_eq!(case.backend.repair_audit().unwrap(), AuditRepair::Unchanged);
    assert_eq!(case.bytes(), full);
    case.check_chain(VerifyStatus::Complete);
}

struct Destructive;

impl WriteCapability for Destructive {
    type Input = NoInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.delete",
        summary: "Delete fixture",
        description: "A destructive fixture used to construct an eligible refusal.",
        risk: Risk::Destructive,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[],
        examples: &[Example {
            title: "Delete fixture",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: &[],
    };

    fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &NoInput) -> Result<Plan, NasError> {
        unreachable!("the refusal is decided by this test")
    }

    fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: NoInput) -> Result<NoInput, NasError> {
        unreachable!("a refusal does not run the handler")
    }
}

fn make_refusal() -> Refusal {
    let mut registry = Registry::new();
    registry.register_write(Destructive).unwrap();
    Refusal::new(
        RefusalContext {
            unix_ms: 0,
            request_id: "refused-request",
            actor: &Actor::new(ActorKind::Agent, "test", Via::Cli),
            caller: &Caller {
                via: Via::Cli,
                os_user: "operator".into(),
            },
            profile: "default",
            capability: registry.get("share.delete").unwrap(),
            dry_run: false,
            input: &json!({}),
        },
        NasError::new(ErrorCode::ConfirmationRequired, "Waiting for the operator")
            .with_reason(reason::APPROVAL_PENDING),
    )
    .unwrap()
}

#[test]
fn v3_refusal_appends_to_a_valid_existing_tail_and_preserves_the_state() {
    let case = Case::uninitialized();
    case.backend.init_v3("home-4bay").unwrap();
    let original = case.bytes();
    let refusal = make_refusal();
    assert!(
        matches!(case.fault("refusal_append").append_refusal(&refusal),
        RefusalOutcome::NotRecorded(error) if error.reason() == Some("refusal_append"))
    );
    assert_eq!(case.bytes(), original);
    assert!(matches!(
        case.backend.append_refusal(&refusal),
        RefusalOutcome::Recorded
    ));
    let with_refusal = case.bytes();
    assert_eq!(with_refusal.0, original.0);
    assert!(with_refusal.1.starts_with(&original.1));
    assert_eq!(last_entry(&with_refusal.1)["kind"], "refusal");
    assert_eq!(last_entry(&with_refusal.1)["revision"], 0);
    case.check_chain(VerifyStatus::Complete);
    fs::remove_file(case.audit_path()).unwrap();
    assert!(
        matches!(case.backend.append_refusal(&refusal), RefusalOutcome::NotRecorded(error)
        if error.reason() == Some("audit_missing"))
    );
    assert!(!case.audit_path().exists());
    assert_eq!(fs::read(case.state_path()).unwrap(), original.0);
}

#[test]
fn v3_refusal_skips_a_pending_or_broken_tail_without_appending() {
    let case = Case::uninitialized();
    case.backend.init_v3("home-4bay").unwrap();
    case.backend
        .write_v3(V3WriteAttempt::Commit(&mut |txn| {
            add_share(txn, "First")?;
            Ok(commit(CommitKind::Change))
        }))
        .unwrap();
    let (_, complete) = case.bytes();
    let mut broken = complete.clone();
    *broken.last_mut().unwrap() = b'x';
    for (history, expected_reason) in [
        (&complete[..complete.len() - 1], reason::AUDIT_TAIL_PENDING),
        (broken.as_slice(), reason::AUDIT_CHAIN_BROKEN),
    ] {
        fs::write(case.audit_path(), history).unwrap();
        let before = case.bytes();
        assert!(
            matches!(case.backend.append_refusal(&make_refusal()), RefusalOutcome::NotRecorded(error)
                if error.reason() == Some(expected_reason)),
        );
        assert_eq!(case.bytes(), before);
    }
}

#[test]
fn direct_refusal_skips_v2_byte_for_byte_while_the_legacy_transaction_can_record() {
    let case = Case::new();
    let snapshot = || {
        let mut files: Vec<_> = fs::read_dir(&case.backend.profile_dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect();
        files.sort_unstable();
        files
    };
    let before = snapshot();
    let backend: &dyn Backend = &case.backend;
    assert!(matches!(
        backend.append_refusal(&make_refusal()),
        RefusalOutcome::Skipped
    ));
    assert_eq!(snapshot(), before);
    let original = case.bytes();

    let outcome = backend
        .write_v2(V2WriteAttempt::Commit(&mut |_| {
            Ok(V2WriteDecision::Refuse(make_refusal()))
        }))
        .unwrap();
    assert!(
        matches!(outcome, V2WriteOutcome::Refused { error, audit: RefusalOutcome::Recorded }
            if error.reason() == Some(reason::APPROVAL_PENDING)),
    );
    let (state, audit) = case.bytes();
    assert_eq!(state, original.0);
    assert!(audit.starts_with(&original.1));
    assert_eq!(last_entry(&audit)["kind"], "refusal");
    assert_eq!(last_entry(&audit)["revision"], 0);
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn flush_failure_leaves_one_complete_committed_line() {
    let case = Case::new();
    let fault = case.fault("audit_flush");
    let write = |txn: &mut dyn Txn| add_share(txn, "First").map(|_| ());
    assert_committed(change(&fault, write).unwrap_err(), 1, "audit_flush");
    case.check_chain(VerifyStatus::Complete);
    let full = case.bytes();
    assert_eq!(last_entry(&full.1)["revision"], 1);
    assert_eq!(case.backend.repair_audit().unwrap(), AuditRepair::Unchanged);
    assert_eq!(case.bytes(), full);
    change(&case.backend, |txn| add_share(txn, "Second").map(|_| ())).unwrap();
    let after = case.bytes();
    assert!(after.1.starts_with(&full.1));
    assert_eq!(last_entry(&after.1)["seq"], 3);
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn replacement_blocked_by_windows_leaves_pending_audit_and_state_unchanged() {
    let case = Case::new();
    let fault = case.fault("audit_append");
    assert_committed(
        change(&fault, |txn| add_share(txn, "First").map(|_| ())).unwrap_err(),
        1,
        "audit_append",
    );
    let pending = case.bytes();
    let handle = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(case.state_path())
        .unwrap();
    let error =
        uncommitted(change(&case.backend, |txn| add_share(txn, "Second").map(|_| ())).unwrap_err());
    assert_eq!(error.code, ErrorCode::Backend);
    assert!(
        error.message.contains("replace the state file"),
        "{error:?}"
    );
    assert_eq!(case.bytes(), pending);
    drop(handle);
    change(&case.backend, |txn| add_share(txn, "Second").map(|_| ())).unwrap();
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn reanchor_rechecks_the_whole_history_and_preserves_every_prior_byte() {
    let case = Case::new();
    for name in ["First", "Second", "Third"] {
        change(&case.backend, |txn| add_share(txn, name).map(|_| ())).unwrap();
    }
    let complete = case.bytes();
    assert_eq!(
        uncommitted(case.backend.reanchor_audit().unwrap_err()).code,
        ErrorCode::Precondition
    );
    assert_eq!(case.bytes(), complete);

    let mut history = complete.1;
    alter_genesis(&mut history);
    fs::write(case.audit_path(), &history).unwrap();
    case.backend
        .read_locked(&mut |view| {
            assert_eq!(view.audit_tail_status()?, AuditTailStatus::Valid);
            Ok(())
        })
        .unwrap();
    case.check_chain(VerifyStatus::Broken);
    let before = case.bytes();
    assert_eq!(
        uncommitted(case.fault("state_persist").reanchor_audit().unwrap_err()).reason(),
        Some("state_persist")
    );
    assert_eq!(case.bytes(), before);
    let maint = case.fault("audit_append").with_maintenance_request(
        "operator-reanchor",
        Actor::new(ActorKind::Human, "operator", Via::Cli),
    );
    assert_committed(maint.reanchor_audit().unwrap_err(), 3, "audit_append");
    assert_eq!(fs::read(case.audit_path()).unwrap(), history);
    let after_commit = fs::read(case.state_path()).unwrap();
    assert!(matches!(
        case.backend.repair_audit().unwrap(),
        AuditRepair::Repaired { .. }
    ));
    let after = case.bytes();
    assert_eq!(after.0, after_commit);
    assert!(after.1.starts_with(&history));
    let row = last_entry(&after.1);
    assert_eq!(row["kind"], "reanchor");
    assert_eq!(row["revision"], 3);
    assert_eq!(row["seq"], 5);
    assert_eq!(row["request_id"], "operator-reanchor");
    assert_eq!(row["history_bytes"], history.len() as u64);
    assert_eq!(row["history_hash"], sha256_hex(&history));
    assert_eq!(row["break"]["seq"], 2);
    assert_eq!(row["break"]["reason"], "prev_mismatch");
    case.check_chain(VerifyStatus::Complete);
    change(&case.backend, |txn| add_share(txn, "Fourth").map(|_| ())).unwrap();
    assert_eq!(last_entry(&case.bytes().1)["seq"], 6);
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn broken_tail_blocks_commit_and_repair_but_allows_read_and_reanchor() {
    let case = Case::new();
    change(&case.backend, |txn| add_share(txn, "First").map(|_| ())).unwrap();
    let complete = case.bytes();
    let first_line = complete.1.iter().position(|byte| *byte == b'\n').unwrap();
    let mut history = complete.1[..first_line - 1].to_vec();
    history.extend_from_slice(b"corrupt");
    fs::write(case.audit_path(), &history).unwrap();
    let before = case.bytes();
    let write = case.backend.write_v2(V2WriteAttempt::Commit(&mut |_| {
        panic!("broken reached callback")
    }));
    assert_eq!(
        uncommitted(write.unwrap_err()).reason(),
        Some(reason::AUDIT_CHAIN_BROKEN)
    );
    assert_eq!(
        uncommitted(case.backend.repair_audit().unwrap_err()).reason(),
        Some(reason::AUDIT_CHAIN_BROKEN)
    );
    case.backend
        .write_v2(V2WriteAttempt::DryRun(&mut |view| {
            assert_eq!(view.audit_tail_status()?, AuditTailStatus::Broken);
            assert_eq!(view.shares_v2()?[0].name.as_str(), "First");
            Ok(())
        }))
        .unwrap();
    assert_eq!(case.bytes(), before);
    let repaired = case.backend.reanchor_audit().unwrap();
    assert_eq!(repaired.seq, 3);
    let after = case.bytes();
    assert!(after.1.starts_with(&history));
    assert_eq!(after.1[history.len()], b'\n');
    assert_eq!(last_entry(&after.1)["history_hash"], sha256_hex(&history));
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn empty_reanchor_history_keeps_migration_evidence_and_accepts_the_next_commit() {
    let case = Case::uninitialized();
    case.backend.init("home-4bay").unwrap();
    let legacy = b"{\"revision\":1,\"label\":\"old history\"}\n".repeat(100);
    fs::write(case.audit_path(), legacy).unwrap();
    case.backend.migrate().unwrap();
    change(&case.backend, |txn| add_share(txn, "First").map(|_| ())).unwrap();
    let before = entry(&case.bytes().0);
    fs::remove_file(case.audit_path()).unwrap();
    assert_eq!(case.backend.reanchor_audit().unwrap().seq, 3);
    let after = case.bytes();
    let state = entry(&after.0);
    assert_eq!(state["revision"], before["revision"]);
    assert_eq!(state["legacy_audit"], before["legacy_audit"]);
    assert_eq!(last_entry(&after.1)["history_bytes"], 0);
    assert_eq!(last_entry(&after.1)["history_hash"], sha256_hex(&[]));
    assert_eq!(last_entry(&after.1)["prev"], sha256_hex(&[]));
    case.check_chain(VerifyStatus::Complete);
    change(&case.backend, |txn| add_share(txn, "Second").map(|_| ())).unwrap();
    assert_eq!(last_entry(&case.bytes().1)["seq"], 4);
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn repair_leaves_a_torn_refusal_alone_until_a_real_commit() {
    let case = Case::new();
    File::options()
        .append(true)
        .open(case.audit_path())
        .unwrap()
        .write_all(b"{\"kind\":\"ref")
        .unwrap();
    let torn = case.bytes();
    assert_eq!(case.backend.repair_audit().unwrap(), AuditRepair::Unchanged);
    assert_eq!(
        uncommitted(case.backend.reanchor_audit().unwrap_err()).reason(),
        Some(reason::AUDIT_TAIL_PENDING)
    );
    assert_eq!(case.bytes(), torn);
    change(&case.backend, |txn| add_share(txn, "First").map(|_| ())).unwrap();
    let after = case.bytes();
    assert!(after.1.starts_with(&torn.1));
    assert_eq!(after.1[torn.1.len()], b'\n');
    assert_eq!(last_entry(&after.1)["seq"], 3);
    assert_eq!(last_entry(&after.1)["prev"], sha256_hex(b"{\"kind\":\"ref"));
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn reanchor_recovers_an_older_break_even_with_a_torn_refusal() {
    let case = Case::new();
    for name in ["First", "Second", "Third"] {
        change(&case.backend, |txn| add_share(txn, name).map(|_| ())).unwrap();
    }
    let mut history = case.bytes().1;
    alter_genesis(&mut history);
    history.extend_from_slice(b"{\"kind\":\"ref");
    fs::write(case.audit_path(), &history).unwrap();
    case.check_chain(VerifyStatus::Broken);
    assert_eq!(case.backend.repair_audit().unwrap(), AuditRepair::Unchanged);
    assert_eq!(case.backend.reanchor_audit().unwrap().seq, 6);
    let after = case.bytes().1;
    assert!(after.starts_with(&history));
    assert_eq!(after[history.len()], b'\n');
    assert_eq!(last_entry(&after)["history_hash"], sha256_hex(&history));
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn v2_mutators_enforce_builtins_unique_ids_memberships_and_acl_cascades() {
    let case = Case::new();
    let name = |name: &str| Name::new(name).unwrap();
    change(&case.backend, |txn| {
        let share = add_share(txn, "Vault")?;
        assert_eq!(txn.shares()[0].name.as_str(), "Vault");
        assert!(txn.share_acl(share)?.is_empty());
        assert_eq!(
            add_share(txn, "vAuLt").unwrap_err().code,
            ErrorCode::AlreadyExists
        );
        let user = txn.create_user(name("Alice"), None)?;
        let group = txn.create_group(name("team"), None)?;
        assert!(share < user.uid && user.uid < group.uid);
        assert_eq!(
            txn.create_user(name("ALIce"), None).unwrap_err().code,
            ErrorCode::AlreadyExists
        );
        let admin = txn.users()?[0].uid;
        let builtin_group = txn.groups()?[0].uid;
        assert_eq!(
            txn.delete_user(admin).unwrap_err().code,
            ErrorCode::Precondition
        );
        assert_eq!(
            txn.delete_group(builtin_group).unwrap_err().code,
            ErrorCode::Precondition
        );
        assert_eq!(
            txn.set_user_password_metadata(user.uid, 10)?
                .password_changed_at,
            Some(10)
        );
        txn.set_group_member(group.uid, user.uid, true)?;
        txn.set_group_member(group.uid, user.uid, true)?;
        assert_eq!(txn.groups()?.last().unwrap().members, [user.uid]);
        txn.set_share_permission(share, Principal::User(user.uid), Some(AclAccess::Rw))?;
        txn.set_share_permission(share, Principal::Group(group.uid), Some(AclAccess::Deny))?;
        assert_eq!(txn.share_acl(share)?.len(), 2);
        assert_eq!(
            txn.set_share_permission(share, Principal::Group(user.uid), None)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        txn.update_share(share, Some("updated".into()))?;
        assert_eq!(txn.shares()[0].description.as_deref(), Some("updated"));
        Ok(())
    })
    .unwrap();
    change(&case.backend, |txn| {
        let share = txn.shares_v2()?[0].uid;
        let user = txn.users()?.last().unwrap().uid;
        let group = txn.groups()?.last().unwrap().uid;
        assert_eq!(txn.share_acl(share)?.len(), 2);
        txn.delete_user(user)?;
        assert!(txn.groups()?.last().unwrap().members.is_empty());
        assert_eq!(txn.share_acl(share)?[0].principal, Principal::Group(group));
        txn.delete_group(group)?;
        assert!(txn.share_acl(share)?.is_empty());
        let replacement = txn.create_user(name("Alice"), None)?;
        assert!(replacement.uid > group);
        assert!(!replacement.password_set);
        txn.set_share_permission(share, Principal::User(replacement.uid), Some(AclAccess::Ro))?;
        txn.delete_share(share)?;
        let recreated = add_share(txn, "Vault")?;
        assert!(recreated > replacement.uid);
        assert!(txn.share_acl(recreated)?.is_empty());
        assert_eq!(txn.share_acl(share).unwrap_err().code, ErrorCode::NotFound);
        Ok(())
    })
    .unwrap();
    case.backend
        .read_locked(&mut |view| {
            assert!(view.share_acl(view.shares_v2()?[0].uid)?.is_empty());
            assert_eq!(view.users()?.last().unwrap().name.as_str(), "Alice");
            Ok(())
        })
        .unwrap();
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn v1_reads_remain_pure_and_v2_decision_requires_migration() {
    let case = Case::uninitialized();
    case.backend.init("home-4bay").unwrap();
    let before = fs::read(case.state_path()).unwrap();
    case.backend
        .read(&mut |view| {
            assert_eq!(view.schema_version(), 1);
            assert!(view.volume_exists("volume1"));
            Ok(())
        })
        .unwrap();
    let result = case.backend.write_v2(V2WriteAttempt::DryRun(&mut |_| {
        panic!("v1 reached the decision")
    }));
    let error = uncommitted(result.unwrap_err());
    assert_eq!(error.code, ErrorCode::StateVersion);
    assert_eq!(error.details["direction"], "older");
    assert!(matches!(
        case.backend.append_refusal(&make_refusal()),
        RefusalOutcome::Skipped
    ));
    assert_eq!(fs::read(case.state_path()).unwrap(), before);
    assert!(!case.audit_path().exists());
}

#[test]
fn legacy_write_faults_keep_the_first_batch_commit_boundary() {
    let case = Case::uninitialized();
    case.backend.init("home-4bay").unwrap();
    let before = fs::read(case.state_path()).unwrap();
    let write = |backend: &MockBackend| {
        backend.write(WriteAttempt::Commit {
            apply: &mut |txn| {
                txn.create_share(Share {
                    name: Name::new("First").unwrap(),
                    volume: "volume1".into(),
                    description: None,
                })
            },
            audit: &mut |_| Ok(Map::new()),
        })
    };
    assert_eq!(
        uncommitted(write(&case.fault("lock_busy")).unwrap_err()).code,
        ErrorCode::Busy
    );
    assert_eq!(
        uncommitted(write(&case.fault("state_persist")).unwrap_err()).reason(),
        Some("state_persist")
    );
    assert_eq!(fs::read(case.state_path()).unwrap(), before);
    assert!(!case.audit_path().exists());
    assert_committed(
        write(&case.fault("audit_append")).unwrap_err(),
        1,
        "audit_append",
    );
    assert!(!case.audit_path().exists());
    case.backend
        .read(&mut |view| {
            assert_eq!(view.revision(), 1);
            assert_eq!(view.shares()[0].name.as_str(), "First");
            Ok(())
        })
        .unwrap();
}

#[test]
fn key_faults_do_not_publish_new_key_bytes_or_modify_a_read_snapshot() {
    let case = Case::uninitialized();
    let fault = case.fault("key_create");
    assert_committed(fault.init_v2("home-4bay").unwrap_err(), 0, "key_create");
    let profile = &case.backend.profile_dir;
    assert!(!profile.join("token.key").exists());
    assert!(!profile.join("token.key.next").exists());
    let committed = case.bytes();
    assert_eq!(
        uncommitted(fault.rotate_key().unwrap_err()).reason(),
        Some("key_create")
    );
    assert_eq!(case.bytes(), committed);
    assert!(!profile.join("token.key.next").exists());
    assert_eq!(case.backend.rotate_key().unwrap(), 1);
    let recovered = case.bytes();
    let fault = case.fault("key_read");
    assert_eq!(
        fault
            .read_locked(&mut |view| { view.token_key().map(|_| ()) })
            .unwrap_err()
            .reason(),
        Some("key_read")
    );
    assert_eq!(case.bytes(), recovered);
    case.check_chain(VerifyStatus::Complete);
}

#[test]
fn mock_fault_env_is_validated_and_once_is_shared_across_contexts_and_threads() {
    const TEST_MODE: &str = "NASONE_TEST_C202_FAULT_CHILD_MODE";
    if let Ok(mode) = std::env::var(TEST_MODE) {
        if mode == "invalid" {
            assert_eq!(
                MockBackend::new("unused-root", "default").unwrap_err().code,
                ErrorCode::Validation
            );
            return;
        }
        let case = Case::new();
        let left = MockBackend::new(case.directory.path().join("state"), "default").unwrap();
        let right = MockBackend::new(case.directory.path().join("state"), "default").unwrap();
        assert!(left.fault_injection_active() && right.fault_injection_active());
        let start = Barrier::new(2);
        let run = |backend: &MockBackend| {
            start.wait();
            change(backend, |_| Ok(()))
        };
        let results = thread::scope(|scope| {
            let one = scope.spawn(|| run(&left));
            let two = scope.spawn(|| run(&right));
            [one.join().unwrap(), two.join().unwrap()]
        });
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Ok(V2WriteOutcome::Committed(1))))
                .count(),
            1
        );
        let error = results.into_iter().find_map(Result::err).unwrap();
        assert_eq!(uncommitted(error).code, ErrorCode::Busy);
        assert!(
            MockBackend::new(case.directory.path().join("state"), "default")
                .unwrap()
                .fault_injection_active()
        );
        return;
    }
    for value in [
        "",
        " audit_append",
        "audit_append:once:once",
        "KEY_READ",
        "unknown",
    ] {
        assert_eq!(
            Faults::parse(Some(OsStr::new(value))).unwrap_err().code,
            ErrorCode::Validation
        );
    }
    let test = "transaction_tests::mock_fault_env_is_validated_and_once_is_shared_across_contexts_and_threads";
    for (mode, fault) in [("invalid", "unknown"), ("once", "lock_busy:once")] {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env(TEST_MODE, mode)
            .env("NASONE_MOCK_FAULT", fault)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
    }
}
