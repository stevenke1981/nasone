use std::fs::{self, File};
use std::os::windows::fs::OpenOptionsExt;
use std::sync::Barrier;
use std::thread;

use nasone_core::backend::{ApprovalRecord, ConsumedNonce, Txn};
use nasone_core::canon::sha256_hex;
use nasone_core::domain::{Name, Share};
use nasone_core::error::ErrorCode;
use nasone_core::token::{TokenPayload, issue, verify};
use serde_json::json;
use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

use super::*;
use crate::files::{read_token_key, test_support::Fixture};
use crate::state::LoadError;
use crate::state::{State, v2::RevisionRange};

const PARTIAL_LEGACY: &[u8] =
    "{\"revision\":1,\"name\":\"舊檔\"}\n{\"revision\":3,\"name\":\"原紀錄\"}".as_bytes();

fn v1_fixture(profile: &Path, audit: Option<&[u8]>) {
    let mut state = State::seed("home-4bay").unwrap();
    state.revision = 4;
    for name in ["Media", "Public"] {
        state
            .create_share(Share {
                name: Name::new(name).unwrap(),
                volume: "volume1".into(),
                description: Some("保留原內容".into()),
            })
            .unwrap();
    }
    persist_state(&profile.join(STATE_FILE), &state, Faults::default()).unwrap();
    drop(open_lock(&profile.join(LOCK_FILE), true).unwrap().unwrap());
    if let Some(audit) = audit {
        fs::write(profile.join(AUDIT_FILE), audit).unwrap();
    }
}

fn load_v2(profile: &Path) -> StateV2 {
    let loaded = ProfileState::load(&profile.join(STATE_FILE))
        .map_err(LoadError::into_error)
        .unwrap();
    let ProfileState::V2(state) = loaded else {
        panic!("fixture should be v2");
    };
    *state
}

#[test]
fn real_ntfs_migration_preserves_v1_shares_and_missing_empty_or_unterminated_legacy_audit() {
    for (case, legacy) in [
        ("missing", None),
        ("empty", Some(&[][..])),
        ("no-lf", Some(PARTIAL_LEGACY)),
    ] {
        let fixture = Fixture::new(case);
        let profile = fixture.path();
        v1_fixture(profile, legacy);

        assert_eq!(
            migrate_v2(profile, Map::new(), Faults::default()).unwrap(),
            4
        );
        let state = load_v2(profile);
        assert_eq!(
            state
                .shares
                .iter()
                .map(|share| (share.uid, share.name.as_str()))
                .collect::<Vec<_>>(),
            [(4, "Media"), (5, "Public")]
        );
        assert!(
            state
                .shares
                .iter()
                .all(|share| share.description.as_deref() == Some("保留原內容"))
        );
        assert_eq!(state.next_uid, 6);
        assert!(state.permissions.is_empty());
        let bytes = fs::read(profile.join(AUDIT_FILE)).unwrap();
        let old = legacy.unwrap_or_default();
        assert_eq!(&bytes[..old.len()], old);
        assert_eq!(state.audit_head.offset, old.len() as u64);
        let anchor = state.audit_anchor();
        assert_eq!(
            audit::classify_tail(&bytes, &anchor).status,
            TailStatus::Valid
        );
        let metadata = state.legacy_audit.unwrap();
        assert_eq!(metadata.bytes, old.len() as u64);
        assert_eq!(metadata.hash, sha256_hex(old));
        if old.is_empty() {
            assert_eq!(metadata.lines, 0);
            assert!(!metadata.missing_lf);
            assert_eq!(
                metadata.missing_revisions,
                [RevisionRange { from: 1, to: 4 }]
            );
        } else {
            assert_eq!(metadata.lines, 2);
            assert!(metadata.missing_lf);
            assert_eq!(anchor.unconfirmed.first(), Some(&b'\n'));
            assert_eq!(
                metadata.missing_revisions,
                [
                    RevisionRange { from: 2, to: 2 },
                    RevisionRange { from: 4, to: 4 }
                ]
            );
        }
        assert_eq!(
            read_token_key(profile, 1, Faults::default())
                .unwrap()
                .generation(),
            1
        );
        let before = fs::read(profile.join(STATE_FILE)).unwrap();
        assert_eq!(
            migrate_v2(profile, Map::new(), Faults::default()).unwrap(),
            4
        );
        assert_eq!(fs::read(profile.join(STATE_FILE)).unwrap(), before);
        assert_eq!(fs::read(profile.join(AUDIT_FILE)).unwrap(), bytes);
    }
}

#[test]
fn real_ntfs_migrate_rerun_restores_only_committed_bytes_and_leaves_key_creation_to_rotate() {
    let fixture = Fixture::new("migration-repair");
    let profile = fixture.path();
    v1_fixture(profile, Some(PARTIAL_LEGACY));
    let mut fields = Map::new();
    fields.insert("note".into(), "紀錄".into());
    migrate_v2(profile, fields, Faults::default()).unwrap();
    let state_bytes = fs::read(profile.join(STATE_FILE)).unwrap();
    let audit_bytes = fs::read(profile.join(AUDIT_FILE)).unwrap();
    let note_offset = audit_bytes
        .windows("紀錄".len())
        .rposition(|bytes| bytes == "紀錄".as_bytes())
        .unwrap();
    fs::write(profile.join(AUDIT_FILE), &audit_bytes[..note_offset + 1]).unwrap();
    fs::remove_file(profile.join(key::KEY_FILE)).unwrap();

    assert!(matches!(
        migrate_v2(profile, Map::new(), Faults::default()),
        Err(WriteError::Uncommitted(error)) if error.reason() == Some(reason::KEY_MISSING)
    ));
    assert_eq!(fs::read(profile.join(STATE_FILE)).unwrap(), state_bytes);
    assert_eq!(fs::read(profile.join(AUDIT_FILE)).unwrap(), audit_bytes);
    assert!(!profile.join(key::KEY_FILE).exists());
    assert!(!profile.join(key::NEXT_KEY_FILE).exists());
    assert!(
        matches!(init_v2(profile, "empty", Map::new(), Faults::default()), Err(WriteError::Uncommitted(error))
        if error.code == ErrorCode::AlreadyExists)
    );
    assert!(!profile.join(key::KEY_FILE).exists());
    assert_eq!(
        rotate_key(profile, Map::new(), Faults::default()).unwrap(),
        5
    );
    assert_eq!(
        read_token_key(profile, 2, Faults::default())
            .unwrap()
            .generation(),
        2
    );
}

#[test]
fn real_ntfs_two_migrations_serialize_on_the_existing_lock() {
    let fixture = Fixture::new("dual-migration");
    let profile = fixture.path();
    v1_fixture(profile, Some(PARTIAL_LEGACY));
    let start = Barrier::new(2);
    thread::scope(|threads| {
        let other = threads.spawn(|| {
            start.wait();
            migrate_v2(profile, Map::new(), Faults::default()).unwrap()
        });
        start.wait();
        assert_eq!(
            migrate_v2(profile, Map::new(), Faults::default()).unwrap(),
            4
        );
        assert_eq!(other.join().unwrap(), 4);
    });
    let state = load_v2(profile);
    let bytes = fs::read(profile.join(AUDIT_FILE)).unwrap();
    assert_eq!(
        &bytes[PARTIAL_LEGACY.len()..],
        state.audit_head.unconfirmed.as_bytes()
    );
    assert_eq!(state.audit_head.seq, 1);
}

#[test]
fn real_ntfs_rotation_resumes_a_committed_generation_after_rename_sharing_violation() {
    let fixture = Fixture::new("resume-rekey");
    let profile = fixture.path();
    init_v2(profile, "home-4bay", Map::new(), Faults::default()).unwrap();
    let old_key = read_token_key(profile, 1, Faults::default()).unwrap();
    let payload: TokenPayload = serde_json::from_value(json!({
        "kg": 1, "nonce": "11".repeat(16), "cap": "share.delete",
        "input_mac": "22".repeat(32), "caller": {"via": "cli", "os_user": "fixture"},
        "profile": "default", "policy": "33".repeat(32), "fp": "44".repeat(32),
        "iat": 9, "exp": 20,
        "summary": {"affected": [], "removes": [], "data_loss": "certain"}
    }))
    .unwrap();
    let token = issue(&old_key, &payload).unwrap();
    let mut prior = load_v2(profile);
    prior.time_floor = 10;
    prior.approvals.push(ApprovalRecord {
        token_digest: sha256_hex(token.as_bytes()),
        nonce: payload.nonce.clone(),
        kg: 1,
        approved_by: "fixture".into(),
        approved_at: 9,
        exp: 20,
    });
    prior.consumed_nonces.push(ConsumedNonce {
        nonce: "22".repeat(16),
        exp: 20,
    });
    persist_state(&profile.join(STATE_FILE), &prior, Faults::default()).unwrap();

    let handle = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(profile.join(key::KEY_FILE))
        .unwrap();
    assert!(matches!(
        rotate_key(profile, Map::new(), Faults::default()),
        Err(WriteError::Committed { revision: 1, source }) if source.reason() == Some(reason::KEY_UNPROTECTED)
    ));
    let committed = load_v2(profile);
    assert_eq!(committed.key_generation, 2);
    assert!(committed.approvals.is_empty());
    assert!(committed.consumed_nonces.is_empty());
    assert!(profile.join(key::NEXT_KEY_FILE).is_file());
    drop(handle);
    assert_eq!(
        read_token_key(profile, 2, Faults::default())
            .unwrap_err()
            .reason(),
        Some(reason::KEY_GENERATION_MISMATCH)
    );

    let state_bytes = fs::read(profile.join(STATE_FILE)).unwrap();
    let audit_path = profile.join(AUDIT_FILE);
    let audit_bytes = fs::read(&audit_path).unwrap();
    let offset = usize::try_from(committed.audit_head.offset).unwrap();

    let mut broken = audit_bytes.clone();
    broken[offset] = b'!';
    fs::write(&audit_path, &broken).unwrap();
    assert!(matches!(
        rotate_key(profile, Map::new(), Faults::default()),
        Err(WriteError::Committed { revision: 1, source }) if source.reason() == Some(reason::AUDIT_CHAIN_BROKEN)
    ));
    assert_eq!(fs::read(&audit_path).unwrap(), broken);
    assert_eq!(fs::read(profile.join(STATE_FILE)).unwrap(), state_bytes);
    assert!(profile.join(key::NEXT_KEY_FILE).is_file());

    let partial = &audit_bytes[..offset + 1];
    fs::write(&audit_path, partial).unwrap();
    assert!(matches!(
        rotate_key(profile, Map::new(), Faults::default()),
        Err(WriteError::Committed { revision: 1, source }) if source.reason() == Some(reason::AUDIT_TAIL_PENDING)
    ));
    assert_eq!(fs::read(&audit_path).unwrap(), partial);
    assert_eq!(fs::read(profile.join(STATE_FILE)).unwrap(), state_bytes);
    assert!(profile.join(key::NEXT_KEY_FILE).is_file());

    let lock = lock_existing(profile, LockMode::Exclusive, Faults::default()).unwrap();
    let missing = audit::repair_bytes(partial, &committed.audit_anchor()).unwrap();
    append_audit_bytes(&audit_path, &missing, false, Faults::default()).unwrap();
    drop(lock);
    assert_eq!(
        rotate_key(profile, Map::new(), Faults::default()).unwrap(),
        1
    );
    assert_eq!(fs::read(profile.join(STATE_FILE)).unwrap(), state_bytes);
    assert_eq!(fs::read(profile.join(AUDIT_FILE)).unwrap(), audit_bytes);
    assert!(!profile.join(key::NEXT_KEY_FILE).exists());
    let active = read_token_key(profile, 2, Faults::default()).unwrap();
    assert_eq!(
        verify(&active, &token).unwrap_err().reason(),
        Some(reason::SIGNATURE)
    );
}

#[test]
fn real_ntfs_migration_replacement_failure_keeps_v1_bytes_and_no_key() {
    let fixture = Fixture::new("precommit");
    let profile = fixture.path();
    v1_fixture(profile, Some(PARTIAL_LEGACY));
    let state_path = profile.join(STATE_FILE);
    let original = fs::read(&state_path).unwrap();
    let guard = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&state_path)
        .unwrap();
    assert!(matches!(
        migrate_v2(profile, Map::new(), Faults::default()),
        Err(WriteError::Uncommitted(_))
    ));
    drop(guard);
    assert_eq!(fs::read(state_path).unwrap(), original);
    assert_eq!(fs::read(profile.join(AUDIT_FILE)).unwrap(), PARTIAL_LEGACY);
    assert!(!profile.join(key::KEY_FILE).exists());
    assert!(!profile.join(key::NEXT_KEY_FILE).exists());
    assert_eq!(
        migrate_v2(profile, Map::new(), Faults::default()).unwrap(),
        4
    );
}

#[test]
fn real_ntfs_migration_audit_sharing_failure_is_partial_and_rerun_only_repairs_audit() {
    let fixture = Fixture::new("audit-sharing");
    let profile = fixture.path();
    v1_fixture(profile, Some(PARTIAL_LEGACY));
    let audit_path = profile.join(AUDIT_FILE);
    let guard = File::options()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&audit_path)
        .unwrap();
    assert!(matches!(
        migrate_v2(profile, Map::new(), Faults::default()),
        Err(WriteError::Committed { revision: 4, source }) if !source.retryable
    ));
    assert_eq!(load_v2(profile).revision, 4);
    assert_eq!(fs::read(&audit_path).unwrap(), PARTIAL_LEGACY);
    let key = read_token_key(profile, 1, Faults::default()).unwrap();
    drop(guard);

    let state = fs::read(profile.join(STATE_FILE)).unwrap();
    assert_eq!(
        migrate_v2(profile, Map::new(), Faults::default()).unwrap(),
        4
    );
    assert_eq!(fs::read(profile.join(STATE_FILE)).unwrap(), state);
    assert_eq!(read_token_key(profile, 1, Faults::default()).unwrap(), key);
    let repaired = fs::read(audit_path).unwrap();
    assert_eq!(&repaired[..PARTIAL_LEGACY.len()], PARTIAL_LEGACY);
    assert_eq!(
        audit::classify_tail(&repaired, &load_v2(profile).audit_anchor()).status,
        TailStatus::Valid
    );
}
