use std::fs;

use serde_json::json;

use super::*;
use crate::files::{persist_state, test_support::Fixture};
use crate::state::ProfileState;

#[test]
fn native_v2_seed_reserves_exact_built_in_identities() {
    let fixture = Fixture::new("seed");
    let path = fixture.path().join("state.json");
    let home = StateV2::seed("home-4bay", Map::new()).unwrap();
    persist_state(&path, &home, Default::default()).unwrap();
    let loaded = ProfileState::load(&path)
        .map_err(LoadError::into_error)
        .unwrap();
    assert_eq!(loaded.revision(), 0);
    let ProfileState::V2(mut home) = loaded else {
        panic!("expected v2");
    };
    assert!(home.principal_is_builtin(Principal::User(ADMIN_UID)));
    assert!(home.principal_is_builtin(Principal::Group(ADMINISTRATORS_UID)));
    assert!(home.principal_is_builtin(Principal::Group(USERS_UID)));
    assert_eq!(home.users[0].name.as_str(), "admin");
    assert!(!home.users[0].password_set);
    assert_eq!(home.users[0].password_changed_at, None);
    assert_eq!(home.allocate_uid().unwrap(), FIRST_ORDINARY_UID);

    let mut empty = StateV2::seed("empty", Map::new()).unwrap();
    let uid = empty.allocate_uid().unwrap();
    empty.users.push(User {
        uid,
        name: Name::new("admin").unwrap(),
        description: None,
        password_set: false,
        password_changed_at: None,
    });
    assert!(!empty.principal_is_builtin(Principal::User(uid)));
    assert!(!empty.principal_is_builtin(Principal::User(ADMIN_UID)));
    empty
        .validate(&path)
        .map_err(LoadError::into_error)
        .unwrap();
}

#[test]
fn v2_load_checks_resource_and_reference_invariants() {
    let fixture = Fixture::new("strict-load");
    let path = fixture.path().join("state.json");
    let mut state = StateV2::seed("home-4bay", Map::new()).unwrap();
    let share_uid = state.allocate_uid().unwrap();
    state.shares.push(ShareV2 {
        uid: share_uid,
        name: Name::new("Shared").unwrap(),
        volume: "volume1".into(),
        description: None,
    });
    state.permissions.push(ShareAcl {
        share_uid,
        entries: vec![AclEntry {
            principal: Principal::User(ADMIN_UID),
            access: nasone_core::domain::AclAccess::Ro,
        }],
    });
    let baseline = serde_json::to_value(state).unwrap();
    fs::write(&path, serde_json::to_vec(&baseline).unwrap()).unwrap();
    assert!(matches!(ProfileState::load(&path), Ok(ProfileState::V2(_))));

    for (pointer, value) in [
        ("/next_uid", json!(share_uid)),
        ("/shares/0/uid", json!(ADMIN_UID)),
        ("/shares/0/volume", json!("missing")),
        ("/groups/0/members", json!([ADMIN_UID, ADMIN_UID])),
        ("/users/0/name", json!("other")),
        ("/users/0/password_set", json!(true)),
        ("/permissions/0/share_uid", json!(900)),
        ("/permissions/0/entries/0/principal/uid", json!(900)),
        ("/permissions/0/entries/0/access", json!("none")),
        ("/audit_head/hash", json!("bad")),
        ("/revision", json!(MAX_CANONICAL_COUNTER + 1)),
    ] {
        let mut invalid = baseline.clone();
        *invalid.pointer_mut(pointer).unwrap() = value;
        fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
        assert!(
            matches!(ProfileState::load(&path), Err(LoadError::Corrupt(_))),
            "{pointer}"
        );
    }
    let mut invalid = baseline;
    invalid["password"] = json!("not-valid-state");
    fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
    assert!(matches!(
        ProfileState::load(&path),
        Err(LoadError::Corrupt(_))
    ));
}

#[test]
fn migration_reports_a_large_gap_in_one_range_and_stops_at_the_uid_ceiling() {
    let mut legacy = State::seed("empty").unwrap();
    legacy.revision = MAX_CANONICAL_COUNTER;
    let mut state = StateV2::from_v1(legacy, &[], Map::new()).unwrap();
    assert_eq!(
        state.legacy_audit.as_ref().unwrap().missing_revisions,
        [RevisionRange {
            from: 1,
            to: MAX_CANONICAL_COUNTER
        }]
    );
    state.next_uid = MAX_CANONICAL_COUNTER;
    assert_eq!(state.allocate_uid().unwrap(), MAX_CANONICAL_COUNTER);
    assert_eq!(state.next_uid, MAX_CANONICAL_COUNTER + 1);
    assert!(state.allocate_uid().is_err());
    assert_eq!(state.next_uid, MAX_CANONICAL_COUNTER + 1);
}
