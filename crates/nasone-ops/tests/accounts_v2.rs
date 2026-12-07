#[path = "../src/accounts.rs"]
mod accounts;

use std::collections::BTreeMap;

use nasone_core::backend::{
    Backend, BackendInfo, Txn, View, WriteAttempt, WriteError, WriteOutcome, v1_migration_required,
};
use nasone_core::domain::{
    AclAccess, AclEntry, Group, Name, Principal, Revision, Share, ShareV2, StateProbe, Uid, User,
};
use nasone_core::envelope::Plan;
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{Actor, ActorKind, Ctx, FixedClock, Via};
use nasone_core::policy::Profile;
use nasone_core::registry::{ErasedRead, ErasedWrite, Handler, Registry, Risk};
use serde_json::{Value, json};

struct UnusedBackend;

impl Backend for UnusedBackend {
    fn info(&self) -> BackendInfo {
        panic!("handlers use only the supplied view and transaction")
    }
    fn probe(&self) -> StateProbe {
        panic!("handlers use only the supplied view and transaction")
    }
    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("handlers must not initialize")
    }
    fn read(&self, _: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        panic!("handlers must not take the backend lock")
    }
    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("handlers must not take the backend lock")
    }
}

struct Fixture {
    registry: Registry,
    profile: Profile,
    clock: FixedClock,
}

impl Fixture {
    fn new() -> Self {
        let mut registry = Registry::new();
        accounts::register(&mut registry).expect("account capability registration");
        Self {
            registry,
            profile: Profile::builtin_default(),
            clock: FixedClock::from_unix_ms(1_234_567),
        }
    }

    fn context(&self) -> Ctx<'_> {
        Ctx {
            backend: &UnusedBackend,
            profile: &self.profile,
            actor: Actor::new(ActorKind::Human, "test", Via::Cli),
            request_id: "request".into(),
            clock: &self.clock,
        }
    }

    fn writer(&self, id: &str) -> &dyn ErasedWrite {
        let Some(Handler::Write(write)) = self.registry.get(id).unwrap().handler() else {
            panic!("expected write handler")
        };
        write.as_ref()
    }

    fn reader(&self, id: &str) -> &dyn ErasedRead {
        let Some(Handler::Read(read)) = self.registry.get(id).unwrap().handler() else {
            panic!("expected read handler")
        };
        read.as_ref()
    }

    fn read(&self, id: &str, state: &dyn View, input: Value) -> Result<Value, NasError> {
        self.reader(id).read(&self.context(), state, &input)
    }

    fn plan(&self, id: &str, state: &dyn View, input: &Value) -> Result<Plan, NasError> {
        self.writer(id).plan(&self.context(), state, input)
    }

    fn apply(&self, id: &str, state: &mut dyn Txn, input: &Value) -> Result<Value, NasError> {
        self.writer(id).apply(&self.context(), state, input)
    }
}

#[derive(Clone)]
struct State {
    revision: Revision,
    next_uid: Uid,
    users: Vec<User>,
    groups: Vec<Group>,
    shares: Vec<ShareV2>,
    acls: BTreeMap<Uid, Vec<AclEntry>>,
}

impl State {
    fn new() -> Self {
        Self {
            revision: 5,
            next_uid: 100,
            users: vec![user(9, "Admin"), user(3, "Alice"), user(1, "Bob")],
            groups: vec![
                group(8, "Users", &[3]),
                group(7, "Editors", &[3, 1]),
                group(4, "Administrators", &[9]),
            ],
            shares: vec![share(22, "Shared"), share(20, "Media")],
            acls: BTreeMap::from([
                (
                    20,
                    vec![
                        acl(Principal::Group(7), AclAccess::Deny),
                        acl(Principal::User(3), AclAccess::Rw),
                    ],
                ),
                (
                    22,
                    vec![
                        acl(Principal::User(3), AclAccess::Ro),
                        acl(Principal::Group(7), AclAccess::Ro),
                    ],
                ),
            ]),
        }
    }

    fn allocate(&mut self) -> Uid {
        let uid = self.next_uid;
        self.next_uid += 1;
        uid
    }

    fn remove_permissions(&mut self, principal: Principal) {
        for entries in self.acls.values_mut() {
            entries.retain(|entry| entry.principal != principal);
        }
    }
}

struct Legacy;

impl View for Legacy {
    fn revision(&self) -> Revision {
        0
    }
    fn shares(&self) -> &[Share] {
        &[]
    }
    fn volume_exists(&self, _: &str) -> bool {
        false
    }
}

impl Txn for Legacy {
    fn create_share(&mut self, _: Share) -> Result<(), NasError> {
        unreachable!()
    }
}

impl View for State {
    fn revision(&self) -> Revision {
        self.revision
    }
    fn shares(&self) -> &[Share] {
        &[]
    }
    fn volume_exists(&self, _: &str) -> bool {
        true
    }
    fn schema_version(&self) -> u32 {
        2
    }
    fn users(&self) -> Result<&[User], NasError> {
        Ok(&self.users)
    }
    fn groups(&self) -> Result<&[Group], NasError> {
        Ok(&self.groups)
    }
    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.shares)
    }
    fn principal_is_builtin(&self, principal: Principal) -> bool {
        matches!(principal, Principal::User(9) | Principal::Group(4 | 8))
    }

    fn share_acl(&self, share: Uid) -> Result<&[AclEntry], NasError> {
        Ok(self.acls.get(&share).map_or(&[], Vec::as_slice))
    }
}

impl Txn for State {
    fn create_share(&mut self, _: Share) -> Result<(), NasError> {
        unreachable!()
    }

    fn create_user(&mut self, name: Name, description: Option<String>) -> Result<User, NasError> {
        let user = User {
            uid: self.allocate(),
            name,
            description,
            password_set: false,
            password_changed_at: None,
        };
        self.users.push(user.clone());
        Ok(user)
    }

    fn create_group(&mut self, name: Name, description: Option<String>) -> Result<Group, NasError> {
        let group = Group {
            uid: self.allocate(),
            name,
            description,
            members: Vec::new(),
        };
        self.groups.push(group.clone());
        Ok(group)
    }

    fn delete_user(&mut self, uid: Uid) -> Result<(), NasError> {
        if self.principal_is_builtin(Principal::User(uid)) {
            return Err(NasError::precondition("Built-in user."));
        }
        self.users.retain(|user| user.uid != uid);
        for group in &mut self.groups {
            group.members.retain(|member| *member != uid);
        }
        self.remove_permissions(Principal::User(uid));
        Ok(())
    }

    fn delete_group(&mut self, uid: Uid) -> Result<(), NasError> {
        if self.principal_is_builtin(Principal::Group(uid)) {
            return Err(NasError::precondition("Built-in group."));
        }
        self.groups.retain(|group| group.uid != uid);
        self.remove_permissions(Principal::Group(uid));
        Ok(())
    }

    fn set_user_password_metadata(&mut self, uid: Uid, changed_at: u64) -> Result<User, NasError> {
        let user = self.users.iter_mut().find(|user| user.uid == uid).unwrap();
        user.password_set = true;
        user.password_changed_at = Some(changed_at);
        Ok(user.clone())
    }

    fn set_group_member(&mut self, group: Uid, user: Uid, present: bool) -> Result<(), NasError> {
        let group = self
            .groups
            .iter_mut()
            .find(|entry| entry.uid == group)
            .unwrap();
        if present {
            if !group.members.contains(&user) {
                group.members.push(user);
            }
        } else {
            group.members.retain(|member| *member != user);
        }
        Ok(())
    }
}

fn name(value: &str) -> Name {
    Name::new(value).unwrap()
}
fn user(uid: Uid, value: &str) -> User {
    User {
        uid,
        name: name(value),
        description: None,
        password_set: false,
        password_changed_at: None,
    }
}
fn group(uid: Uid, value: &str, members: &[Uid]) -> Group {
    Group {
        uid,
        name: name(value),
        description: None,
        members: members.to_vec(),
    }
}
fn share(uid: Uid, value: &str) -> ShareV2 {
    ShareV2 {
        uid,
        name: name(value),
        volume: "volume1".into(),
        description: None,
    }
}
fn acl(principal: Principal, access: AclAccess) -> AclEntry {
    AclEntry { principal, access }
}

#[test]
fn registers_all_ids_with_risk_and_secret_contract() {
    let f = Fixture::new();
    let expected = [
        ("group.create", Risk::Write, false),
        ("group.delete", Risk::Admin, false),
        ("group.get", Risk::Read, true),
        ("group.list", Risk::Read, true),
        ("group.member.add", Risk::Admin, true),
        ("group.member.remove", Risk::Admin, true),
        ("user.create", Risk::Write, false),
        ("user.delete", Risk::Destructive, false),
        ("user.get", Risk::Read, true),
        ("user.list", Risk::Read, true),
        ("user.password.set", Risk::Admin, false),
    ];
    assert_eq!(
        f.registry
            .iter()
            .map(|cap| (cap.id(), cap.spec().risk, cap.spec().idempotent))
            .collect::<Vec<_>>(),
        expected
    );
    let cap = f.registry.get("user.password.set").unwrap();
    assert_eq!(cap.spec().positional, ["name"]);
    let secret = cap
        .fields()
        .iter()
        .find(|field| field.name == "password")
        .unwrap();
    assert!(secret.secret);
    assert_eq!(secret.flags(), ["--password-stdin", "--password-file"]);
    assert!(
        cap.spec()
            .examples
            .iter()
            .all(|example| !example.args.contains("\"password\""))
    );
    assert!(
        f.registry
            .prepare_input("group.create", json!({"name":"Team","uid":22}))
            .is_err()
    );
    assert!(
        f.registry
            .prepare_input("user.create", json!({"name":"../tmp"}))
            .is_err()
    );
}

#[test]
fn sorts_queries_and_creates_empty_resources_using_transaction_uids() {
    let f = Fixture::new();
    let mut state = State::new();
    let users = f.read("user.list", &state, json!({})).unwrap();
    assert_eq!(
        users["users"]
            .as_array()
            .unwrap()
            .iter()
            .map(|user| user["uid"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [1, 3, 9]
    );
    let groups = f.read("group.list", &state, json!({})).unwrap();
    assert_eq!(
        groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|group| group["uid"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        [4, 7, 8]
    );
    assert_eq!(
        f.read("group.get", &state, json!({"name":"eDiToRs"}))
            .unwrap()["members"],
        json!([1, 3])
    );
    assert_eq!(
        f.read("user.get", &state, json!({"name":"ALICE"})).unwrap()["name"],
        "Alice"
    );

    for (id, input) in [
        ("user.create", json!({"name":"ALICE"})),
        ("group.create", json!({"name":"EDITORS"})),
    ] {
        assert_eq!(
            f.plan(id, &state, &input).unwrap_err().code,
            ErrorCode::AlreadyExists
        );
    }
    let new_user = json!({"name":"Casey","description":"Editor"});
    let new_group = json!({"name":"Writers"});
    for (id, input) in [("user.create", &new_user), ("group.create", &new_group)] {
        assert_eq!(f.plan(id, &state, input).unwrap().steps[0].action, "create");
    }
    let created_user = f.apply("user.create", &mut state, &new_user).unwrap();
    assert_eq!(
        created_user,
        json!({"name":"Casey","description":"Editor","uid":100,"password_set":false,"password_changed_at":null})
    );
    let created_group = f.apply("group.create", &mut state, &new_group).unwrap();
    assert_eq!(
        created_group,
        json!({"name":"Writers","description":null,"uid":101,"members":[]})
    );
    assert!(
        state
            .groups
            .iter()
            .all(|group| !group.members.contains(&100))
    );
    assert!(
        state
            .acls
            .values()
            .flatten()
            .all(|entry| entry.principal != Principal::User(100)
                && entry.principal != Principal::Group(101))
    );
}

#[test]
fn deletion_summarizes_cascades_and_uses_uid_based_transactions() {
    let f = Fixture::new();
    let mut state = State::new();
    let alice = json!({"name":"ALICE"});
    let editors = json!({"name":"EDITORS"});
    let plan = f.plan("user.delete", &state, &alice).unwrap();
    assert_eq!(
        plan.steps
            .iter()
            .map(|step| (step.action.as_str(), step.target.id.as_str()))
            .collect::<Vec<_>>(),
        [
            ("delete", "Alice"),
            ("remove", "Editors/Alice"),
            ("remove", "Users/Alice"),
            ("remove", "Media/user/Alice"),
            ("remove", "Shared/user/Alice")
        ]
    );
    assert_eq!(plan.affected.len(), 5);
    assert_eq!(
        f.apply("user.delete", &mut state, &alice).unwrap(),
        json!({"uid":3,"name":"Alice"})
    );
    assert!(state.groups.iter().all(|group| !group.members.contains(&3)));
    assert!(
        state
            .acls
            .values()
            .flatten()
            .all(|entry| entry.principal != Principal::User(3))
    );
    let rebuilt = f.apply("user.create", &mut state, &alice).unwrap();
    assert_eq!(rebuilt["uid"], 100);
    assert!(
        state
            .groups
            .iter()
            .all(|group| !group.members.contains(&100))
    );
    assert!(
        state
            .acls
            .values()
            .flatten()
            .all(|entry| entry.principal != Principal::User(100))
    );

    let plan = f.plan("group.delete", &state, &editors).unwrap();
    assert!(plan.steps[0].description.contains("can grant access"));
    assert_eq!(
        plan.steps
            .iter()
            .map(|step| (step.action.as_str(), step.target.id.as_str()))
            .collect::<Vec<_>>(),
        [
            ("delete", "Editors"),
            ("remove", "Editors/Bob"),
            ("remove", "Media/group/Editors"),
            ("remove", "Shared/group/Editors")
        ]
    );
    assert!(plan.steps[2].description.contains("deny"));
    assert_eq!(
        f.apply("group.delete", &mut state, &editors).unwrap(),
        json!({"uid":7,"name":"Editors"})
    );
    assert!(
        state
            .acls
            .values()
            .flatten()
            .all(|entry| entry.principal != Principal::Group(7))
    );
    assert_eq!(state.users.len(), 3);

    for (id, target) in [
        ("user.delete", "admin"),
        ("group.delete", "ADMINISTRATORS"),
        ("group.delete", "users"),
    ] {
        let input = json!({"name":target});
        assert_eq!(
            f.plan(id, &state, &input).unwrap_err().code,
            ErrorCode::Precondition
        );
        assert_eq!(
            f.apply(id, &mut state, &input).unwrap_err().code,
            ErrorCode::Precondition
        );
    }
}

#[test]
fn seeded_names_can_be_deleted_when_the_uid_is_not_built_in() {
    let f = Fixture::new();
    let mut state = State::new();
    state.users[0].uid = 90;
    state.groups[2].members = vec![90];
    state.groups[0].uid = 80;
    for (id, target, uid) in [("user.delete", "admin", 90), ("group.delete", "users", 80)] {
        let input = json!({"name":target});
        assert!(f.plan(id, &state, &input).is_ok());
        assert_eq!(f.apply(id, &mut state, &input).unwrap()["uid"], uid);
    }
}

#[test]
fn membership_plan_is_unchanged_if_the_request_is_already_satisfied() {
    let f = Fixture::new();
    let mut state = State::new();
    let input = json!({"group":"EDITORS","user":"alice"});
    for (id, present) in [("group.member.remove", false), ("group.member.add", true)] {
        let changing = f.plan(id, &state, &input).unwrap();
        assert_eq!(changing.steps.len(), 1);
        let expected = json!({"group_uid":7,"user_uid":3,"present":present});
        assert_eq!(f.apply(id, &mut state, &input).unwrap(), expected);
        let noop = f.plan(id, &state, &input).unwrap();
        assert!(noop.steps.is_empty() && noop.affected.is_empty());
        assert_ne!(noop.fingerprint, changing.fingerprint);
        assert_eq!(f.apply(id, &mut state, &input).unwrap(), expected);
        assert_eq!(
            state.groups[1]
                .members
                .iter()
                .filter(|uid| **uid == 3)
                .count(),
            usize::from(present)
        );
    }
}

#[test]
fn password_input_is_validated_and_only_metadata_reaches_plan_and_transaction() {
    let f = Fixture::new();
    let mut state = State::new();
    let id = "user.password.set";
    let marker = "DO-NOT-ECHO";
    let input = json!({"name":"Alice","password":marker});
    let plan = f.plan(id, &state, &input).unwrap();
    let alternative = json!({"name":"Alice","password":"another-value"});
    assert_eq!(f.plan(id, &state, &alternative).unwrap(), plan);
    assert!(!serde_json::to_string(&plan).unwrap().contains(marker));
    let output = f.apply(id, &mut state, &input).unwrap();
    assert_eq!(
        output,
        json!({"uid":3,"name":"Alice","description":null,"password_set":true,"password_changed_at":1234})
    );
    assert!(!output.to_string().contains(marker));
    for invalid in [
        json!({"name":"Alice","password":[marker]}),
        json!({"name":"Alice","password":format!("{marker}\r\n{marker}")}),
        json!({"name":"Alice","password":format!("{marker}\0")}),
        json!({"name":"Alice","password":marker.repeat(50)}),
        json!({"name":"Alice","password":""}),
        json!({"name":"Alice","password":marker, (marker):true}),
    ] {
        let err = f.registry.prepare_input(id, invalid.clone()).unwrap_err();
        assert_eq!(err.code, ErrorCode::Validation);
        assert!(!serde_json::to_string(&err).unwrap().contains(marker));
        assert!(
            !serde_json::to_string(&f.plan(id, &state, &invalid).unwrap_err())
                .unwrap()
                .contains(marker)
        );
    }
}

#[test]
fn every_account_handler_refuses_v1_state() {
    let f = Fixture::new();
    let mut old = Legacy;
    for id in ["user.list", "user.get", "group.list", "group.get"] {
        let input = if id.ends_with(".get") {
            json!({"name":"Alice"})
        } else {
            json!({})
        };
        assert_eq!(
            f.read(id, &old, input).unwrap_err(),
            v1_migration_required()
        );
    }
    for (id, input) in [
        ("user.create", json!({"name":"Alice"})),
        ("user.delete", json!({"name":"Alice"})),
        (
            "user.password.set",
            json!({"name":"Alice","password":"value"}),
        ),
        ("group.create", json!({"name":"Editors"})),
        ("group.delete", json!({"name":"Editors"})),
        (
            "group.member.add",
            json!({"group":"Editors","user":"Alice"}),
        ),
        (
            "group.member.remove",
            json!({"group":"Editors","user":"Alice"}),
        ),
    ] {
        assert_eq!(
            f.plan(id, &old, &input).unwrap_err(),
            v1_migration_required()
        );
        assert_eq!(
            f.apply(id, &mut old, &input).unwrap_err(),
            v1_migration_required()
        );
    }
}

#[test]
fn fingerprints_cover_the_adr_graph_and_ignore_unrelated_changes() {
    let f = Fixture::new();
    let state = State::new();
    let operations = [
        ("user.delete", json!({"name":"Alice"})),
        (
            "user.password.set",
            json!({"name":"Alice","password":"value"}),
        ),
        ("group.delete", json!({"name":"Editors"})),
        (
            "group.member.add",
            json!({"group":"Editors","user":"Alice"}),
        ),
        (
            "group.member.remove",
            json!({"group":"Editors","user":"Alice"}),
        ),
    ];
    type Change = fn(&mut State);
    let cases: &[(&str, Change, [bool; 5])] = &[
        (
            "unrelated commit, approval, or nonce advances the revision",
            |s| s.revision += 1,
            [false; 5],
        ),
        (
            "unrelated user",
            |s| s.users.push(user(10, "Casey")),
            [false; 5],
        ),
        (
            "unrelated permission entry",
            |s| {
                s.acls
                    .get_mut(&20)
                    .unwrap()
                    .push(acl(Principal::User(1), AclAccess::Deny))
            },
            [false; 5],
        ),
        (
            "unordered collections",
            |s| {
                s.users.reverse();
                s.groups.reverse();
                s.shares.reverse();
                for group in &mut s.groups {
                    group.members.reverse();
                }
                for entries in s.acls.values_mut() {
                    entries.reverse();
                }
            },
            [false; 5],
        ),
        (
            "user description",
            |s| s.users[1].description = Some("changed".into()),
            [true, false, false, false, false],
        ),
        (
            "password status",
            |s| s.users[1].password_set = true,
            [true, true, false, false, false],
        ),
        (
            "password time",
            |s| s.users[1].password_changed_at = Some(5),
            [true, true, false, false, false],
        ),
        (
            "group description",
            |s| s.groups[1].description = Some("changed".into()),
            [false, false, true, false, false],
        ),
        (
            "group gains member other than user",
            |s| s.groups[1].members.push(9),
            [false, false, true, true, true],
        ),
        (
            "user joins different group",
            |s| s.groups[2].members.push(3),
            [true, false, false, false, false],
        ),
        (
            "user ACL changes",
            |s| s.acls.get_mut(&20).unwrap()[1].access = AclAccess::Ro,
            [true, false, false, false, false],
        ),
        (
            "group ACL loses deny",
            |s| s.acls.get_mut(&20).unwrap()[0].access = AclAccess::Ro,
            [false, false, true, true, true],
        ),
        (
            "user recreated with the same name and data",
            |s| {
                s.users[1].uid = 30;
                for g in &mut s.groups {
                    for uid in &mut g.members {
                        if *uid == 3 {
                            *uid = 30;
                        }
                    }
                }
            },
            [true, true, true, true, true],
        ),
        (
            "group replaced by a different UID",
            |s| s.groups[1].uid = 70,
            [true, false, true, true, true],
        ),
    ];
    for (case, change, expected) in cases {
        let mut changed_state = state.clone();
        change(&mut changed_state);
        for ((id, input), must_change) in operations.iter().zip(expected) {
            let previous = f.plan(id, &state, input).unwrap();
            let current = f.plan(id, &changed_state, input).unwrap();
            assert_eq!(
                previous.fingerprint != current.fingerprint,
                *must_change,
                "{case}: {id}"
            );
        }
    }
}
