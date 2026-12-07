#[path = "../src/permissions.rs"]
mod permissions;

use std::collections::BTreeMap;

use nasone_core::backend::{
    ApprovalRecord, Backend, BackendInfo, ConsumedNonce, Txn, View, WriteAttempt, WriteError,
    WriteOutcome,
};
use nasone_core::domain::{
    AclAccess, AclEntry, Group, Name, Principal, Revision, Share, ShareV2, StateProbe, Uid, User,
};
use nasone_core::envelope::{DataLoss, Plan, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{Actor, ActorKind, Ctx, FixedClock, Via};
use nasone_core::policy::Profile;
use nasone_core::registry::{ErasedWrite, FieldKind, Handler, Registry, Risk};
use serde_json::{Value, json};

const GET: &str = "share.permission.get";
const SET: &str = "share.permission.set";
const EFFECTIVE: &str = "share.permission.effective";

struct UnusedBackend;

impl Backend for UnusedBackend {
    fn info(&self) -> BackendInfo {
        panic!("permission handlers use the supplied snapshot")
    }

    fn probe(&self) -> StateProbe {
        panic!("permission handlers use the supplied snapshot")
    }

    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("permission handlers must not initialize state")
    }

    fn read(&self, _: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        panic!("permission handlers must not take the backend lock")
    }

    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("permission handlers must stage changes through Txn")
    }
}

struct Harness {
    registry: Registry,
    profile: Profile,
    clock: FixedClock,
}

impl Harness {
    fn new() -> Self {
        let mut registry = Registry::new();
        permissions::register(&mut registry).unwrap();
        Self {
            registry,
            profile: Profile::builtin_default(),
            clock: FixedClock::from_unix_ms(0),
        }
    }

    fn context(&self) -> Ctx<'_> {
        Ctx {
            backend: &UnusedBackend,
            profile: &self.profile,
            actor: Actor::new(ActorKind::Agent, "ops-test", Via::Cli),
            request_id: "permissions-v2".into(),
            clock: &self.clock,
        }
    }

    fn read(&self, id: &str, view: &dyn View, input: Value) -> Result<Value, NasError> {
        let (input, _) = self.registry.prepare_input(id, input)?;
        let Some(Handler::Read(handler)) = self.registry.get(id).unwrap().handler() else {
            panic!("expected a read handler for {id}");
        };
        handler.read(&self.context(), view, &input)
    }

    fn writer(&self) -> &dyn ErasedWrite {
        let Some(Handler::Write(handler)) = self.registry.get(SET).unwrap().handler() else {
            panic!("expected a write handler for {SET}");
        };
        handler.as_ref()
    }

    fn plan(&self, view: &dyn View, input: Value) -> Result<Plan, NasError> {
        let (input, _) = self.registry.prepare_input(SET, input)?;
        self.writer().plan(&self.context(), view, &input)
    }

    fn apply(&self, txn: &mut dyn Txn, input: Value) -> Result<Value, NasError> {
        let (input, _) = self.registry.prepare_input(SET, input)?;
        self.writer().apply(&self.context(), txn, &input)
    }
}

#[derive(Clone)]
struct State {
    version: u32,
    revision: Revision,
    shares: Vec<ShareV2>,
    users: Vec<User>,
    groups: Vec<Group>,
    acls: BTreeMap<Uid, Vec<AclEntry>>,
    approvals: Vec<ApprovalRecord>,
    consumed: Vec<ConsumedNonce>,
    stage_calls: Vec<(Uid, Principal, Option<AclAccess>)>,
    stage_error: Option<NasError>,
}

impl State {
    fn new() -> Self {
        Self {
            version: 2,
            revision: 4,
            shares: vec![share(20, "Media"), share(22, "Archive"), share(24, "Empty")],
            users: vec![user(3, "Alice"), user(1, "Bob"), user(9, "Editors")],
            groups: vec![
                group(7, "Editors", &[3, 1]),
                group(8, "Reviewers", &[3]),
                group(4, "Outsiders", &[1]),
            ],
            acls: BTreeMap::from([
                (
                    20,
                    vec![
                        acl(Principal::Group(8), AclAccess::Ro),
                        acl(Principal::Group(7), AclAccess::Deny),
                        acl(Principal::User(3), AclAccess::Rw),
                        acl(Principal::Group(4), AclAccess::Deny),
                        acl(Principal::User(1), AclAccess::Deny),
                    ],
                ),
                (22, vec![acl(Principal::Group(7), AclAccess::Ro)]),
            ]),
            approvals: vec![],
            consumed: vec![],
            stage_calls: vec![],
            stage_error: None,
        }
    }

    fn media_acl(&mut self) -> &mut Vec<AclEntry> {
        self.acls.get_mut(&20).unwrap()
    }
}

impl View for State {
    fn revision(&self) -> Revision {
        self.revision
    }

    fn shares(&self) -> &[Share] {
        panic!("permission handlers require v2 identities")
    }

    fn volume_exists(&self, _: &str) -> bool {
        panic!("permission handlers do not query volumes")
    }

    fn schema_version(&self) -> u32 {
        self.version
    }

    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        assert_eq!(self.version, 2);
        Ok(&self.shares)
    }

    fn users(&self) -> Result<&[User], NasError> {
        assert_eq!(self.version, 2);
        Ok(&self.users)
    }

    fn groups(&self) -> Result<&[Group], NasError> {
        assert_eq!(self.version, 2);
        Ok(&self.groups)
    }

    fn share_acl(&self, share: Uid) -> Result<&[AclEntry], NasError> {
        assert_eq!(self.version, 2);
        if !self.shares.iter().any(|item| item.uid == share) {
            return Err(NasError::not_found("Unknown fixture share UID."));
        }
        Ok(self.acls.get(&share).map_or(&[], Vec::as_slice))
    }

    fn approval(&self, nonce: &str) -> Result<Option<&ApprovalRecord>, NasError> {
        Ok(self
            .approvals
            .iter()
            .find(|approval| approval.nonce == nonce))
    }

    fn consumed_nonce(&self, nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        Ok(self.consumed.iter().find(|record| record.nonce == nonce))
    }
}

impl Txn for State {
    fn create_share(&mut self, _: Share) -> Result<(), NasError> {
        panic!("permission handlers do not create shares")
    }

    fn set_share_permission(
        &mut self,
        share: Uid,
        principal: Principal,
        access: Option<AclAccess>,
    ) -> Result<(), NasError> {
        self.stage_calls.push((share, principal, access));
        if let Some(error) = &self.stage_error {
            return Err(error.clone());
        }
        let entries = self.acls.entry(share).or_default();
        entries.retain(|entry| entry.principal != principal);
        if let Some(access) = access {
            entries.push(acl(principal, access));
        }
        Ok(())
    }
}

fn share(uid: Uid, name: &str) -> ShareV2 {
    ShareV2 {
        uid,
        name: Name::new(name).unwrap(),
        volume: "volume1".into(),
        description: None,
    }
}

fn user(uid: Uid, name: &str) -> User {
    User {
        uid,
        name: Name::new(name).unwrap(),
        description: None,
        password_set: false,
        password_changed_at: None,
    }
}

fn group(uid: Uid, name: &str, members: &[Uid]) -> Group {
    Group {
        uid,
        name: Name::new(name).unwrap(),
        description: None,
        members: members.to_vec(),
    }
}

fn acl(principal: Principal, access: AclAccess) -> AclEntry {
    AclEntry { principal, access }
}

fn set_input(kind: &str, principal: &str, access: &str) -> Value {
    json!({"name":"mEDia","principal_kind":kind,"principal":principal,"access":access})
}

fn effective(harness: &Harness, view: &dyn View) -> Value {
    harness
        .read(EFFECTIVE, view, json!({"name":"media","user":"aLiCe"}))
        .unwrap()
}

#[test]
fn registration_projects_admin_set_and_validates_flat_inputs() {
    let harness = Harness::new();
    for (id, risk) in [
        (GET, Risk::Read),
        (EFFECTIVE, Risk::Read),
        (SET, Risk::Admin),
    ] {
        let cap = harness.registry.get(id).unwrap();
        assert_eq!(cap.spec().risk, risk, "{id}");
        assert!(cap.spec().idempotent, "{id}");
    }
    let set = harness.registry.get(SET).unwrap();
    let schema = set.mcp_input_schema();
    assert_eq!(schema["properties"]["confirm_token"]["type"], "string");
    assert_eq!(schema["properties"]["dry_run"]["type"], "boolean");
    assert_eq!(
        set.fields()
            .iter()
            .find(|field| field.name == "access")
            .unwrap()
            .kind,
        FieldKind::Enum(["rw", "ro", "deny", "none"].map(str::to_owned).into())
    );

    for (id, input) in [
        (GET, json!({"name":"Media","uid":20})),
        (EFFECTIVE, json!({"name":"Media","user":"../Alice"})),
        (SET, set_input("role", "Editors", "rw")),
        (SET, set_input("group", "Editors", "write")),
        (SET, set_input("group", "../editors", "rw")),
    ] {
        let error = harness.registry.prepare_input(id, input).unwrap_err();
        assert_eq!(error.code, ErrorCode::Validation, "{id}");
    }
}

#[test]
fn get_returns_only_the_named_share_acl_in_stable_uid_order() {
    let harness = Harness::new();
    let mut state = State::new();
    let args = json!({"name":"MEDIA"});
    let got = harness.read(GET, &state, args.clone()).unwrap();
    assert_eq!(
        got,
        json!({
            "name":"Media",
            "share_uid":20,
            "permissions":[
                {"principal_kind":"user","principal":"Bob","principal_uid":1,"access":"deny"},
                {"principal_kind":"user","principal":"Alice","principal_uid":3,"access":"rw"},
                {"principal_kind":"group","principal":"Outsiders","principal_uid":4,"access":"deny"},
                {"principal_kind":"group","principal":"Editors","principal_uid":7,"access":"deny"},
                {"principal_kind":"group","principal":"Reviewers","principal_uid":8,"access":"ro"}
            ]
        })
    );
    state.media_acl().reverse();
    state.users.reverse();
    state.groups.reverse();
    assert_eq!(harness.read(GET, &state, args).unwrap(), got);
    assert_eq!(
        harness.read(GET, &state, json!({"name":"empty"})).unwrap(),
        json!({"name":"Empty","share_uid":24,"permissions":[]})
    );
}

#[test]
fn set_resolves_kinds_and_uids_and_leaves_other_entries_untouched() {
    let harness = Harness::new();
    let mut state = State::new();
    let archive = state.acls[&22].clone();
    let request = set_input("user", "eDITors", "ro");
    let plan = harness.plan(&state, request.clone()).unwrap();
    let user_target = ResourceRef::new("permission", "Media/user/Editors");
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.steps[0].action, "set");
    assert_eq!(plan.steps[0].target, user_target);
    assert!(plan.steps[0].description.contains("from none to ro"));
    assert_eq!(plan.affected, [user_target]);
    assert_eq!(plan.data_loss, DataLoss::None);
    assert!(plan.reversible);
    assert!(state.stage_calls.is_empty());
    assert_eq!(
        harness.apply(&mut state, request.clone()).unwrap(),
        json!({
            "name":"Media","share_uid":20,"principal_kind":"user","principal":"Editors",
            "principal_uid":9,"access":"ro"
        })
    );
    let noop = harness.plan(&state, request.clone()).unwrap();
    assert!(noop.steps.is_empty());
    assert!(noop.affected.is_empty());
    harness.apply(&mut state, request).unwrap();
    assert_eq!(
        state.stage_calls,
        [(20, Principal::User(9), Some(AclAccess::Ro))]
    );

    let clear = set_input("group", "ediTORS", "none");
    let plan = harness.plan(&state, clear.clone()).unwrap();
    assert_eq!(plan.steps[0].action, "remove");
    assert_eq!(
        plan.steps[0].target,
        ResourceRef::new("permission", "Media/group/Editors")
    );
    assert!(plan.steps[0].description.contains("can grant access"));
    assert!(plan.steps[0].description.contains("the deny permission"));
    assert_eq!(
        harness.apply(&mut state, clear.clone()).unwrap(),
        json!({
            "name":"Media","share_uid":20,"principal_kind":"group","principal":"Editors",
            "principal_uid":7,"access":"none"
        })
    );
    let noop = harness.plan(&state, clear.clone()).unwrap();
    assert!(noop.steps.is_empty());
    assert!(noop.affected.is_empty());
    harness.apply(&mut state, clear).unwrap();
    assert_eq!(state.stage_calls[1..], [(20, Principal::Group(7), None)]);
    assert!(
        !state.acls[&20]
            .iter()
            .any(|entry| entry.principal == Principal::Group(7))
    );
    assert!(state.acls[&20].contains(&acl(Principal::User(9), AclAccess::Ro)));
    assert_eq!(state.acls[&22], archive);
    assert_eq!(
        state.revision, 4,
        "the handler can only stage the operation"
    );

    let deny = set_input("user", "ALICE", "deny");
    harness.apply(&mut state, deny).unwrap();
    assert_eq!(
        state.stage_calls[2..],
        [(20, Principal::User(3), Some(AclAccess::Deny))]
    );
    assert!(state.acls[&20].contains(&acl(Principal::User(3), AclAccess::Deny)));
    assert!(!state.acls[&20].contains(&acl(Principal::User(3), AclAccess::Rw)));
}

#[test]
fn effective_explains_deny_precedence_and_membership_changes() {
    let harness = Harness::new();
    let mut state = State::new();
    let denied = effective(&harness, &state);
    assert_eq!(
        denied,
        json!({
            "name":"Media","share_uid":20,"user":"Alice","user_uid":3,"access":"none",
            "reason":"matching_deny",
            "basis":[
                {"principal_kind":"user","principal":"Alice","principal_uid":3,"access":"rw"},
                {"principal_kind":"group","principal":"Editors","principal_uid":7,"access":"deny"},
                {"principal_kind":"group","principal":"Reviewers","principal_uid":8,"access":"ro"}
            ]
        })
    );
    state.media_acl().reverse();
    assert_eq!(effective(&harness, &state), denied);

    state.groups[0].members.retain(|member| *member != 3);
    let rw = effective(&harness, &state);
    assert_eq!(rw["access"], "rw");
    assert_eq!(rw["reason"], "matching_rw");
    assert_eq!(rw["basis"], json!([denied["basis"][0], denied["basis"][2]]));

    harness
        .apply(&mut state, set_input("user", "alice", "none"))
        .unwrap();
    let ro = effective(&harness, &state);
    assert_eq!(ro["access"], "ro");
    assert_eq!(ro["reason"], "matching_ro");
    assert_eq!(ro["basis"], json!([denied["basis"][2]]));

    state.users[0] = user(30, "Alice");
    state.groups[1].members.clear();
    let rebuilt = effective(&harness, &state);
    assert_eq!(rebuilt["user_uid"], 30);
    assert_eq!(rebuilt["access"], "none");
    assert_eq!(rebuilt["reason"], "no_matching_entry");
    assert_eq!(rebuilt["basis"], json!([]));
}

#[test]
fn effective_uses_the_strongest_applicable_explicit_entry() {
    let harness = Harness::new();
    let other_user = acl(Principal::User(1), AclAccess::Deny);
    let direct = |access| acl(Principal::User(3), access);
    let member = |access| acl(Principal::Group(7), access);
    let nonmember = acl(Principal::Group(4), AclAccess::Deny);
    for (case, mut entries, expected_access, expected_reason, matches) in [
        (
            "direct deny overrides group grant",
            vec![direct(AclAccess::Deny), member(AclAccess::Rw)],
            "none",
            "matching_deny",
            2,
        ),
        (
            "group rw overrides direct ro",
            vec![direct(AclAccess::Ro), member(AclAccess::Rw)],
            "rw",
            "matching_rw",
            2,
        ),
        (
            "direct ro alone",
            vec![direct(AclAccess::Ro)],
            "ro",
            "matching_ro",
            1,
        ),
        (
            "group rw alone",
            vec![member(AclAccess::Rw)],
            "rw",
            "matching_rw",
            1,
        ),
        (
            "unrelated denies do not match",
            vec![],
            "none",
            "no_matching_entry",
            0,
        ),
    ] {
        entries.extend([other_user.clone(), nonmember.clone()]);
        let mut state = State::new();
        state.acls.insert(20, entries);
        let got = effective(&harness, &state);
        assert_eq!(got["access"], expected_access, "{case}");
        assert_eq!(got["reason"], expected_reason, "{case}");
        assert_eq!(got["basis"].as_array().unwrap().len(), matches, "{case}");
    }
}

#[test]
fn legacy_missing_and_corrupt_state_paths_report_errors_without_staging() {
    let harness = Harness::new();
    let mut state = State::new();
    state.version = 1;
    let group_input = set_input("group", "editors", "rw");
    for error in [
        harness
            .read(GET, &state, json!({"name":"media"}))
            .unwrap_err(),
        harness
            .read(EFFECTIVE, &state, json!({"name":"media","user":"alice"}))
            .unwrap_err(),
        harness.plan(&state, group_input.clone()).unwrap_err(),
        harness.apply(&mut state, group_input.clone()).unwrap_err(),
    ] {
        assert_eq!(error.code, ErrorCode::StateVersion);
        assert_eq!(error.details["direction"], "older");
    }
    state.version = 2;
    for error in [
        harness
            .read(GET, &state, json!({"name":"missing"}))
            .unwrap_err(),
        harness
            .read(EFFECTIVE, &state, json!({"name":"media","user":"missing"}))
            .unwrap_err(),
        harness
            .plan(&state, set_input("group", "Alice", "rw"))
            .unwrap_err(),
        harness
            .apply(&mut state, set_input("user", "Reviewers", "none"))
            .unwrap_err(),
    ] {
        assert_eq!(error.code, ErrorCode::NotFound);
    }
    assert!(state.stage_calls.is_empty());

    state
        .media_acl()
        .push(acl(Principal::Group(99), AclAccess::Deny));
    for (id, input) in [
        (GET, json!({"name":"media"})),
        (EFFECTIVE, json!({"name":"media","user":"alice"})),
    ] {
        assert_eq!(
            harness.read(id, &state, input).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
    }
}

#[test]
fn set_propagates_staging_failure() {
    let harness = Harness::new();
    let mut state = State::new();
    state.stage_error = Some(NasError::internal("Injected staging failure."));
    let before = state.acls.clone();
    let error = harness
        .apply(&mut state, set_input("group", "editors", "ro"))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Internal);
    assert_eq!(
        state.stage_calls,
        [(20, Principal::Group(7), Some(AclAccess::Ro))]
    );
    assert_eq!(state.acls, before);
}

#[test]
fn set_c1_fingerprint_tracks_target_and_dependents_only() {
    struct Case {
        name: &'static str,
        changes: bool,
        mutate: fn(&mut State),
    }

    let harness = Harness::new();
    let state = State::new();
    let input = set_input("group", "EDITORS", "rw");
    let fingerprint = |view: &State| harness.plan(view, input.clone()).unwrap().fingerprint;
    let base = fingerprint(&state);
    assert_eq!(
        base,
        "d3fa01251e8fb03c77377094fe6cbe490b8179cb2ce0f33c2acdae2bef81f887"
    );

    let cases = [
        Case {
            name: "target share same name and contents with a fresh UID",
            changes: true,
            mutate: |state| {
                state.shares[0].uid = 30;
                let entries = state.acls.remove(&20).unwrap();
                state.acls.insert(30, entries);
            },
        },
        Case {
            name: "target group same name and members with a fresh UID",
            changes: true,
            mutate: |state| {
                state.groups[0].uid = 31;
                for entry in state.acls.values_mut().flatten() {
                    if entry.principal == Principal::Group(7) {
                        entry.principal = Principal::Group(31);
                    }
                }
            },
        },
        Case {
            name: "target ACL replaced",
            changes: true,
            mutate: |state| {
                state.media_acl()[1].access = AclAccess::Ro;
            },
        },
        Case {
            name: "target ACL removed",
            changes: true,
            mutate: |state| {
                state
                    .media_acl()
                    .retain(|entry| entry.principal != Principal::Group(7));
            },
        },
        Case {
            name: "other ACL replaced",
            changes: true,
            mutate: |state| {
                state.media_acl()[2].access = AclAccess::Ro;
            },
        },
        Case {
            name: "other ACL removed",
            changes: true,
            mutate: |state| {
                state
                    .media_acl()
                    .retain(|entry| entry.principal != Principal::Group(8));
            },
        },
        Case {
            name: "other ACL added",
            changes: true,
            mutate: |state| {
                state
                    .media_acl()
                    .push(acl(Principal::User(9), AclAccess::Ro));
            },
        },
        Case {
            name: "target group membership added",
            changes: true,
            mutate: |state| {
                state.groups[0].members.push(9);
            },
        },
        Case {
            name: "target group membership removed",
            changes: true,
            mutate: |state| {
                state.groups[0].members.remove(0);
            },
        },
        Case {
            name: "unrelated share and its ACL",
            changes: false,
            mutate: |state| {
                state.revision += 1;
                state.shares[1].description = Some("Changed".into());
                state.acls.get_mut(&22).unwrap()[0].access = AclAccess::Deny;
                state.shares.push(share(32, "Other"));
            },
        },
        Case {
            name: "target metadata and other group membership",
            changes: false,
            mutate: |state| {
                state.shares[0].description = Some("Changed".into());
                state.groups[0].description = Some("Changed".into());
                state.groups[1].members.push(9);
            },
        },
        Case {
            name: "revision only",
            changes: false,
            mutate: |state| state.revision += 1,
        },
        Case {
            name: "approval ledger commit",
            changes: false,
            mutate: |state| {
                state.revision += 1;
                state.approvals.push(ApprovalRecord {
                    token_digest: "a".repeat(64),
                    nonce: "b".repeat(32),
                    kg: 1,
                    approved_by: "operator".into(),
                    approved_at: 1,
                    exp: 300,
                });
            },
        },
        Case {
            name: "other nonce consumed",
            changes: false,
            mutate: |state| {
                state.revision += 1;
                state.consumed.push(ConsumedNonce {
                    nonce: "c".repeat(32),
                    exp: 300,
                });
            },
        },
        Case {
            name: "unordered collection permutations",
            changes: false,
            mutate: |state| {
                state.media_acl().reverse();
                state.groups[0].members.reverse();
                state.groups.reverse();
                state.users.reverse();
                state.shares.reverse();
            },
        },
    ];
    for case in cases {
        let mut changed = state.clone();
        (case.mutate)(&mut changed);
        assert_eq!(fingerprint(&changed) != base, case.changes, "{}", case.name);
    }

    let different_request = harness
        .plan(&state, set_input("group", "editors", "none"))
        .unwrap();
    assert_eq!(
        different_request.fingerprint, base,
        "input_mac binds the requested access"
    );
    assert_eq!(different_request.steps[0].action, "remove");

    let user_input = set_input("user", "EDITORS", "ro");
    let user_fingerprint =
        |view: &State| harness.plan(view, user_input.clone()).unwrap().fingerprint;
    let original_user = user_fingerprint(&state);
    assert_ne!(
        original_user, base,
        "same name identifies a different kind of principal"
    );
    let mut rebuilt = state.clone();
    rebuilt.users[2] = user(30, "Editors");
    assert_ne!(
        user_fingerprint(&rebuilt),
        original_user,
        "user rebuilt with no ACL entry"
    );
    let mut memberships_changed = state.clone();
    memberships_changed.groups[0].members.push(9);
    assert_eq!(
        user_fingerprint(&memberships_changed),
        original_user,
        "a user target does not depend on memberships"
    );
}
