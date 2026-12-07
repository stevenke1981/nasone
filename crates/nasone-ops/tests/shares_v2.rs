#[path = "../src/shares.rs"]
mod shares;

use std::collections::BTreeMap;

use nasone_core::backend::{
    ApprovalRecord, Backend, BackendInfo, ConsumedNonce, Txn, View, WriteAttempt, WriteError,
    WriteOutcome, v1_migration_required,
};
use nasone_core::domain::{
    AclAccess, AclEntry, Principal, Revision, Share, ShareInput, ShareName, ShareV2, StateProbe,
    Uid,
};
use nasone_core::envelope::{DataLoss, Plan, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{Actor, ActorKind, Ctx, FixedClock, Via};
use nasone_core::policy::Profile;
use nasone_core::registry::{Handler, Registry, Risk};
use serde_json::{Value, json};

struct FixtureBackend;

impl Backend for FixtureBackend {
    fn info(&self) -> BackendInfo {
        panic!("share handlers must use the supplied view")
    }

    fn probe(&self) -> StateProbe {
        panic!("share handlers must use the supplied view")
    }

    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("share handlers must not initialize the backend")
    }

    fn read(&self, _: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        panic!("share handlers must use the supplied view")
    }

    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("share handlers must use the supplied transaction")
    }
}

#[derive(Clone)]
struct MemoryState {
    version: u32,
    revision: Revision,
    legacy_shares: Vec<Share>,
    shares: Vec<ShareV2>,
    acl: BTreeMap<Uid, Vec<AclEntry>>,
    next_uid: Uid,
    approvals: Vec<ApprovalRecord>,
    consumed_nonces: Vec<ConsumedNonce>,
    updates: usize,
    stage_error: Option<NasError>,
}

impl MemoryState {
    fn v2() -> Self {
        Self {
            version: 2,
            revision: 4,
            legacy_shares: vec![],
            shares: vec![share(10, "Media"), share(11, "Archive")],
            acl: BTreeMap::from([
                (
                    10,
                    vec![
                        AclEntry {
                            principal: Principal::User(8),
                            access: AclAccess::Rw,
                        },
                        AclEntry {
                            principal: Principal::Group(4),
                            access: AclAccess::Deny,
                        },
                        AclEntry {
                            principal: Principal::User(2),
                            access: AclAccess::Ro,
                        },
                    ],
                ),
                (
                    11,
                    vec![AclEntry {
                        principal: Principal::User(8),
                        access: AclAccess::Ro,
                    }],
                ),
            ]),
            next_uid: 12,
            approvals: vec![],
            consumed_nonces: vec![],
            updates: 0,
            stage_error: None,
        }
    }
}

fn share(uid: Uid, name: &str) -> ShareV2 {
    ShareV2 {
        uid,
        name: ShareName::new(name).unwrap(),
        volume: "volume1".into(),
        description: None,
    }
}

impl View for MemoryState {
    fn revision(&self) -> Revision {
        self.revision
    }

    fn shares(&self) -> &[Share] {
        assert_eq!(self.version, 1, "v2 must project assigned UIDs");
        &self.legacy_shares
    }

    fn volume_exists(&self, name: &str) -> bool {
        matches!(name, "volume1" | "volume2")
    }

    fn schema_version(&self) -> u32 {
        self.version
    }

    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        assert_eq!(self.version, 2, "v1 must use its legacy projection");
        Ok(&self.shares)
    }

    fn share_acl(&self, uid: Uid) -> Result<&[AclEntry], NasError> {
        assert_eq!(self.version, 2, "v1 has no ACL entries");
        if !self.shares.iter().any(|share| share.uid == uid) {
            return Err(NasError::not_found("Unknown fixture share UID."));
        }
        Ok(self.acl.get(&uid).map_or(&[], Vec::as_slice))
    }

    fn approval(&self, nonce: &str) -> Result<Option<&ApprovalRecord>, NasError> {
        Ok(self
            .approvals
            .iter()
            .find(|approval| approval.nonce == nonce))
    }

    fn consumed_nonce(&self, nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        Ok(self
            .consumed_nonces
            .iter()
            .find(|consumed| consumed.nonce == nonce))
    }
}

impl Txn for MemoryState {
    fn create_share(&mut self, _: Share) -> Result<(), NasError> {
        panic!("legacy creation must not be staged")
    }

    fn create_share_v2(&mut self, input: ShareInput) -> Result<ShareV2, NasError> {
        assert_eq!(self.version, 2);
        if let Some(error) = self.stage_error.take() {
            return Err(error);
        }
        let share = ShareV2 {
            uid: self.next_uid,
            name: input.name,
            volume: input.volume,
            description: input.description,
        };
        self.next_uid += 1;
        self.shares.push(share.clone());
        Ok(share)
    }

    fn update_share(&mut self, uid: Uid, description: Option<String>) -> Result<ShareV2, NasError> {
        self.updates += 1;
        let share = self
            .shares
            .iter_mut()
            .find(|share| share.uid == uid)
            .unwrap();
        share.description = description;
        Ok(share.clone())
    }

    fn delete_share(&mut self, uid: Uid) -> Result<(), NasError> {
        self.shares.retain(|share| share.uid != uid);
        self.acl.remove(&uid);
        Ok(())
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
        shares::register(&mut registry).unwrap();
        Self {
            registry,
            profile: Profile::builtin_default(),
            clock: FixedClock::from_unix_ms(0),
        }
    }

    fn context(&self) -> Ctx<'_> {
        Ctx {
            backend: &FixtureBackend,
            profile: &self.profile,
            actor: Actor::new(ActorKind::Agent, "ops-test", Via::Cli),
            request_id: "shares-v2".into(),
            clock: &self.clock,
        }
    }

    fn read(&self, id: &str, view: &dyn View, input: Value) -> Result<Value, NasError> {
        let (validated, _) = self.registry.prepare_input(id, input)?;
        let Some(Handler::Read(handler)) = self.registry.get(id).unwrap().handler() else {
            panic!("expected a read handler for {id}");
        };
        handler.read(&self.context(), view, &validated)
    }

    fn plan(&self, id: &str, view: &dyn View, input: Value) -> Result<Plan, NasError> {
        let (validated, _) = self.registry.prepare_input(id, input)?;
        let Some(Handler::Write(handler)) = self.registry.get(id).unwrap().handler() else {
            panic!("expected a write handler for {id}");
        };
        handler.plan(&self.context(), view, &validated)
    }

    fn apply(&self, id: &str, txn: &mut dyn Txn, input: Value) -> Result<Value, NasError> {
        let (validated, _) = self.registry.prepare_input(id, input)?;
        let Some(Handler::Write(handler)) = self.registry.get(id).unwrap().handler() else {
            panic!("expected a write handler for {id}");
        };
        handler.apply(&self.context(), txn, &validated)
    }
}

#[test]
fn v1_reads_preserve_metadata_and_every_write_requires_migration() {
    let api = Harness::new();
    let mut state = MemoryState::v2();
    state.version = 1;
    let legacy = Share {
        name: ShareName::new("OldShare").unwrap(),
        volume: "volume1".into(),
        description: None,
    };
    state.legacy_shares.push(legacy.clone());

    assert_eq!(
        api.read("share.list", &state, json!({})).unwrap(),
        json!({"shares": [legacy]})
    );
    assert_eq!(
        api.read("share.get", &state, json!({"name": "oldshare"}))
            .unwrap(),
        json!({"share": legacy})
    );
    assert_eq!(
        api.read("share.get", &state, json!({"name": "missing"}))
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    for (id, input) in [
        ("share.create", json!({"name": "new", "volume": "volume1"})),
        (
            "share.update",
            json!({"name": "oldshare", "description": "changed"}),
        ),
        ("share.delete", json!({"name": "oldshare"})),
    ] {
        for error in [
            api.plan(id, &state, input.clone()).unwrap_err(),
            api.apply(id, &mut state, input).unwrap_err(),
        ] {
            assert_eq!(error.code, ErrorCode::StateVersion, "{id}");
            assert_eq!(error.details["direction"], "older", "{id}");
            assert_eq!(error.hint, v1_migration_required().hint, "{id}");
        }
    }
    assert_eq!(state.legacy_shares, [legacy]);
}

#[test]
fn v2_reads_expose_uids_and_count_only_the_selected_shares_acl() {
    let api = Harness::new();
    let mut state = MemoryState::v2();
    assert_eq!(
        api.read("share.list", &state, json!({})).unwrap(),
        json!({"shares": state.shares})
    );
    assert_eq!(
        api.read("share.get", &state, json!({"name": "mEDia"}))
            .unwrap(),
        json!({
            "share": state.shares[0], "permissions": {"rw": 1, "ro": 1, "deny": 1},
        })
    );
    state.acl.remove(&10);
    assert_eq!(
        api.read("share.get", &state, json!({"name": "media"}))
            .unwrap()["permissions"],
        json!({"rw": 0, "ro": 0, "deny": 0})
    );
}

#[test]
fn create_separates_input_from_output_and_fingerprints_content() {
    let api = Harness::new();
    let capability = api.registry.get("share.create").unwrap();
    assert!(capability.fields().iter().all(|field| field.name != "uid"));
    assert!(
        capability.output_schema()["required"]
            .as_array()
            .unwrap()
            .contains(&json!("uid"))
    );

    let mut state = MemoryState::v2();
    let input = json!({"name": "Photos", "volume": "volume1"});
    let plan = api.plan("share.create", &state, input.clone()).unwrap();
    assert_eq!(
        plan.fingerprint,
        "aae22e030744827e154828696888744481f472c3fc1c1800705b71321e1bdbdd"
    );
    state.revision += 1;
    state.shares.push(share(77, "Unrelated"));
    assert_eq!(
        api.plan(
            "share.create",
            &state,
            json!({"volume": "volume1", "description": null, "name": "Photos"})
        )
        .unwrap(),
        plan
    );
    for variant in [
        json!({"name": "Photos", "volume": "volume1", "description": "Family"}),
        json!({"name": "Photos", "volume": "volume2"}),
        json!({"name": "photos", "volume": "volume1"}),
    ] {
        assert_ne!(
            api.plan("share.create", &state, variant.clone())
                .unwrap()
                .fingerprint,
            plan.fingerprint,
            "{variant}"
        );
    }
    assert_eq!(
        api.plan(
            "share.create",
            &state,
            json!({"name": "media", "volume": "volume1"})
        )
        .unwrap_err()
        .code,
        ErrorCode::AlreadyExists
    );
    assert_eq!(
        api.plan(
            "share.create",
            &state,
            json!({"name": "Photos", "volume": "missing"})
        )
        .unwrap_err()
        .code,
        ErrorCode::NotFound
    );
    assert_eq!(
        api.plan(
            "share.create",
            &state,
            json!({"name": "Photos", "volume": "volume1", "uid": 42})
        )
        .unwrap_err()
        .code,
        ErrorCode::Validation
    );

    state.stage_error = Some(NasError::backend("fixture staging failure"));
    assert_eq!(
        api.apply("share.create", &mut state, input.clone())
            .unwrap_err()
            .code,
        ErrorCode::Backend
    );
    assert_eq!(state.next_uid, 12);
    assert_eq!(
        api.apply("share.create", &mut state, input).unwrap(),
        json!({
            "uid": 12, "name": "Photos", "volume": "volume1", "description": null,
        })
    );
}

#[test]
fn update_changes_only_description_and_signals_unchanged_requests() {
    let api = Harness::new();
    let mut state = MemoryState::v2();
    let input = json!({"name": "media", "description": "New description"});
    let plan = api.plan("share.update", &state, input.clone()).unwrap();
    assert_eq!(plan.steps[0].action, "update");
    assert_eq!(plan.affected, [ResourceRef::new("share", "Media")]);
    let acl = state.acl.clone();
    let updated = api
        .apply("share.update", &mut state, input.clone())
        .unwrap();
    assert_eq!(
        updated,
        json!({"uid": 10, "name": "Media", "volume": "volume1", "description": "New description"})
    );
    assert_eq!(state.acl, acl);
    let no_op = api.plan("share.update", &state, input.clone()).unwrap();
    assert!(no_op.steps.is_empty());
    assert!(no_op.affected.is_empty());
    assert_eq!(
        api.apply("share.update", &mut state, input).unwrap(),
        updated
    );
    assert_eq!(state.updates, 1);
    assert_eq!(
        api.apply(
            "share.update",
            &mut state,
            json!({"name": "Media", "description": null})
        )
        .unwrap()["description"],
        Value::Null
    );
    assert_eq!(state.updates, 2);
    for invalid in [
        json!({"name": "Media"}),
        json!({"name": "Media", "description": "text", "volume": "volume2"}),
    ] {
        assert_eq!(
            api.plan("share.update", &state, invalid).unwrap_err().code,
            ErrorCode::Validation
        );
    }
}

#[test]
fn delete_plans_all_removals_and_stages_cascade_by_uid() {
    let api = Harness::new();
    let delete = api.registry.get("share.delete").unwrap();
    assert_eq!(delete.spec().risk, Risk::Destructive);
    assert_eq!(
        delete.mcp_input_schema()["properties"]["confirm_token"]["type"],
        "string"
    );

    let mut state = MemoryState::v2();
    let input = json!({"name": "mEdIa"});
    let plan = api.plan("share.delete", &state, input.clone()).unwrap();
    assert_eq!(plan.data_loss, DataLoss::Certain);
    assert!(!plan.reversible);
    assert_eq!(
        plan.affected,
        [
            ResourceRef::new("share", "Media"),
            ResourceRef::new("permission", "Media/user/2"),
            ResourceRef::new("permission", "Media/group/4"),
            ResourceRef::new("permission", "Media/user/8"),
        ]
    );
    assert_eq!(
        plan.steps
            .iter()
            .map(|step| (step.action.as_str(), &step.target))
            .collect::<Vec<_>>(),
        [
            ("delete", &plan.affected[0]),
            ("remove", &plan.affected[1]),
            ("remove", &plan.affected[2]),
            ("remove", &plan.affected[3]),
        ]
    );
    assert_eq!(state.shares.len(), 2, "planning is read-only");
    assert_eq!(state.acl.len(), 2, "planning is read-only");
    state.acl.get_mut(&10).unwrap().reverse();
    assert_eq!(
        api.plan("share.delete", &state, input.clone()).unwrap(),
        plan
    );

    let other_acl = state.acl[&11].clone();
    assert_eq!(
        api.apply("share.delete", &mut state, input.clone())
            .unwrap(),
        json!({"uid": 10, "name": "Media"})
    );
    assert_eq!(state.shares, [share(11, "Archive")]);
    assert_eq!(state.acl, BTreeMap::from([(11, other_acl)]));
    assert_eq!(
        api.plan("share.delete", &state, input).unwrap_err().code,
        ErrorCode::NotFound
    );
}

#[test]
fn h6_delete_fingerprint_dependency_table() {
    type Change = fn(&Harness, &mut MemoryState);
    let cases: &[(&str, bool, Change)] = &[
        ("target description via update", true, |api, state| {
            api.apply(
                "share.update",
                state,
                json!({"name": "Media", "description": "changed"}),
            )
            .unwrap();
        }),
        ("target display spelling", true, |_, state| {
            state.shares[0].name = ShareName::new("media").unwrap();
        }),
        ("target volume", true, |_, state| {
            state.shares[0].volume = "volume2".into()
        }),
        (
            "target delete and same-name recreation",
            true,
            |api, state| {
                let acl = state.acl[&10].clone();
                api.apply("share.delete", state, json!({"name": "Media"}))
                    .unwrap();
                let recreated = api
                    .apply(
                        "share.create",
                        state,
                        json!({"name": "Media", "volume": "volume1"}),
                    )
                    .unwrap();
                let uid = recreated["uid"].as_u64().unwrap();
                assert_ne!(uid, 10);
                state.acl.insert(uid, acl);
            },
        ),
        ("target ACL access", true, |_, state| {
            state.acl.get_mut(&10).unwrap()[0].access = AclAccess::Deny
        }),
        ("target ACL principal UID", true, |_, state| {
            state.acl.get_mut(&10).unwrap()[0].principal = Principal::User(9)
        }),
        ("target ACL principal kind", true, |_, state| {
            state.acl.get_mut(&10).unwrap()[0].principal = Principal::Group(8)
        }),
        ("target ACL entry removal", true, |_, state| {
            state.acl.get_mut(&10).unwrap().pop();
        }),
        ("target ACL entry addition", true, |_, state| {
            state.acl.get_mut(&10).unwrap().push(AclEntry {
                principal: Principal::Group(6),
                access: AclAccess::Deny,
            });
        }),
        (
            "unrelated share creation and ACL change",
            false,
            |api, state| {
                api.apply(
                    "share.create",
                    state,
                    json!({"name": "NewShare", "volume": "volume1"}),
                )
                .unwrap();
                state.acl.get_mut(&11).unwrap()[0].access = AclAccess::Deny;
                state.revision += 1;
            },
        ),
        ("approval commit", false, |_, state| {
            state.approvals.push(ApprovalRecord {
                token_digest: "00".repeat(32),
                nonce: "01".repeat(16),
                kg: 1,
                approved_by: "fixture".into(),
                approved_at: 1,
                exp: 10,
            });
            state.revision += 1;
        }),
        ("unrelated nonce consumption", false, |_, state| {
            state.consumed_nonces.push(ConsumedNonce {
                nonce: "02".repeat(16),
                exp: 10,
            });
            state.revision += 1;
        }),
        ("reordered shares and permissions", false, |_, state| {
            state.shares.reverse();
            state.acl.get_mut(&10).unwrap().reverse();
        }),
    ];
    let api = Harness::new();
    let baseline = MemoryState::v2();
    let fingerprint = |state: &MemoryState| {
        api.plan("share.delete", state, json!({"name": "Media"}))
            .unwrap()
            .fingerprint
    };
    let original = fingerprint(&baseline);
    assert_eq!(
        original,
        "9016f6da0d376c2e3a7269f275ddfc4ced30f3432d0b5664c3644ab6e16d39b2"
    );
    for &(description, should_change, change) in cases {
        let mut state = baseline.clone();
        change(&api, &mut state);
        assert_eq!(
            fingerprint(&state) != original,
            should_change,
            "{description}"
        );
    }
}
