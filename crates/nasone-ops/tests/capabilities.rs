use nasone_core::backend::{
    Backend, BackendInfo, Txn, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{Revision, Share, ShareV2, StateProbe};
use nasone_core::envelope::{DataLoss, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{Actor, ActorKind, Ctx, FixedClock, Via};
use nasone_core::policy::Profile;
use nasone_core::registry::{CapabilityDescriptor, CapabilityKind, Handler, Registry, Risk};
use serde_json::json;

struct ProbeBackend(StateProbe);

impl Backend for ProbeBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "test",
            simulated: true,
            supported: &["system.info", "share.list", "share.create"],
        }
    }

    fn probe(&self) -> StateProbe {
        self.0.clone()
    }

    fn init(&self, _: &str) -> Result<Revision, NasError> {
        panic!("operations must not initialize a backend")
    }

    fn read(&self, _: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        panic!("handlers must use the supplied view")
    }

    fn write(&self, _: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        panic!("handlers must use the supplied transaction")
    }
}

#[derive(Default)]
struct MemoryView {
    shares: Vec<ShareV2>,
    stage_error: Option<NasError>,
}

impl View for MemoryView {
    fn revision(&self) -> Revision {
        3
    }

    fn shares(&self) -> &[Share] {
        &[]
    }

    fn volume_exists(&self, name: &str) -> bool {
        name == "volume1"
    }

    fn schema_version(&self) -> u32 {
        2
    }

    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.shares)
    }
}

impl Txn for MemoryView {
    fn create_share(&mut self, _: Share) -> Result<(), NasError> {
        panic!("v2 handlers must stage a share with a UID")
    }

    fn create_share_v2(&mut self, input: Share) -> Result<ShareV2, NasError> {
        if let Some(error) = self.stage_error.take() {
            return Err(error);
        }
        let share = ShareV2 {
            uid: self.shares.len() as u64 + 1,
            name: input.name,
            volume: input.volume,
            description: input.description,
        };
        self.shares.push(share.clone());
        Ok(share)
    }
}

fn registry() -> Registry {
    let mut registry = Registry::new();
    nasone_ops::register_all(&mut registry).expect("register built-in operations");
    registry
}

fn context<'a>(backend: &'a dyn Backend, profile: &'a Profile, clock: &'a FixedClock) -> Ctx<'a> {
    Ctx {
        backend,
        profile,
        actor: Actor::new(ActorKind::Agent, "ops-test", Via::Cli),
        request_id: "ops-test".into(),
        clock,
    }
}

#[test]
fn registers_exact_capabilities_with_strict_inputs_and_cli_projection() {
    let registry = registry();
    let ids: Vec<_> = registry.iter().map(|cap| cap.id()).collect();
    assert_eq!(
        ids,
        [
            "group.create",
            "group.delete",
            "group.get",
            "group.list",
            "group.member.add",
            "group.member.remove",
            "job.cancel",
            "job.get",
            "job.list",
            "job.settle",
            "share.create",
            "share.delete",
            "share.get",
            "share.list",
            "share.permission.effective",
            "share.permission.get",
            "share.permission.set",
            "share.update",
            "storage.disk.get",
            "storage.disk.list",
            "storage.pool.create",
            "storage.pool.delete",
            "storage.pool.get",
            "storage.pool.list",
            "storage.pool.repair",
            "storage.smart.get",
            "storage.smart.test",
            "storage.volume.create",
            "storage.volume.delete",
            "storage.volume.get",
            "storage.volume.list",
            "system.info",
            "user.create",
            "user.delete",
            "user.get",
            "user.list",
            "user.password.set",
        ]
    );
    let create = registry.get("share.create").unwrap();
    assert_eq!(create.spec().risk, Risk::Write);
    assert!(!create.spec().idempotent);
    assert_eq!(create.spec().positional, ["name"]);
    assert_eq!(create.cli_path(), ["share", "create"]);
    assert_eq!(create.mcp_tool(), "nas_share_create");
    assert!(
        create
            .fields()
            .iter()
            .any(|field| field.flags() == ["--volume"])
    );
    assert!(matches!(create.handler(), Some(Handler::Write(_))));

    let password = registry.get("user.password.set").unwrap();
    assert_eq!(password.spec().risk, Risk::Admin);
    assert_eq!(password.cli_path(), ["user", "password", "set"]);
    assert!(password.has_secret_input());
    assert!(
        password
            .fields()
            .iter()
            .any(|field| field.name == "password" && field.secret)
    );
    assert!(!registry.get("user.create").unwrap().has_secret_input());

    for (id, input) in [
        ("system.info", json!({"extra": true})),
        ("share.list", json!({"extra": true})),
        ("share.create", json!({"name": "CON", "volume": "volume1"})),
        ("share.create", json!({"name": "../a", "volume": "volume1"})),
        ("share.create", json!({"name": "media"})),
        (
            "share.create",
            json!({"name": "media", "volume": "volume1", "extra": true}),
        ),
    ] {
        assert_eq!(
            registry.prepare_input(id, input).unwrap_err().code,
            ErrorCode::Validation
        );
    }
    let preview = registry
        .prepare_input(
            "share.create",
            json!({"name": "media", "volume": "volume1", "dry_run": true}),
        )
        .unwrap();
    assert_eq!(preview.0, json!({"name": "media", "volume": "volume1"}));
    assert_eq!(preview.1.dry_run, Some(true));
}

#[test]
fn registry_collision_leaves_existing_registrations_intact() {
    let reference = registry();
    let create = reference.get("share.create").unwrap();
    let mut registry = Registry::new();
    registry
        .register_descriptor(CapabilityDescriptor::new::<Share, ShareV2>(
            *create.spec(),
            CapabilityKind::Write,
        ))
        .unwrap();

    assert!(nasone_ops::register_all(&mut registry).is_err());
    assert_eq!(registry.len(), 1);
    assert!(registry.get("share.create").unwrap().handler().is_none());
}

#[test]
fn system_probe_reports_status_without_reading_state() {
    let registry = registry();
    let cap = registry.get("system.info").unwrap();
    assert_eq!(cap.spec().risk, Risk::Read);
    let Some(Handler::Probe(handler)) = cap.handler() else {
        panic!("expected executable probe");
    };
    let profile = Profile::builtin_default();
    let clock = FixedClock::from_unix_ms(0);
    for (state, wire_state) in [
        (StateProbe::Missing, json!({"status": "missing"})),
        (
            StateProbe::Healthy { revision: 3 },
            json!({"status": "healthy", "revision": 3}),
        ),
        (
            StateProbe::Corrupt {
                reason: "invalid".into(),
            },
            json!({"status": "corrupt", "reason": "invalid"}),
        ),
    ] {
        let backend = ProbeBackend(state);
        let cx = context(&backend, &profile, &clock);
        let data = handler.run(&cx, &json!({})).unwrap();
        assert_eq!(
            data,
            json!({
                "version": env!("CARGO_PKG_VERSION"),
                "platform": std::env::consts::OS,
                "backend": "test",
                "simulated": true,
                "state": wire_state,
            })
        );
    }
}

#[test]
fn create_plans_then_stages_and_list_returns_the_share() {
    let registry = registry();
    let Some(Handler::Write(create)) = registry.get("share.create").unwrap().handler() else {
        panic!("expected executable write");
    };
    let Some(Handler::Read(list)) = registry.get("share.list").unwrap().handler() else {
        panic!("expected executable read");
    };
    let backend = ProbeBackend(StateProbe::Healthy { revision: 3 });
    let profile = Profile::builtin_default();
    let clock = FixedClock::from_unix_ms(0);
    let cx = context(&backend, &profile, &clock);
    let mut view = MemoryView::default();
    let input = json!({"name": "Media", "volume": "volume1"});
    let target = ResourceRef::new("share", "Media");
    let plan = create.plan(&cx, &view, &input).unwrap();
    assert_eq!(plan.steps.len(), 1);
    assert_eq!(plan.steps[0].action, "create");
    assert_eq!(plan.steps[0].target, target);
    assert_eq!(plan.affected, [target]);
    assert_eq!(plan.data_loss, DataLoss::None);
    assert!(!plan.reversible);
    assert_eq!(
        plan.fingerprint,
        create.plan(&cx, &view, &input).unwrap().fingerprint
    );
    assert_eq!(
        list.read(&cx, &view, &json!({})).unwrap(),
        json!({"shares": []})
    );

    let created = create.apply(&cx, &mut view, &input).unwrap();
    assert_eq!(
        created,
        json!({"uid": 1, "name": "Media", "volume": "volume1", "description": null})
    );
    assert_eq!(
        list.read(&cx, &view, &json!({})).unwrap(),
        json!({"shares": [created]})
    );
}

#[test]
fn write_plan_checks_duplicate_and_volume_and_apply_propagates_staging_failure() {
    let registry = registry();
    let Some(Handler::Write(create)) = registry.get("share.create").unwrap().handler() else {
        panic!("expected executable write");
    };
    let backend = ProbeBackend(StateProbe::Healthy { revision: 3 });
    let profile = Profile::builtin_default();
    let clock = FixedClock::from_unix_ms(0);
    let cx = context(&backend, &profile, &clock);
    let mut view = MemoryView::default();
    let share = json!({"name": "Media", "volume": "volume1", "description": "Photos"});
    create.apply(&cx, &mut view, &share).unwrap();

    for (input, expected) in [
        (
            json!({"name": "mEdIa", "volume": "volume1"}),
            ErrorCode::AlreadyExists,
        ),
        (
            json!({"name": "unused", "volume": "missing"}),
            ErrorCode::NotFound,
        ),
    ] {
        assert_eq!(create.plan(&cx, &view, &input).unwrap_err().code, expected);
    }
    assert_eq!(view.shares.len(), 1);

    let input = json!({"name": "unused", "volume": "volume1"});
    create.plan(&cx, &view, &input).unwrap();
    view.stage_error = Some(NasError::backend("test staging error"));
    assert_eq!(
        create.apply(&cx, &mut view, &input).unwrap_err().code,
        ErrorCode::Backend
    );
    assert_eq!(view.shares.len(), 1);
}
