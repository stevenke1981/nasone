//! F-04: `LocalInvoker` pipeline against an in-memory backend
//! (ADR-001 §5.1–5.3, first-batch scope).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use nasone_core::backend::{
    Backend, BackendInfo, StateProbe, Txn, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{Revision, Share, ShareName, SystemInfo};
use nasone_core::envelope::{DataLoss, Envelope, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{
    Actor, ActorKind, Approval, AuditSink, Ctx, FixedClock, InvokeRequest, Invoker, LocalInvoker,
    Via,
};
use nasone_core::policy::{Profile, ResolvedProfile};
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ProbeCapability, ReadCapability, Registry, Risk, Stability,
    WriteCapability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

// ---------------------------------------------------------------------------
// In-memory backend
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct MemState {
    revision: Revision,
    shares: Vec<Share>,
    volumes: Vec<String>,
}

impl View for MemState {
    fn revision(&self) -> Revision {
        self.revision
    }
    fn shares(&self) -> &[Share] {
        &self.shares
    }
    fn volume_exists(&self, name: &str) -> bool {
        self.volumes.iter().any(|v| v == name)
    }
}

impl Txn for MemState {
    fn create_share(&mut self, share: Share) -> Result<(), NasError> {
        let key = share.name.comparison_key();
        if self.shares.iter().any(|s| s.name.comparison_key() == key) {
            return Err(NasError::already_exists(format!(
                "share `{}` exists",
                share.name
            )));
        }
        self.shares.push(share);
        Ok(())
    }
}

#[derive(Default)]
struct MemorySink {
    records: Mutex<Vec<Map<String, Value>>>,
}

impl AuditSink for MemorySink {
    fn append(&self, record: &Map<String, Value>) -> Result<(), NasError> {
        lock(&self.records).push(record.clone());
        Ok(())
    }
}

struct FailingSink;

impl AuditSink for FailingSink {
    fn append(&self, _: &Map<String, Value>) -> Result<(), NasError> {
        Err(NasError::backend("disk full (injected)"))
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

const SUPPORTED: &[&str] = &[
    "system.info",
    "share.list",
    "share.create",
    "share.wipe",
    "system.reset",
];

struct MemBackend {
    state: Mutex<MemState>,
    sink: Arc<dyn AuditSink>,
    commits: AtomicUsize,
    supported: &'static [&'static str],
}

impl MemBackend {
    fn new(sink: Arc<dyn AuditSink>) -> Self {
        Self {
            state: Mutex::new(MemState {
                revision: 0,
                shares: Vec::new(),
                volumes: vec!["volume1".into()],
            }),
            sink,
            commits: AtomicUsize::new(0),
            supported: SUPPORTED,
        }
    }

    fn snapshot(&self) -> MemState {
        lock(&self.state).clone()
    }
}

impl Backend for MemBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "memory",
            simulated: true,
            supported: self.supported,
        }
    }

    fn probe(&self) -> StateProbe {
        StateProbe::Healthy {
            revision: lock(&self.state).revision,
        }
    }

    fn init(&self, _seed: &str) -> Result<Revision, NasError> {
        Err(NasError::already_exists("state exists"))
    }

    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        let state = lock(&self.state);
        f(&*state)
    }

    fn write(&self, attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        let mut state = lock(&self.state);
        match attempt {
            WriteAttempt::DryRun(f) => {
                f(&*state).map_err(WriteError::Uncommitted)?;
                Ok(WriteOutcome::Planned(state.revision))
            }
            WriteAttempt::Commit { apply, audit } => {
                let mut txn = state.clone();
                apply(&mut txn).map_err(WriteError::Uncommitted)?;
                txn.revision += 1;
                let revision = txn.revision;
                *state = txn;
                self.commits.fetch_add(1, Ordering::SeqCst);
                let committed = |source| WriteError::Committed { revision, source };
                let record = audit(revision).map_err(committed)?;
                self.sink.append(&record).map_err(committed)?;
                Ok(WriteOutcome::Committed(revision))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Test capabilities
// ---------------------------------------------------------------------------

const fn spec(id: &'static str, risk: Risk, examples: &'static [Example]) -> CapabilitySpec {
    CapabilitySpec {
        id,
        summary: "test",
        description: "test",
        risk,
        idempotent: false,
        stability: Stability::Experimental,
        errors: &[],
        examples,
        positional: &[],
        tags: &[],
    }
}

const NO_ARGS: &[Example] = &[Example {
    title: "no args",
    args: "{}",
    note: "",
}];

struct SystemInfoCap;
impl ProbeCapability for SystemInfoCap {
    type Input = NoInput;
    type Output = SystemInfo;
    const SPEC: CapabilitySpec = spec("system.info", Risk::Read, NO_ARGS);
    fn run(&self, cx: &Ctx<'_>, _: NoInput) -> Result<SystemInfo, NasError> {
        let info = cx.backend.info();
        Ok(SystemInfo {
            version: "0.0.0".into(),
            platform: "test".into(),
            backend: info.kind.into(),
            simulated: info.simulated,
            state: cx.backend.probe(),
        })
    }
}

#[derive(Serialize, JsonSchema)]
struct ShareListOut {
    shares: Vec<Share>,
}

struct ShareList;
impl ReadCapability for ShareList {
    type Input = NoInput;
    type Output = ShareListOut;
    const SPEC: CapabilitySpec = spec("share.list", Risk::Read, NO_ARGS);
    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<ShareListOut, NasError> {
        Ok(ShareListOut {
            shares: view.shares().to_vec(),
        })
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShareCreateInput {
    name: ShareName,
    volume: String,
    description: Option<String>,
}

const CREATE_ARGS: &[Example] = &[Example {
    title: "create",
    args: r#"{"name":"media","volume":"volume1"}"#,
    note: "",
}];

fn create_plan(view: &dyn View, input: &ShareCreateInput) -> Result<Plan, NasError> {
    if !view.volume_exists(&input.volume) {
        return Err(NasError::not_found(format!(
            "volume `{}` not found",
            input.volume
        )));
    }
    let key = input.name.comparison_key();
    if view.shares().iter().any(|s| s.name.comparison_key() == key) {
        return Err(NasError::already_exists(format!(
            "share `{}` already exists",
            input.name
        )));
    }
    let target = ResourceRef::new("share", input.name.as_str());
    Ok(Plan {
        steps: vec![PlanStep {
            action: "create".into(),
            target: target.clone(),
            description: format!("create share {}", input.name),
        }],
        affected: vec![target],
        data_loss: DataLoss::None,
        reversible: true,
        fingerprint: format!("rev{}:{key}", view.revision()),
    })
}

struct ShareCreate;
impl WriteCapability for ShareCreate {
    type Input = ShareCreateInput;
    type Output = Share;
    const SPEC: CapabilitySpec = spec("share.create", Risk::Write, CREATE_ARGS);
    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &ShareCreateInput,
    ) -> Result<Plan, NasError> {
        create_plan(view, input)
    }
    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: ShareCreateInput,
    ) -> Result<Share, NasError> {
        let share = Share {
            name: input.name,
            volume: input.volume,
            description: input.description,
        };
        txn.create_share(share.clone())?;
        Ok(share)
    }
}

/// Defines a write capability with a high risk that must never run.
macro_rules! forbidden_cap {
    ($ty:ident, $id:literal, $risk:expr) => {
        struct $ty;
        impl WriteCapability for $ty {
            type Input = NoInput;
            type Output = NoInput;
            const SPEC: CapabilitySpec = spec($id, $risk, NO_ARGS);
            fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &NoInput) -> Result<Plan, NasError> {
                Err(NasError::internal("must not plan"))
            }
            fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: NoInput) -> Result<NoInput, NasError> {
                Err(NasError::internal("must not apply"))
            }
        }
    };
}
forbidden_cap!(ShareWipe, "share.wipe", Risk::Destructive);
forbidden_cap!(SystemReset, "system.reset", Risk::Admin);

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn registry() -> Arc<Registry> {
    let mut r = Registry::new();
    r.register_probe(SystemInfoCap).expect("system.info");
    r.register_read(ShareList).expect("share.list");
    r.register_write(ShareCreate).expect("share.create");
    r.register_write(ShareWipe).expect("share.wipe");
    r.register_write(SystemReset).expect("system.reset");
    Arc::new(r)
}

fn resolved(profile: Profile) -> ResolvedProfile {
    ResolvedProfile {
        profile,
        config_error: None,
    }
}

struct Harness {
    backend: Arc<MemBackend>,
    sink: Arc<MemorySink>,
    invoker: LocalInvoker,
}

fn harness_with(profile: ResolvedProfile, max_risk: Risk) -> Harness {
    let sink = Arc::new(MemorySink::default());
    let backend = Arc::new(MemBackend::new(sink.clone()));
    let invoker = LocalInvoker::new(registry(), backend.clone(), profile)
        .with_max_risk(max_risk)
        .with_clock(Arc::new(FixedClock::from_unix_ms(1_796_605_323_004)));
    Harness {
        backend,
        sink,
        invoker,
    }
}

fn harness() -> Harness {
    harness_with(resolved(Profile::builtin_default()), Risk::Write)
}

fn actor() -> Actor {
    Actor::new(ActorKind::Agent, "tester", Via::Mcp)
}

fn call(h: &Harness, id: &str, input: Value) -> Envelope {
    let env = h.invoker.invoke(InvokeRequest::new(id, input, actor()));
    env.check_invariants().expect("envelope invariants");
    env
}

fn create(h: &Harness, name: &str) -> Envelope {
    call(
        h,
        "share.create",
        json!({"name": name, "volume": "volume1"}),
    )
}

fn code(env: &Envelope) -> Option<ErrorCode> {
    env.error.as_ref().map(|e| e.code)
}

fn audit_count(h: &Harness) -> usize {
    lock(&h.sink.records).len()
}

fn assert_nothing_written(h: &Harness) {
    assert_eq!(h.backend.commits.load(Ordering::SeqCst), 0);
    assert_eq!(h.backend.snapshot().revision, 0);
    assert_eq!(audit_count(h), 0);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn write_success_commits_and_audits() {
    let h = harness();
    let env = create(&h, "Media");
    assert!(env.ok, "{env:?}");
    assert!(!env.dry_run);
    assert_eq!(
        env.data,
        Some(json!({"name": "Media", "volume": "volume1", "description": null}))
    );
    assert_eq!(env.meta.revision, Some(1));
    assert_eq!(env.meta.profile, "default");
    assert_eq!(env.meta.backend, "memory");
    assert!(env.meta.simulated);
    assert_eq!(env.exit_code(), 0);
    assert_eq!(h.backend.snapshot().revision, 1);

    let records = lock(&h.sink.records).clone();
    assert_eq!(records.len(), 1);
    let rec = Value::Object(records[0].clone());
    assert_eq!(rec["request_id"], json!(env.request_id));
    assert_eq!(rec["revision"], json!(1));
    assert_eq!(rec["capability"], json!("share.create"));
    assert_eq!(rec["risk"], json!("write"));
    assert_eq!(rec["profile"], json!("default"));
    assert_eq!(rec["dry_run"], json!(false));
    assert_eq!(rec["input"], json!({"name": "Media", "volume": "volume1"}));
    assert_eq!(
        rec["actor"],
        json!({"kind": "agent", "name": "tester", "via": "mcp"})
    );
    assert_eq!(rec["result"], json!({"ok": true, "code": null}));
    assert_eq!(rec["ts"], json!("2026-12-07T01:02:03.004Z"));

    let list = call(&h, "share.list", json!({}));
    assert!(list.ok);
    assert_eq!(list.meta.revision, Some(1));
    assert_eq!(
        list.data.as_ref().map(|d| d["shares"][0]["name"].clone()),
        Some(json!("Media"))
    );
    assert_eq!(audit_count(&h), 1, "reads never audit");
}

#[test]
fn request_ids_are_unique() {
    let h = harness();
    let a = call(&h, "share.list", json!({}));
    let b = call(&h, "share.list", json!({}));
    assert_ne!(a.request_id, b.request_id);
}

#[test]
fn probe_runs_without_state_revision() {
    let h = harness();
    let env = call(&h, "system.info", json!({}));
    assert!(env.ok, "{env:?}");
    assert_eq!(env.meta.revision, None);
    assert_eq!(
        env.data.as_ref().map(|d| d["state"]["status"].clone()),
        Some(json!("healthy"))
    );
    assert_nothing_written(&h);
}

#[test]
fn dry_run_returns_plan_and_writes_nothing() {
    let h = harness();
    let env = h.invoker.invoke(
        InvokeRequest::new(
            "share.create",
            json!({"name": "media", "volume": "volume1"}),
            actor(),
        )
        .with_dry_run(Some(true)),
    );
    env.check_invariants().expect("invariants");
    assert!(env.ok && env.dry_run);
    assert!(env.data.is_none());
    let plan = env.plan.expect("plan");
    assert_eq!(plan.confirmation, None, "write-level plans carry no token");
    assert_eq!(plan.affected, vec![ResourceRef::new("share", "media")]);
    assert_eq!(plan.data_loss, DataLoss::None);
    assert_eq!(env.meta.revision, Some(0));
    assert_nothing_written(&h);

    // dry_run carried inside the raw input is honoured too
    let env = call(
        &h,
        "share.create",
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
    );
    assert!(env.ok && env.dry_run && env.plan.is_some());
    assert_nothing_written(&h);

    // dry-run still reports domain errors from the plan
    create(&h, "media");
    let env = call(
        &h,
        "share.create",
        json!({"name": "MEDIA", "volume": "volume1", "dry_run": true}),
    );
    assert_eq!(code(&env), Some(ErrorCode::AlreadyExists));
    assert!(env.dry_run);
    assert_eq!(audit_count(&h), 1);
}

fn reason(env: &Envelope) -> Value {
    env.error
        .as_ref()
        .map(|e| e.details["reason"].clone())
        .unwrap_or(Value::Null)
}

#[test]
fn dry_run_on_read_is_rejected() {
    let h = harness();
    for v in [json!(true), json!(false)] {
        let env = call(&h, "share.list", json!({"dry_run": v}));
        assert_eq!(code(&env), Some(ErrorCode::Validation), "{v}");
        assert_eq!(reason(&env), json!("transport_field_not_supported"));
    }
    // as a request field: Some(true) and Some(false) are both rejected,
    // None is the only accepted value on read/probe (ADR-002 §9)
    for id in ["system.info", "share.list"] {
        for v in [Some(true), Some(false)] {
            let env = h
                .invoker
                .invoke(InvokeRequest::new(id, json!({}), actor()).with_dry_run(v));
            assert_eq!(code(&env), Some(ErrorCode::Validation), "{id} {v:?}");
            assert_eq!(reason(&env), json!("transport_field_not_supported"));
            assert_eq!(env.dry_run, v == Some(true));
        }
        let env = h
            .invoker
            .invoke(InvokeRequest::new(id, json!({}), actor()).with_dry_run(None));
        assert!(env.ok, "{id}");
        // MCP-style: explicit false survives from_raw_input and is rejected
        let req = InvokeRequest::from_raw_input(id, json!({"dry_run": false}), actor())
            .expect("well-typed");
        assert_eq!(req.dry_run, Some(false));
        let env = h.invoker.invoke(req);
        assert_eq!(reason(&env), json!("transport_field_not_supported"), "{id}");
    }
    assert_nothing_written(&h);
}

#[test]
fn dry_run_four_inputs_on_write() {
    // unspecified, false, true and null, both in the raw input and as a
    // request field (ADR-002 §9)
    let h = harness();
    let base = json!({"name": "media", "volume": "volume1"});
    let with = |v: Value| {
        let mut i = base.clone();
        if let Value::Object(o) = &mut i {
            o.insert("dry_run".into(), v);
        }
        i
    };
    let env = call(&h, "share.create", with(json!(true)));
    assert!(env.ok && env.dry_run);
    let env = h
        .invoker
        .invoke(InvokeRequest::new("share.create", base.clone(), actor()).with_dry_run(Some(true)));
    assert!(env.ok && env.dry_run);
    let env = call(&h, "share.create", with(Value::Null));
    assert_eq!(reason(&env), json!("type_mismatch"));
    assert_nothing_written(&h);
    // a conflicting pair never executes
    let env = h.invoker.invoke(
        InvokeRequest::new("share.create", with(json!(false)), actor()).with_dry_run(Some(true)),
    );
    assert_eq!(reason(&env), json!("transport_field_conflict"));
    assert!(env.dry_run);
    assert_nothing_written(&h);
    let env = call(&h, "share.create", with(json!(false)));
    assert!(env.ok && !env.dry_run);
    assert_eq!(audit_count(&h), 1);
    let env = h.invoker.invoke(
        InvokeRequest::new(
            "share.create",
            json!({"name": "other", "volume": "volume1"}),
            actor(),
        )
        .with_dry_run(None),
    );
    assert!(env.ok && !env.dry_run);
    assert_eq!(audit_count(&h), 2);
}

#[test]
fn reserved_input_fields_are_rejected() {
    let h = harness();
    for (field, v) in [
        ("approval", json!({"source": "terminal", "by": "me"})),
        ("approval", json!(true)),
        (
            "actor",
            json!({"kind": "human", "name": "me", "via": "cli"}),
        ),
        ("actor", Value::Null),
    ] {
        for id in ["share.create", "share.list", "share.wipe"] {
            let mut input = json!({"name": "media", "volume": "volume1"});
            if let Value::Object(o) = &mut input {
                o.insert(field.into(), v.clone());
            }
            let env = call(&h, id, input);
            assert_eq!(code(&env), Some(ErrorCode::Validation), "{id} {field}");
            assert_eq!(reason(&env), json!("reserved_field"), "{id} {field}");
        }
    }
    assert_nothing_written(&h);
}

#[test]
fn non_boolean_dry_run_never_executes() {
    let h = harness();
    for bad in [json!(null), json!(0), json!("false"), json!({})] {
        // CLI-style: raw input handed to the invoker
        let env = call(
            &h,
            "share.create",
            json!({"name": "media", "volume": "volume1", "dry_run": bad}),
        );
        assert_eq!(code(&env), Some(ErrorCode::Validation), "cli {bad}");
        assert_eq!(reason(&env), json!("type_mismatch"), "cli {bad}");
        // MCP-style: request built with from_raw_input
        let e = InvokeRequest::from_raw_input(
            "share.create",
            json!({"name": "media", "volume": "volume1", "dry_run": bad}),
            actor(),
        )
        .expect_err("from_raw_input rejects");
        assert_eq!(e.code, ErrorCode::Validation, "mcp {bad}");
        assert_eq!(e.details["reason"], json!("type_mismatch"), "mcp {bad}");
    }
    assert_nothing_written(&h);
}

#[test]
fn confirm_token_is_only_for_high_risk() {
    let h = harness();
    // in the raw input
    let env = call(
        &h,
        "share.create",
        json!({"name": "media", "volume": "volume1", "confirm_token": "tok"}),
    );
    assert_eq!(code(&env), Some(ErrorCode::Validation));
    assert_eq!(reason(&env), json!("transport_field_not_supported"));
    // via from_raw_input (MCP path) and as a request field
    let req = InvokeRequest::from_raw_input(
        "share.create",
        json!({"name": "media", "volume": "volume1", "confirm_token": "tok"}),
        actor(),
    )
    .expect("well-typed");
    assert_eq!(req.confirm_token.as_deref(), Some("tok"));
    let env = h.invoker.invoke(req);
    env.check_invariants().expect("invariants");
    assert_eq!(reason(&env), json!("transport_field_not_supported"));
    let mut req = InvokeRequest::new("share.list", json!({}), actor());
    req.confirm_token = Some("tok".into());
    let env = h.invoker.invoke(req);
    assert_eq!(reason(&env), json!("transport_field_not_supported"));
    assert_nothing_written(&h);
}

#[test]
fn explicit_false_dry_run_executes_write() {
    let h = harness();
    let env = call(
        &h,
        "share.create",
        json!({"name": "media", "volume": "volume1", "dry_run": false}),
    );
    assert!(env.ok && !env.dry_run, "{env:?}");
    assert_eq!(env.meta.revision, Some(1));
}

#[test]
fn already_exists_is_case_insensitive_and_uncommitted() {
    let h = harness();
    assert!(create(&h, "Media").ok);
    let env = create(&h, "media");
    assert_eq!(code(&env), Some(ErrorCode::AlreadyExists));
    assert_eq!(env.exit_code(), 4);
    assert_eq!(h.backend.snapshot().revision, 1);
    assert_eq!(h.backend.commits.load(Ordering::SeqCst), 1);
    assert_eq!(audit_count(&h), 1);
}

#[test]
fn missing_volume_is_not_found() {
    let h = harness();
    let env = call(
        &h,
        "share.create",
        json!({"name": "media", "volume": "nope"}),
    );
    assert_eq!(code(&env), Some(ErrorCode::NotFound));
    assert_nothing_written(&h);
}

#[test]
fn validation_errors_write_nothing() {
    let h = harness();
    for input in [
        json!({"name": "media", "volume": "volume1", "bogus": 1}),
        json!({"name": "CON", "volume": "volume1"}),
        json!({"name": "../x", "volume": "volume1"}),
        json!({"name": 5, "volume": "volume1"}),
        json!({"volume": "volume1"}),
        json!({"name": "media", "volume": "volume1", "dry_run": "yes"}),
        json!(["media"]),
    ] {
        let env = call(&h, "share.create", input.clone());
        assert_eq!(code(&env), Some(ErrorCode::Validation), "{input}");
        assert_eq!(env.exit_code(), 2);
    }
    assert_nothing_written(&h);
}

#[test]
fn unknown_capability_is_not_found() {
    let h = harness();
    let env = call(&h, "share.nope", json!({}));
    assert_eq!(code(&env), Some(ErrorCode::NotFound));
    assert_eq!(env.exit_code(), 3);
}

#[test]
fn process_max_risk_read_denies_direct_write_calls() {
    // `--max-risk read`: share.create would not be listed by tools/list, but a
    // direct call by name still goes through the policy and is refused.
    let h = harness_with(resolved(Profile::builtin_default()), Risk::Read);
    let env = create(&h, "media");
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert_eq!(env.exit_code(), 5);
    assert_eq!(
        env.error.as_ref().map(|e| e.details["rule"].clone()),
        Some(json!("process.max_risk"))
    );
    // dry-run is denied as well, reads still work
    let env = call(
        &h,
        "share.create",
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
    );
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert!(call(&h, "share.list", json!({})).ok);
    assert_nothing_written(&h);
}

#[test]
fn profile_rules_deny() {
    let ro = harness_with(resolved(Profile::builtin_read_only("ro")), Risk::Write);
    let env = create(&ro, "media");
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert_eq!(env.meta.profile, "ro");
    assert_nothing_written(&ro);

    let deny = Profile {
        deny: vec!["share.*".into()],
        ..Profile::builtin_default()
    };
    let h = harness_with(resolved(deny), Risk::Write);
    let env = call(&h, "share.list", json!({}));
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert!(call(&h, "system.info", json!({})).ok);
}

#[test]
fn config_fallback_refuses_writes_with_e_config() {
    let h = harness_with(
        ResolvedProfile {
            profile: Profile::builtin_read_only("default"),
            config_error: Some(NasError::config("bad toml at line 3")),
        },
        Risk::Write,
    );
    let env = create(&h, "media");
    assert_eq!(code(&env), Some(ErrorCode::Config));
    assert_eq!(
        env.error.as_ref().map(|e| e.details["cause"].clone()),
        Some(json!("bad toml at line 3"))
    );
    assert!(call(&h, "share.list", json!({})).ok);
    assert_nothing_written(&h);
}

#[test]
fn unsupported_capability_on_backend() {
    let sink = Arc::new(MemorySink::default());
    let mut backend = MemBackend::new(sink);
    backend.supported = &["system.info"];
    let invoker = LocalInvoker::new(
        registry(),
        Arc::new(backend),
        resolved(Profile::builtin_default()),
    );
    let env = invoker.invoke(InvokeRequest::new("share.list", json!({}), actor()));
    assert_eq!(code(&env), Some(ErrorCode::Unsupported));
}

/// A first-batch backend (no `write_v2`) cannot run the ADR-002 §4.4
/// verdict: high-risk capabilities fail closed with `E_UNSUPPORTED` after
/// the policy, whatever token or approval the request carries. The full
/// verdict is tested against a v2 backend in `l201_verdict.rs`.
#[test]
fn high_risk_fails_closed_on_a_first_batch_backend() {
    let admin = Profile {
        max_risk: Risk::Admin,
        ..Profile::builtin_default()
    };
    let h = harness_with(resolved(admin), Risk::Admin);
    // syntactically valid (a 32-byte MAC), so it reaches the backend
    let tok = format!("nt1.eA.{}", nasone_core::token::b64url_encode(&[0; 32]));
    for id in ["share.wipe", "system.reset"] {
        let reqs = [
            InvokeRequest::new(id, json!({}), actor()),
            InvokeRequest::new(id, json!({}), actor()).with_dry_run(Some(false)),
            InvokeRequest::new(id, json!({}), actor()).with_dry_run(Some(true)),
            InvokeRequest::new(id, json!({}), actor()).with_confirm_token(&tok),
            InvokeRequest::new(id, json!({}), actor())
                .with_confirm_token(&tok)
                .with_approval(Approval::terminal("alice")),
        ];
        for req in reqs {
            let env = h.invoker.invoke(req);
            env.check_invariants().expect("invariants");
            assert!(env.plan.is_none());
            assert_eq!(code(&env), Some(ErrorCode::Unsupported), "{id}: {env:?}");
        }
    }
    // the profile and process limits still apply first
    let h = harness();
    let env = call(&h, "share.wipe", json!({}));
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert_nothing_written(&h);
}

#[test]
fn audit_failure_after_commit_is_partial() {
    let backend = Arc::new(MemBackend::new(Arc::new(FailingSink)));
    let invoker = LocalInvoker::new(
        registry(),
        backend.clone(),
        resolved(Profile::builtin_default()),
    );
    let env = invoker.invoke(InvokeRequest::new(
        "share.create",
        json!({"name": "media", "volume": "volume1"}),
        actor(),
    ));
    env.check_invariants().expect("invariants");
    let err = env.error.clone().expect("error");
    assert_eq!(err.code, ErrorCode::Partial);
    assert!(!err.retryable);
    assert_eq!(env.exit_code(), 10);
    assert_eq!(err.details["committed"], json!(true));
    assert_eq!(err.details["revision"], json!(1));
    assert_eq!(err.details["request_id"], json!(env.request_id));
    assert_eq!(err.details["cause"]["code"], json!("E_BACKEND"));
    assert_eq!(env.meta.revision, Some(1));
    // the change is committed exactly once and is visible; nothing retried it
    assert_eq!(backend.commits.load(Ordering::SeqCst), 1);
    let state = backend.snapshot();
    assert_eq!(state.revision, 1);
    assert_eq!(state.shares.len(), 1);
    let list = invoker.invoke(InvokeRequest::new("share.list", json!({}), actor()));
    assert_eq!(
        list.data.map(|d| d["shares"][0]["name"].clone()),
        Some(json!("media"))
    );
}

#[test]
fn catalog_from_backend_info() {
    let h = harness();
    let mut backend = MemBackend::new(h.sink.clone());
    backend.supported = &["share.list"];
    let cat = h.invoker.registry().catalog(&backend.info());
    assert_eq!(cat.backend.kind, "memory");
    let list = cat
        .capabilities
        .iter()
        .find(|c| c.id == "share.list")
        .expect("share.list");
    assert_eq!(list.availability.get("memory"), Some(&true));
    let create = cat
        .capabilities
        .iter()
        .find(|c| c.id == "share.create")
        .expect("share.create");
    assert_eq!(create.availability.get("memory"), Some(&false));
}
