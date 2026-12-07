//! L2-01: the `LocalInvoker` verdict of ADR-002 §4.4 against an in-memory
//! v2 backend: the whole §4.2 reason table, the step order, the refusal
//! audit of §6.4 and the commit/recovery semantics of §6.2.

mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nasone_core::audit::TailStatus;
use nasone_core::backend::Txn;
use nasone_core::backend::{ApprovalRecord, ConsumedNonce, View};
use nasone_core::canon;
use nasone_core::domain::{AclAccess, AclEntry, Name, Principal, ShareInput, ShareV2};
use nasone_core::envelope::{DataLoss, Envelope, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{
    Actor, ActorKind, Approval, Clock, Ctx, InvokeRequest, Invoker, LocalInvoker, Via,
};
use nasone_core::policy::{Profile, ResolvedProfile};
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, Registry, Risk, Stability, WriteCapability,
};
use nasone_core::token::{self, TokenKey};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use support::mem_v2::{AppendFault, KeyFile, MemV2, initial_key};

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

/// Effective "now" of the tests, in Unix seconds.
const T0: u64 = 1_796_605_323;

/// A settable clock shared by the invoker and backend hooks.
#[derive(Default)]
struct TestClock(AtomicU64);

impl TestClock {
    fn at(secs: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(secs * 1000)))
    }
    fn set(&self, secs: u64) {
        self.0.store(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------
// Test capabilities
// ---------------------------------------------------------------------------

const fn spec(id: &'static str, risk: Risk, idempotent: bool) -> CapabilitySpec {
    CapabilitySpec {
        id,
        summary: "test",
        description: "test",
        risk,
        idempotent,
        stability: Stability::Experimental,
        errors: &[],
        examples: NAME_ARGS,
        positional: &[],
        tags: &[],
    }
}

const NAME_ARGS: &[Example] = &[Example {
    title: "by name",
    args: r#"{"name":"media"}"#,
    note: "",
}];

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct NameInput {
    name: Name,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    name: Name,
    volume: String,
    description: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UpdateInput {
    name: Name,
    description: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct Deleted {
    deleted: String,
    uid: u64,
}

fn find(view: &dyn View, name: &Name) -> Result<ShareV2, NasError> {
    let key = name.comparison_key();
    view.shares_v2()?
        .iter()
        .find(|s| s.name.comparison_key() == key)
        .cloned()
        .ok_or_else(|| NasError::not_found(format!("share `{name}` not found")))
}

fn fp(cap: &str, target: &Value, dependents: &Value) -> String {
    canon::fingerprint(cap, target, dependents).unwrap_or_default()
}

fn step(action: &str, kind: &str, id: &str) -> PlanStep {
    PlanStep {
        action: action.into(),
        target: ResourceRef::new(kind, id),
        description: format!("{action} {kind} {id}"),
    }
}

struct ShareCreate;
impl WriteCapability for ShareCreate {
    type Input = CreateInput;
    type Output = ShareV2;
    const SPEC: CapabilitySpec = CapabilitySpec {
        examples: &[Example {
            title: "create",
            args: r#"{"name":"media","volume":"volume1"}"#,
            note: "",
        }],
        ..spec("share.create", Risk::Write, false)
    };
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &CreateInput) -> Result<Plan, NasError> {
        if !view.volume_exists(&i.volume) {
            return Err(NasError::not_found("volume not found"));
        }
        if find(view, &i.name).is_ok() {
            return Err(NasError::already_exists("share exists"));
        }
        let target =
            json!({"name": i.name.as_str(), "volume": i.volume, "description": i.description});
        Ok(Plan {
            steps: vec![step("create", "share", i.name.as_str())],
            affected: vec![ResourceRef::new("share", i.name.as_str())],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: fp("share.create", &target, &json!([])),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: CreateInput) -> Result<ShareV2, NasError> {
        txn.create_share_v2(ShareInput {
            name: i.name,
            volume: i.volume,
            description: i.description,
        })
    }
}

struct ShareUpdate;
impl WriteCapability for ShareUpdate {
    type Input = UpdateInput;
    type Output = ShareV2;
    const SPEC: CapabilitySpec = spec("share.update", Risk::Write, true);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &UpdateInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        let steps = if share.description == i.description {
            Vec::new()
        } else {
            vec![step("update", "share", share.name.as_str())]
        };
        Ok(Plan {
            steps,
            affected: vec![ResourceRef::new("share", share.name.as_str())],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: fp("share.update", &json!(share), &json!([])),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: UpdateInput) -> Result<ShareV2, NasError> {
        let share = find(&*txn, &i.name)?;
        txn.update_share(share.uid, i.description)
    }
}

fn delete_plan(view: &dyn View, name: &Name) -> Result<Plan, NasError> {
    let share = find(view, name)?;
    let mut acl = view.share_acl(share.uid)?.to_vec();
    acl.sort_by_key(|e| match e.principal {
        Principal::User(u) | Principal::Group(u) => u,
    });
    let mut steps = vec![step("delete", "share", share.name.as_str())];
    for e in &acl {
        let id = match e.principal {
            Principal::User(u) => format!("{}/user:{u}", share.name),
            Principal::Group(g) => format!("{}/group:{g}", share.name),
        };
        steps.push(step("remove", "permission", &id));
    }
    Ok(Plan {
        steps,
        affected: vec![ResourceRef::new("share", share.name.as_str())],
        data_loss: DataLoss::Certain,
        reversible: false,
        fingerprint: fp("share.delete", &json!(share), &json!(acl)),
    })
}

struct ShareDelete;
impl WriteCapability for ShareDelete {
    type Input = NameInput;
    type Output = Deleted;
    const SPEC: CapabilitySpec = spec("share.delete", Risk::Destructive, false);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        delete_plan(view, &i.name)
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: NameInput) -> Result<Deleted, NasError> {
        let share = find(&*txn, &i.name)?;
        txn.delete_share(share.uid)?;
        Ok(Deleted {
            deleted: share.name.to_string(),
            uid: share.uid,
        })
    }
}

/// Admin and idempotent: sets the description to `sealed`.
struct ShareSeal;
impl WriteCapability for ShareSeal {
    type Input = NameInput;
    type Output = ShareV2;
    const SPEC: CapabilitySpec = spec("share.seal", Risk::Admin, true);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        let steps = if share.description.as_deref() == Some("sealed") {
            Vec::new()
        } else {
            vec![step("update", "share", share.name.as_str())]
        };
        Ok(Plan {
            steps,
            affected: vec![ResourceRef::new("share", share.name.as_str())],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: fp("share.seal", &json!(share), &json!([])),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: NameInput) -> Result<ShareV2, NasError> {
        let share = find(&*txn, &i.name)?;
        txn.update_share(share.uid, Some("sealed".into()))
    }
}

/// A destructive plan too large to fit in a token.
struct ShareHuge;
impl WriteCapability for ShareHuge {
    type Input = NameInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = spec("share.huge", Risk::Destructive, false);
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        let steps = (0..400)
            .map(|n| step("remove", "permission", &format!("{}/user:{n}", i.name)))
            .collect();
        Ok(Plan {
            steps,
            affected: vec![ResourceRef::new("share", i.name.as_str())],
            data_loss: DataLoss::Certain,
            reversible: false,
            fingerprint: fp("share.huge", &json!(i.name.as_str()), &json!([])),
        })
    }
    fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: NameInput) -> Result<NoInput, NasError> {
        Err(NasError::internal("never applied"))
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PasswordInput {
    name: Name,
    #[schemars(extend("x-nasone-secret" = true))]
    password: String,
}

struct PasswordSet;
impl WriteCapability for PasswordSet {
    type Input = PasswordInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = spec("user.password.set", Risk::Admin, false);
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, i: &PasswordInput) -> Result<Plan, NasError> {
        assert!(!i.password.is_empty());
        Ok(Plan {
            steps: vec![step("update", "user", i.name.as_str())],
            affected: vec![ResourceRef::new("user", i.name.as_str())],
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint: fp("user.password.set", &json!(i.name.as_str()), &json!([])),
        })
    }
    fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: PasswordInput) -> Result<NoInput, NasError> {
        Ok(NoInput {})
    }
}

const SUPPORTED: &[&str] = &[
    "share.create",
    "share.update",
    "share.delete",
    "share.seal",
    "share.huge",
    "user.password.set",
];

fn registry() -> Arc<Registry> {
    let mut r = Registry::new();
    r.register_write(ShareCreate).expect("share.create");
    r.register_write(ShareUpdate).expect("share.update");
    r.register_write(ShareDelete).expect("share.delete");
    r.register_write(ShareSeal).expect("share.seal");
    r.register_write(ShareHuge).expect("share.huge");
    r.register_write(PasswordSet).expect("user.password.set");
    Arc::new(r)
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nasone-l201-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
    fn write_config(&self, text: &str) {
        std::fs::write(self.0.join("config.toml"), text).expect("write config");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn admin_profile(name: &str) -> Profile {
    Profile {
        name: name.into(),
        max_risk: Risk::Admin,
        ..Profile::builtin_default()
    }
}

fn resolved(profile: Profile) -> ResolvedProfile {
    ResolvedProfile {
        profile,
        config_error: None,
    }
}

struct H {
    backend: Arc<MemV2>,
    clock: Arc<TestClock>,
    inv: LocalInvoker,
    config: Option<TempDir>,
    media: ShareV2,
}

fn invoker(backend: &Arc<MemV2>, clock: &Arc<TestClock>, profile: Profile) -> LocalInvoker {
    LocalInvoker::new(registry(), backend.clone(), resolved(profile))
        .with_max_risk(Risk::Admin)
        .with_clock(clock.clone())
        .with_os_user("alice")
}

/// Default (fixed) admin profile, a share `media` with two ACL entries.
fn h() -> H {
    let backend = Arc::new(MemV2::new(SUPPORTED));
    let media = backend.seed_share(
        "media",
        vec![
            AclEntry {
                principal: Principal::Group(90),
                access: AclAccess::Deny,
            },
            AclEntry {
                principal: Principal::User(70),
                access: AclAccess::Rw,
            },
        ],
    );
    let clock = TestClock::at(T0);
    let inv = invoker(&backend, &clock, admin_profile("default"));
    H {
        backend,
        clock,
        inv,
        config: None,
        media,
    }
}

/// Like [`h`] but the policy is re-read from a real `config.toml`.
fn h_config(text: &str) -> H {
    let mut h = h();
    let dir = TempDir::new("cfg");
    dir.write_config(text);
    h.inv = LocalInvoker::new(
        registry(),
        h.backend.clone(),
        resolved(Profile::builtin_default()),
    )
    .with_max_risk(Risk::Admin)
    .with_clock(h.clock.clone())
    .with_os_user("alice")
    .with_config_dir(&dir.0);
    h.config = Some(dir);
    h
}

fn cli() -> Actor {
    Actor::new(ActorKind::Human, "alice", Via::Cli)
}

fn mcp() -> Actor {
    Actor::new(ActorKind::Agent, "claude-code", Via::Mcp)
}

fn run(inv: &LocalInvoker, req: InvokeRequest) -> Envelope {
    let env = inv.invoke(req);
    env.check_invariants().expect("envelope invariants");
    env
}

fn dry_as(h: &H, actor: Actor, cap: &str, input: Value) -> Envelope {
    run(
        &h.inv,
        InvokeRequest::new(cap, input, actor).with_dry_run(Some(true)),
    )
}

fn dry(h: &H, cap: &str, input: Value) -> Envelope {
    dry_as(h, cli(), cap, input)
}

fn token_of(env: &Envelope) -> String {
    env.plan
        .as_ref()
        .and_then(|p| p.confirmation.as_ref())
        .map(|c| c.token.clone())
        .unwrap_or_else(|| panic!("no confirmation in {env:?}"))
}

fn issue(h: &H, cap: &str, input: Value) -> String {
    let env = dry(h, cap, input);
    assert!(env.ok, "{env:?}");
    token_of(&env)
}

fn exec_req(
    cap: &str,
    input: Value,
    token: Option<&str>,
    approval: Option<Approval>,
) -> InvokeRequest {
    let mut r = InvokeRequest::new(cap, input, cli());
    r.confirm_token = token.map(str::to_owned);
    r.approval = approval;
    r
}

fn exec(h: &H, cap: &str, input: Value, token: Option<&str>, approve: bool) -> Envelope {
    run(
        &h.inv,
        exec_req(
            cap,
            input,
            token,
            approve.then(|| Approval::terminal("alice")),
        ),
    )
}

fn code(env: &Envelope) -> Option<ErrorCode> {
    env.error.as_ref().map(|e| e.code)
}

fn reason(env: &Envelope) -> Option<String> {
    env.error
        .as_ref()
        .and_then(|e| e.reason().map(str::to_owned))
}

fn refused(env: &Envelope, c: ErrorCode, r: &str) {
    assert!(!env.ok, "{env:?}");
    assert_eq!(
        (code(env), reason(env).as_deref()),
        (Some(c), Some(r)),
        "{env:?}"
    );
    assert!(env.plan.is_none() && env.data.is_none());
}

fn warnings(env: &Envelope) -> Vec<String> {
    env.warnings.iter().map(|w| w.code.clone()).collect()
}

fn not_recorded_reason(env: &Envelope) -> Option<String> {
    env.warnings
        .iter()
        .find(|w| w.code == "W_REFUSAL_NOT_RECORDED")
        .map(|w| w.message.split(':').next().unwrap_or_default().to_owned())
}

fn refusals(h: &H) -> Vec<Value> {
    h.backend
        .audit_lines()
        .into_iter()
        .filter(|l| l["kind"] == "refusal")
        .collect()
}

fn kinds(h: &H) -> Vec<String> {
    h.backend
        .audit_lines()
        .iter()
        .map(|l| l["kind"].as_str().unwrap_or_default().to_owned())
        .collect()
}

fn media() -> Value {
    json!({"name": "media"})
}

/// The refusal added one line (on a valid tail) and changed nothing else.
fn assert_refusal_logged(h: &H, before: &(Vec<u8>, Vec<u8>), env: &Envelope) {
    let after = h.backend.files();
    assert_eq!(after.0, before.0, "state bytes changed");
    assert!(after.1.starts_with(&before.1), "audit rewritten");
    let added = &after.1[before.1.len()..];
    assert_eq!(added.iter().filter(|b| **b == b'\n').count(), 1);
    let line: Value = serde_json::from_slice(&added[..added.len() - 1]).expect("json line");
    assert_eq!(line["kind"], "refusal");
    let err = env.error.as_ref().expect("error");
    assert_eq!(line["result"]["code"], err.code.as_str());
    assert!(warnings(env).is_empty(), "{env:?}");
    assert_eq!(h.backend.tail(), TailStatus::Valid);
}

// ---------------------------------------------------------------------------
// Issue (dry-run)
// ---------------------------------------------------------------------------

#[test]
fn dry_run_issues_a_bound_token_and_writes_nothing() {
    let h = h();
    let before = h.backend.files();
    let env = dry(&h, "share.delete", media());
    assert!(env.ok && env.dry_run, "{env:?}");
    assert_eq!(h.backend.files(), before);
    let plan = env.plan.as_ref().expect("plan");
    let conf = plan.confirmation.as_ref().expect("confirmation");
    assert_eq!(conf.approve_command, format!("nas approve {}", conf.token));
    let payload = token::verify(&initial_key(), &conf.token).expect("verifies");
    assert_eq!(payload.cap, "share.delete");
    assert_eq!(payload.kg, 1);
    assert_eq!(payload.caller.via, Via::Cli);
    assert_eq!(payload.caller.os_user, "alice");
    assert_eq!(payload.profile, "default");
    assert_eq!(payload.iat, T0);
    assert_eq!(payload.exp, T0 + 600);
    assert_eq!(
        conf.expires_at,
        nasone_core::invoke::format_rfc3339_ms((T0 + 600) * 1000)
    );
    assert_eq!(payload.fp, plan.fingerprint);
    assert_eq!(
        payload.policy,
        token::policy_hash(&admin_profile("default"), Risk::Admin)
    );
    assert_eq!(
        payload.input_mac,
        token::input_mac(&initial_key(), &media()).expect("mac")
    );
    // summary: the delete step's target is affected; remove steps cascade
    assert_eq!(
        payload.summary.affected,
        vec![ResourceRef::new("share", "media")]
    );
    assert_eq!(
        payload.summary.removes,
        vec![
            ResourceRef::new("permission", "media/user:70"),
            ResourceRef::new("permission", "media/group:90"),
        ]
    );
    assert_eq!(payload.summary.data_loss, DataLoss::Certain);
    assert!(warnings(&env).is_empty());
    // two dry-runs give two distinct tokens (fresh nonce)
    assert_ne!(issue(&h, "share.delete", media()), conf.token);
    assert_eq!(h.backend.commits.load(Ordering::SeqCst), 0);
}

#[test]
fn dry_run_uses_effective_time_and_profile_ttl() {
    let h = h();
    // the clock went back: iat is the time floor
    h.backend.edit(|s| s.time_floor = T0 + 100);
    let payload = token::verify(&initial_key(), &issue(&h, "share.delete", media())).unwrap();
    assert_eq!((payload.iat, payload.exp), (T0 + 100, T0 + 700));
    // profile TTL, and the approve command names a non-default profile
    let inv = invoker(
        &h.backend,
        &h.clock,
        Profile {
            token_ttl_secs: Some(5),
            ..admin_profile("Ops")
        },
    );
    let env = run(
        &inv,
        InvokeRequest::new("share.delete", media(), cli()).with_dry_run(Some(true)),
    );
    let tok = token_of(&env);
    let payload = token::verify(&initial_key(), &tok).unwrap();
    assert_eq!(payload.exp, payload.iat + 5);
    assert_eq!(payload.profile, "ops");
    assert_eq!(
        env.plan.unwrap().confirmation.unwrap().approve_command,
        format!("nas --profile Ops approve {tok}")
    );
}

#[test]
fn oversized_plan_is_unsupported_plan_too_large() {
    let h = h();
    let before = h.backend.files();
    let env = dry(&h, "share.huge", media());
    assert_eq!(code(&env), Some(ErrorCode::Unsupported));
    assert_eq!(reason(&env).as_deref(), Some("plan_too_large"));
    assert!(env.dry_run && env.plan.is_none());
    assert_eq!(h.backend.files(), before);
}

// ---------------------------------------------------------------------------
// E_CONFIRMATION_REQUIRED
// ---------------------------------------------------------------------------

#[test]
fn token_missing_is_refused_and_recorded() {
    let h = h();
    for approval in [None, Some(Approval::terminal("alice"))] {
        let before = h.backend.files();
        let env = run(&h.inv, exec_req("share.delete", media(), None, approval));
        refused(&env, ErrorCode::ConfirmationRequired, "token_missing");
        assert!(!env.dry_run);
        assert_refusal_logged(&h, &before, &env);
    }
    let lines = refusals(&h);
    assert_eq!(lines.len(), 2);
    let line = &lines[0];
    assert_eq!(line["reason"], "token_missing");
    assert_eq!(line["capability"], "share.delete");
    assert_eq!(line["caller"], json!({"via": "cli", "os_user": "alice"}));
    assert_eq!(line["input"], media());
    assert_eq!(line["revision"], 0);
    assert!(!line.to_string().contains("nt1."));
    assert_eq!(h.backend.state().revision, 0);
}

#[test]
fn approval_pending_then_terminal_approval_commits() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    let before = h.backend.files();
    let env = exec(&h, "share.delete", media(), Some(&tok), false);
    refused(&env, ErrorCode::ConfirmationRequired, "approval_pending");
    assert_refusal_logged(&h, &before, &env);
    assert!(!refusals(&h)[0].to_string().contains(&tok));

    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    assert!(env.ok, "{env:?}");
    assert_eq!(
        env.data,
        Some(json!({"deleted": "media", "uid": h.media.uid}))
    );
    assert_eq!(env.meta.revision, Some(1));
    let st = h.backend.state();
    assert_eq!(st.revision, 1);
    assert!(st.shares.is_empty() && st.acl.is_empty());
    let payload = token::verify(&initial_key(), &tok).unwrap();
    assert_eq!(st.consumed_nonces.len(), 1);
    assert_eq!(st.consumed_nonces[0].nonce, payload.nonce);
    assert_eq!(st.consumed_nonces[0].exp, payload.exp);
    assert_eq!(st.time_floor, T0);
    assert_eq!(kinds(&h), ["chain_start", "refusal", "commit"]);
    let commit = h.backend.audit_lines().pop().unwrap();
    assert_eq!(
        commit["approval"],
        json!({"source": "terminal", "by": "alice"})
    );
    assert_eq!(commit["revision"], 1);
    assert_eq!(commit["seq"], 3);
    assert_eq!(commit["capability"], "share.delete");
    assert_eq!(commit["risk"], "destructive");
    assert_eq!(h.backend.tail(), TailStatus::Valid);
}

#[test]
fn ledger_approval_is_matched_by_digest_nonce_generation_and_expiry() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    let p = token::verify(&initial_key(), &tok).unwrap();
    let record = ApprovalRecord {
        token_digest: token::token_digest(&tok),
        nonce: p.nonce.clone(),
        kg: p.kg,
        approved_by: "bob".into(),
        approved_at: T0,
        exp: p.exp,
    };
    // non-matching records: other digest, other generation, expired
    for bad in [
        ApprovalRecord {
            token_digest: "00".repeat(32),
            ..record.clone()
        },
        ApprovalRecord {
            kg: 2,
            ..record.clone()
        },
        ApprovalRecord {
            exp: T0,
            ..record.clone()
        },
    ] {
        h.backend.edit(|s| s.approvals = vec![bad]);
        let env = exec(&h, "share.delete", media(), Some(&tok), false);
        refused(&env, ErrorCode::ConfirmationRequired, "approval_pending");
    }
    h.backend.edit(|s| s.approvals = vec![record]);
    let env = exec(&h, "share.delete", media(), Some(&tok), false);
    assert!(env.ok, "{env:?}");
    let st = h.backend.state();
    assert!(
        st.approvals.is_empty(),
        "ledger record removed in the commit"
    );
    assert_eq!(st.consumed_nonces.len(), 1);
    let commit = h.backend.audit_lines().pop().unwrap();
    assert_eq!(commit["approval"], json!({"source": "ledger", "by": "bob"}));
}

// ---------------------------------------------------------------------------
// E_PLAN_INVALID
// ---------------------------------------------------------------------------

#[test]
fn malformed_tokens_are_refused_outside_the_lock_and_recorded() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    let truncated = &tok[..tok.len() - 3];
    for bad in ["garbage", "nt1..", truncated, &format!("{tok}.x")] {
        let callbacks = h.backend.callbacks.load(Ordering::SeqCst);
        let before = h.backend.files();
        let env = exec(&h, "share.delete", media(), Some(bad), true);
        refused(&env, ErrorCode::PlanInvalid, "malformed");
        assert_refusal_logged(&h, &before, &env);
        // stateless: no locked callback ran
        assert_eq!(h.backend.callbacks.load(Ordering::SeqCst), callbacks);
    }
}

#[test]
fn signature_covers_tampering_other_keys_and_old_generations() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    // one changed payload character
    let mut chars: Vec<char> = tok.chars().collect();
    chars[8] = if chars[8] == 'A' { 'B' } else { 'A' };
    let tampered: String = chars.into_iter().collect();
    // a token signed with another key
    let p = token::verify(&initial_key(), &tok).unwrap();
    let forged = token::issue(&TokenKey::new(1, [9; 32]), &p).unwrap();
    for bad in [tampered, forged] {
        let before = h.backend.files();
        let env = exec(&h, "share.delete", media(), Some(&bad), true);
        refused(&env, ErrorCode::PlanInvalid, "signature");
        assert_refusal_logged(&h, &before, &env);
    }
    // key rotated: generation 2, the old token no longer verifies
    h.backend.edit(|s| s.key_generation = 2);
    h.backend.set_key(KeyFile::Ok(TokenKey::new(2, [3; 32])));
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanInvalid, "signature");
    assert_eq!(h.backend.state().shares.len(), 1);
}

#[test]
fn binding_capability_input_caller_and_profile() {
    let h = h();
    h.backend.seed_share("other", vec![]);
    let tok = issue(&h, "share.delete", media());
    let cases: Vec<(InvokeRequest, &str, Option<LocalInvoker>)> = vec![
        // capability
        (
            exec_req(
                "share.seal",
                media(),
                Some(&tok),
                Some(Approval::terminal("alice")),
            ),
            "capability",
            None,
        ),
        // input
        (
            exec_req(
                "share.delete",
                json!({"name": "other"}),
                Some(&tok),
                Some(Approval::terminal("alice")),
            ),
            "input",
            None,
        ),
        // caller: other front end
        (
            InvokeRequest::new("share.delete", media(), mcp())
                .with_confirm_token(&tok)
                .with_approval(Approval::elicitation("claude-code")),
            "caller",
            None,
        ),
        // caller: other OS user
        (
            exec_req(
                "share.delete",
                media(),
                Some(&tok),
                Some(Approval::terminal("x")),
            ),
            "caller",
            Some(invoker(&h.backend, &h.clock, admin_profile("default")).with_os_user("mallory")),
        ),
        // profile: same key here, still refused as `signature`
        (
            exec_req(
                "share.delete",
                media(),
                Some(&tok),
                Some(Approval::terminal("x")),
            ),
            "signature",
            Some(invoker(&h.backend, &h.clock, admin_profile("ops"))),
        ),
    ];
    for (req, why, other) in cases {
        let inv = other.as_ref().unwrap_or(&h.inv);
        let before = h.backend.files();
        let env = run(inv, req);
        refused(&env, ErrorCode::PlanInvalid, why);
        assert_refusal_logged(&h, &before, &env);
        assert_eq!(refusals(&h).last().unwrap()["reason"], why);
    }
    assert_eq!(h.backend.state().revision, 0);
    // the original binding still works
    assert!(exec(&h, "share.delete", media(), Some(&tok), true).ok);
}

#[test]
fn replayed_is_reported_before_replanning() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    assert!(exec(&h, "share.delete", media(), Some(&tok), true).ok);
    // the target is gone: step 5 answers before plan() could say E_NOT_FOUND
    let before = h.backend.files();
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanInvalid, "replayed");
    assert_refusal_logged(&h, &before, &env);
    // a fresh dry-run now reports the domain error
    let env = dry(&h, "share.delete", media());
    assert_eq!(code(&env), Some(ErrorCode::NotFound));
}

// ---------------------------------------------------------------------------
// E_PLAN_STALE
// ---------------------------------------------------------------------------

#[test]
fn expired_by_clock_by_time_floor_and_while_queued_for_the_lock() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    let exp = T0 + 600;
    // one second before expiry it is still valid (then approval_pending)
    h.clock.set(exp - 1);
    let env = exec(&h, "share.delete", media(), Some(&tok), false);
    assert_eq!(reason(&env).as_deref(), Some("approval_pending"));
    // the system clock reaches exp
    h.clock.set(exp);
    let before = h.backend.files();
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "expired");
    assert_refusal_logged(&h, &before, &env);
    // the clock went back but the time floor is at exp
    h.clock.set(T0);
    h.backend.edit(|s| s.time_floor = exp);
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "expired");
    // valid when sent, expired while waiting for the lock
    h.backend.edit(|s| s.time_floor = 0);
    let tok = issue(&h, "share.delete", media());
    let clock = h.clock.clone();
    h.backend.set_on_lock(move || clock.set(exp + 10));
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "expired");
    h.backend.clear_on_lock();
    assert_eq!(h.backend.state().shares.len(), 1);
}

#[test]
fn expiry_is_checked_before_replay() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    assert!(exec(&h, "share.delete", media(), Some(&tok), true).ok);
    h.clock.set(T0 + 600);
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "expired");
}

#[test]
fn state_changed_by_target_changes_but_not_by_unrelated_ones() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    // an unrelated commit does not invalidate the token
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.create",
            json!({"name": "other", "volume": "volume1"}),
            cli(),
        ),
    );
    assert!(env.ok, "{env:?}");
    let env = exec(&h, "share.delete", media(), Some(&tok), false);
    assert_eq!(reason(&env).as_deref(), Some("approval_pending"));
    // the target's description changes
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.update",
            json!({"name": "media", "description": "x"}),
            cli(),
        ),
    );
    assert!(env.ok, "{env:?}");
    let before = h.backend.files();
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "state_changed");
    assert_refusal_logged(&h, &before, &env);
    // a dependent (ACL entry) changes
    let tok = issue(&h, "share.delete", media());
    let uid = h.media.uid;
    h.backend.edit(|s| {
        for (u, acl) in &mut s.acl {
            if *u == uid {
                acl[0].access = AclAccess::Ro;
            }
        }
    });
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "state_changed");
    // deleted and recreated with the same name and content: new uid
    let tok = issue(&h, "share.delete", media());
    h.backend.edit(|s| {
        s.shares.retain(|x| x.uid != uid);
        s.acl.retain(|(u, _)| *u != uid);
    });
    let recreated = h.backend.seed_share("media", vec![]);
    assert_ne!(recreated.uid, uid);
    h.backend.edit(|s| {
        if let Some(x) = s.shares.iter_mut().find(|x| x.uid == recreated.uid) {
            x.description = Some("x".into());
        }
    });
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "state_changed");
}

#[test]
fn policy_is_reread_from_config_on_every_call() {
    let h = h_config("[profiles.default]\nmax_risk = \"admin\"\n");
    let cfg = h.config.as_ref().unwrap();
    let tok = issue(&h, "share.delete", media());
    // only `deny` changes, the capability is still allowed
    cfg.write_config("[profiles.default]\nmax_risk = \"admin\"\ndeny = [\"share.seal\"]\n");
    let before = h.backend.files();
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    refused(&env, ErrorCode::PlanStale, "policy_changed");
    assert_refusal_logged(&h, &before, &env);
    // max_risk lowered: step 1 refuses before the token is looked at
    cfg.write_config("[profiles.default]\nmax_risk = \"write\"\n");
    let before = h.backend.files();
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert_eq!(
        env.error.as_ref().unwrap().details["rule"],
        "profile.max_risk"
    );
    assert_refusal_logged(&h, &before, &env);
    assert_eq!(refusals(&h).last().unwrap()["reason"], "profile.max_risk");
    // the dry-run is refused too, and not recorded
    let before = h.backend.files();
    let env = dry(&h, "share.delete", media());
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert_eq!(h.backend.files(), before);
    // an unparsable config is E_CONFIG and not recorded
    cfg.write_config("not [toml");
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    assert_eq!(code(&env), Some(ErrorCode::Config));
    assert_eq!(h.backend.files(), before);
    // back to the issuing policy: the token is valid again
    cfg.write_config("[profiles.default]\nmax_risk = \"admin\"\n");
    assert!(exec(&h, "share.delete", media(), Some(&tok), true).ok);
}

#[test]
fn process_max_risk_is_part_of_the_policy() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    // same profile, process limit admin → destructive: still allowed, hash differs
    let inv =
        invoker(&h.backend, &h.clock, admin_profile("default")).with_max_risk(Risk::Destructive);
    let env = run(
        &inv,
        exec_req(
            "share.delete",
            media(),
            Some(&tok),
            Some(Approval::terminal("a")),
        ),
    );
    refused(&env, ErrorCode::PlanStale, "policy_changed");
    // process limit write: E_PERMISSION_DENIED even with a forged token
    let inv = invoker(&h.backend, &h.clock, admin_profile("default")).with_max_risk(Risk::Write);
    let p = token::verify(&initial_key(), &tok).unwrap();
    let forged = token::issue(&TokenKey::new(1, [9; 32]), &p).unwrap();
    let env = run(&inv, exec_req("share.delete", media(), Some(&forged), None));
    assert_eq!(code(&env), Some(ErrorCode::PermissionDenied));
    assert_eq!(env.error.unwrap().details["rule"], "process.max_risk");
}

// ---------------------------------------------------------------------------
// E_PRECONDITION
// ---------------------------------------------------------------------------

#[test]
fn key_problems_are_preconditions_and_not_recorded() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    for (key, why) in [
        (KeyFile::Missing, "key_missing"),
        (KeyFile::Unprotected, "key_unprotected"),
        (
            KeyFile::OtherGeneration(TokenKey::new(2, [7; 32])),
            "key_generation_mismatch",
        ),
    ] {
        h.backend.set_key(key);
        let before = h.backend.files();
        let env = dry(&h, "share.delete", media());
        refused(&env, ErrorCode::Precondition, why);
        // the key is checked before the token is even required
        for token in [None, Some(tok.as_str())] {
            let env = exec(&h, "share.delete", media(), token, true);
            refused(&env, ErrorCode::Precondition, why);
            assert!(env.warnings.is_empty());
        }
        assert_eq!(h.backend.files(), before);
    }
    h.backend.set_key(KeyFile::Ok(initial_key()));
    assert!(exec(&h, "share.delete", media(), Some(&tok), true).ok);
}

#[test]
fn broken_chain_refuses_writes_but_dry_run_warns() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    // modify one byte of the anchored chain_start line
    h.backend.edit_audit(|a, _| a[5] ^= 0x01);
    assert_eq!(h.backend.tail(), TailStatus::Broken);
    let before = h.backend.files();
    let env = dry(&h, "share.delete", media());
    assert!(env.ok);
    assert_eq!(warnings(&env), ["W_AUDIT_CHAIN_BROKEN"]);
    for token in [None, Some(tok.as_str())] {
        let env = exec(&h, "share.delete", media(), token, true);
        refused(&env, ErrorCode::Precondition, "audit_chain_broken");
    }
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.create",
            json!({"name": "x", "volume": "volume1"}),
            cli(),
        ),
    );
    refused(&env, ErrorCode::Precondition, "audit_chain_broken");
    // a malformed token is refused outside the lock: kept, warning explains
    let env = exec(&h, "share.delete", media(), Some("garbage"), true);
    refused(&env, ErrorCode::PlanInvalid, "malformed");
    assert_eq!(
        not_recorded_reason(&env).as_deref(),
        Some("audit_chain_broken")
    );
    assert_eq!(h.backend.files(), before);
}

// ---------------------------------------------------------------------------
// §6.2 / §6.4: pending tail, E_PARTIAL, refusal recording
// ---------------------------------------------------------------------------

#[test]
fn pending_tail_leaves_every_byte_unchanged_until_a_real_commit() {
    let h = h();
    let tok = issue(&h, "share.delete", media());
    // a write commits but only 10 bytes of its line reach the file
    h.backend
        .faults(|f| f.audit_append = Some(AppendFault::Prefix(10)));
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.create",
            json!({"name": "other", "volume": "volume1"}),
            cli(),
        ),
    );
    let err = env.error.clone().expect("partial");
    assert_eq!(err.code, ErrorCode::Partial);
    assert_eq!(err.details["committed"], true);
    assert_eq!(err.details["revision"], 1);
    assert_eq!(env.meta.revision, Some(1));
    assert_eq!(h.backend.tail(), TailStatus::Pending);
    let pending = h.backend.files();

    // high-risk dry-run: plan with a warning, nothing written
    let env = dry(&h, "share.delete", media());
    assert!(env.ok);
    assert_eq!(warnings(&env), ["W_AUDIT_TAIL_PENDING"]);
    // write-level dry-run warns too
    let env = dry(
        &h,
        "share.update",
        json!({"name": "media", "description": "y"}),
    );
    assert_eq!(warnings(&env), ["W_AUDIT_TAIL_PENDING"]);
    // refused high-risk requests: original code + W_REFUSAL_NOT_RECORDED
    for (token, approve, why) in [
        (None, true, "token_missing"),
        (Some(tok.as_str()), false, "approval_pending"),
        (Some("garbage"), true, "malformed"),
    ] {
        let env = exec(&h, "share.delete", media(), token, approve);
        assert_eq!(reason(&env).as_deref(), Some(why));
        assert_eq!(warnings(&env), ["W_REFUSAL_NOT_RECORDED"]);
        assert_eq!(
            not_recorded_reason(&env).as_deref(),
            Some("audit_tail_pending")
        );
    }
    // a write failing before the commit point
    h.backend.faults(|f| f.state_persist = true);
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.create",
            json!({"name": "third", "volume": "volume1"}),
            cli(),
        ),
    );
    assert_eq!(code(&env), Some(ErrorCode::Backend));
    assert_eq!(h.backend.files(), pending, "bytes changed while pending");

    // the next real commit completes the tail in the same append
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    assert!(env.ok, "{env:?}");
    assert_eq!(env.meta.revision, Some(2));
    assert_eq!(h.backend.tail(), TailStatus::Valid);
    let lines = h.backend.audit_lines();
    let seqs: Vec<_> = lines.iter().map(|l| l["seq"].as_u64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3]);
    assert_eq!(kinds(&h), ["chain_start", "commit", "commit"]);
    assert_eq!(lines[1]["capability"], "share.create");
    assert_eq!(lines[1]["revision"], 1);
    assert_eq!(lines[2]["capability"], "share.delete");
    assert_eq!(lines[2]["revision"], 2);
    let after = h.backend.files();
    assert!(after.1.starts_with(&pending.1));
}

#[test]
fn partial_commit_consumes_the_nonce_and_a_resend_is_replayed() {
    for fault in [AppendFault::Fail, AppendFault::FlushError] {
        let h = h();
        let tok = issue(&h, "share.delete", media());
        h.backend.faults(|f| f.audit_append = Some(fault));
        let env = exec(&h, "share.delete", media(), Some(&tok), true);
        let err = env.error.clone().expect("partial");
        assert_eq!(err.code, ErrorCode::Partial);
        assert!(!err.retryable);
        assert_eq!(err.details["committed"], true);
        assert_eq!(err.details["revision"], 1);
        assert_eq!(h.backend.state().shares.len(), 0);
        assert_eq!(h.backend.commits.load(Ordering::SeqCst), 1);
        // resend: replayed, nothing else changes
        let before = h.backend.files();
        let env = exec(&h, "share.delete", media(), Some(&tok), true);
        refused(&env, ErrorCode::PlanInvalid, "replayed");
        match fault {
            AppendFault::Fail => {
                assert_eq!(
                    not_recorded_reason(&env).as_deref(),
                    Some("audit_tail_pending")
                );
                assert_eq!(h.backend.files(), before);
            }
            _ => assert_refusal_logged(&h, &before, &env),
        }
        assert_eq!(h.backend.commits.load(Ordering::SeqCst), 1);
    }
}

#[test]
fn refusal_not_recorded_keeps_the_original_error() {
    let h = h();
    // the append itself fails
    h.backend.faults(|f| f.refusal_append = true);
    let before = h.backend.files();
    let env = exec(&h, "share.delete", media(), None, true);
    refused(&env, ErrorCode::ConfirmationRequired, "token_missing");
    assert_eq!(not_recorded_reason(&env).as_deref(), Some("refusal_append"));
    assert_eq!(h.backend.files(), before);
    // the audit file does not exist: nothing is created
    h.backend.edit_audit(|_, exists| *exists = false);
    let env = exec(&h, "share.delete", media(), None, true);
    refused(&env, ErrorCode::ConfirmationRequired, "token_missing");
    assert_eq!(warnings(&env), ["W_REFUSAL_NOT_RECORDED"]);
    assert_eq!(h.backend.files(), before);
}

#[test]
fn ineligible_failures_write_nothing() {
    let h = h();
    let before = h.backend.files();
    // all dry-runs, validation, reserved fields, domain errors
    let tok = issue(&h, "share.delete", media());
    let envs = [
        dry(&h, "share.delete", json!({"name": "missing"})),
        exec(
            &h,
            "share.delete",
            json!({"name": "../x"}),
            Some(&tok),
            true,
        ),
        exec(
            &h,
            "share.delete",
            json!({"name": "media", "approval": "x"}),
            Some(&tok),
            true,
        ),
        exec(
            &h,
            "share.delete",
            json!({"name": "media", "actor": "human"}),
            None,
            true,
        ),
        exec(
            &h,
            "share.delete",
            json!({"name": "media", "extra": 1}),
            None,
            true,
        ),
    ];
    let codes: Vec<_> = envs.iter().map(code).collect();
    assert_eq!(
        codes,
        [
            Some(ErrorCode::NotFound),
            Some(ErrorCode::Validation),
            Some(ErrorCode::Validation),
            Some(ErrorCode::Validation),
            Some(ErrorCode::Validation),
        ]
    );
    for env in &envs {
        assert!(env.warnings.is_empty(), "{env:?}");
    }
    // the target deleted out of band: plan() reports E_NOT_FOUND (step 6)
    let uid = h.media.uid;
    h.backend.edit(|s| s.shares.retain(|x| x.uid != uid));
    let mid = h.backend.files();
    let env = exec(&h, "share.delete", media(), Some(&tok), true);
    assert_eq!(code(&env), Some(ErrorCode::NotFound));
    assert_eq!(h.backend.files(), mid);
    assert!(refusals(&h).is_empty());
    let _ = before;
}

// ---------------------------------------------------------------------------
// Secret input, Unchanged, write level
// ---------------------------------------------------------------------------

#[test]
fn secret_capability_is_refused_via_mcp_before_decoding() {
    let h = h();
    let before = h.backend.files();
    for input in [
        json!({"name": "admin", "password": "secret-marker"}),
        json!({"name": "../x", "password": 5, "junk": true}),
    ] {
        for dry_run in [None, Some(true)] {
            let env = run(
                &h.inv,
                InvokeRequest::new("user.password.set", input.clone(), mcp()).with_dry_run(dry_run),
            );
            refused(
                &env,
                ErrorCode::PermissionDenied,
                "secret_input_not_allowed_via_mcp",
            );
            assert!(
                !serde_json::to_string(&env)
                    .unwrap()
                    .contains("secret-marker")
            );
        }
    }
    assert_eq!(h.backend.files(), before);
    // through the CLI: recorded with the secret redacted
    let env = run(
        &h.inv,
        exec_req(
            "user.password.set",
            json!({"name": "admin", "password": "secret-marker"}),
            None,
            None,
        ),
    );
    refused(&env, ErrorCode::ConfirmationRequired, "token_missing");
    let line = refusals(&h).pop().unwrap();
    assert_eq!(
        line["input"],
        json!({"name": "admin", "password": "[redacted]"})
    );
    // and a committed change never records the secret either
    let input = json!({"name": "admin", "password": "secret-marker"});
    let tok = issue(&h, "user.password.set", input.clone());
    let payload = token::verify(&initial_key(), &tok).unwrap();
    assert!(
        !serde_json::to_string(&payload)
            .unwrap()
            .contains("secret-marker")
    );
    let env = exec(&h, "user.password.set", input, Some(&tok), true);
    assert!(env.ok, "{env:?}");
    let (_, audit) = h.backend.files();
    assert!(!String::from_utf8_lossy(&audit).contains("secret-marker"));
}

#[test]
fn an_already_satisfied_change_is_unchanged() {
    let h = h();
    // write level: same description → no commit, no audit line
    let before = h.backend.files();
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.update",
            json!({"name": "media", "description": null}),
            cli(),
        ),
    );
    assert!(env.ok, "{env:?}");
    assert_eq!(env.meta.revision, Some(0));
    assert_eq!(h.backend.files(), before);
    // high risk: seal, then seal again with a fresh token
    let tok = issue(&h, "share.seal", media());
    assert!(exec(&h, "share.seal", media(), Some(&tok), true).ok);
    assert_eq!(h.backend.state().revision, 1);
    // still verified: without approval it is approval_pending
    let tok = issue(&h, "share.seal", media());
    let env = exec(&h, "share.seal", media(), Some(&tok), false);
    assert_eq!(reason(&env).as_deref(), Some("approval_pending"));
    let shares = serde_json::to_value(&h.backend.state().shares).unwrap();
    let env = exec(&h, "share.seal", media(), Some(&tok), true);
    assert!(env.ok, "{env:?}");
    // ADR-002 §4.4 step 8 has no exception for an empty plan: the redeem
    // commits the nonce (revision + 1, one `commit` line), no resource.
    assert_eq!(env.meta.revision, Some(2));
    assert_eq!(
        serde_json::to_value(&h.backend.state().shares).unwrap(),
        shares,
        "no resource change"
    );
    let line = h.backend.audit_lines().pop().unwrap();
    assert_eq!(line["kind"], "commit");
    assert_eq!(line["revision"], 2);
    assert_eq!(line["capability"], "share.seal");
    // the token is spent: a second redeem is replayed (step 5)
    let env = exec(&h, "share.seal", media(), Some(&tok), true);
    assert_eq!(reason(&env).as_deref(), Some("replayed"));
    assert_eq!(h.backend.state().revision, 2);
}

#[test]
fn write_level_commits_are_sealed_and_need_no_token() {
    let h = h();
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.create",
            json!({"name": "new", "volume": "volume1"}),
            mcp(),
        ),
    );
    assert!(env.ok, "{env:?}");
    assert_eq!(env.meta.revision, Some(1));
    let line = h.backend.audit_lines().pop().unwrap();
    assert_eq!(line["kind"], "commit");
    assert_eq!(line["seq"], 2);
    assert_eq!(line["revision"], 1);
    assert_eq!(line["actor"]["via"], "mcp");
    assert!(line.get("approval").is_none());
    assert_eq!(h.backend.tail(), TailStatus::Valid);
    // a write-level failure is never a refusal line
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.create",
            json!({"name": "new", "volume": "volume1"}),
            mcp(),
        ),
    );
    assert_eq!(code(&env), Some(ErrorCode::AlreadyExists));
    assert!(refusals(&h).is_empty());
}

fn nonce(n: &str, exp: u64) -> ConsumedNonce {
    ConsumedNonce {
        nonce: n.into(),
        exp,
    }
}

fn ledger(n: &str, exp: u64) -> ApprovalRecord {
    ApprovalRecord {
        token_digest: "00".repeat(32),
        nonce: n.into(),
        kg: 1,
        approved_by: "alice".into(),
        approved_at: exp.saturating_sub(600),
        exp,
    }
}

/// Seeds one expired and one live nonce and approval at `T0`.
fn seed_records(h: &H) {
    h.backend.edit(|s| {
        s.time_floor = T0 - 1000;
        s.consumed_nonces = vec![nonce("aa", T0 - 10), nonce("bb", T0 + 500)];
        s.approvals = vec![ledger("cc", T0), ledger("dd", T0 + 500)];
    });
}

fn create(h: &H, name: &str) -> Envelope {
    run(
        &h.inv,
        InvokeRequest::new(
            "share.create",
            json!({"name": name, "volume": "volume1"}),
            cli(),
        ),
    )
}

#[test]
fn write_level_commit_advances_time_floor_and_purges_expired_records() {
    let h = h();
    seed_records(&h);
    let env = create(&h, "new");
    assert!(env.ok, "{env:?}");
    let st = h.backend.state();
    assert_eq!(st.revision, 1);
    assert_eq!(st.time_floor, T0);
    let nonces: Vec<_> = st
        .consumed_nonces
        .iter()
        .map(|n| n.nonce.as_str())
        .collect();
    assert_eq!(nonces, ["bb"]);
    let approvals: Vec<_> = st.approvals.iter().map(|a| a.nonce.as_str()).collect();
    assert_eq!(approvals, ["dd"]);
    assert_eq!(h.backend.tail(), TailStatus::Valid);
}

#[test]
fn write_level_unchanged_and_failed_writes_leave_every_byte() {
    let h = h();
    seed_records(&h);
    let before = h.backend.files();
    // no-op: the description already holds
    let env = run(
        &h.inv,
        InvokeRequest::new(
            "share.update",
            json!({"name": "media", "description": null}),
            cli(),
        ),
    );
    assert!(env.ok, "{env:?}");
    assert_eq!(h.backend.files(), before, "unchanged");
    // domain failure while planning
    let env = create(&h, "media");
    assert_eq!(code(&env), Some(ErrorCode::AlreadyExists));
    assert_eq!(h.backend.files(), before, "plan failure");
    // failure at the state replacement (before the commit point)
    h.backend.faults(|f| f.state_persist = true);
    let env = create(&h, "new");
    assert!(!env.ok, "{env:?}");
    assert_eq!(h.backend.files(), before, "persist failure");
    assert_eq!(h.backend.state().time_floor, T0 - 1000);
    assert_eq!(h.backend.state().consumed_nonces.len(), 2);
}

#[test]
fn write_level_clock_regression_keeps_the_time_floor() {
    let h = h();
    h.backend.edit(|s| {
        s.time_floor = T0 + 1000;
        s.consumed_nonces = vec![nonce("aa", T0 + 900), nonce("bb", T0 + 1500)];
    });
    // the clock is behind the floor: effective time is the floor
    let env = create(&h, "new");
    assert!(env.ok, "{env:?}");
    let st = h.backend.state();
    assert_eq!(st.time_floor, T0 + 1000);
    let nonces: Vec<_> = st
        .consumed_nonces
        .iter()
        .map(|n| n.nonce.as_str())
        .collect();
    assert_eq!(nonces, ["bb"], "expired at the floor, not at the clock");
    // the clock moves forward: the floor follows
    h.clock.set(T0 + 2000);
    assert!(create(&h, "newer").ok);
    let st = h.backend.state();
    assert_eq!(st.time_floor, T0 + 2000);
    assert!(st.consumed_nonces.is_empty());
    // and back again: the floor does not regress
    h.clock.set(T0);
    assert!(create(&h, "newest").ok);
    assert_eq!(h.backend.state().time_floor, T0 + 2000);
}

#[test]
fn elicitation_approval_from_mcp_commits() {
    let first = h();
    let env = dry_as(&first, mcp(), "share.delete", media());
    let tok = token_of(&env);
    let req = InvokeRequest::new("share.delete", media(), mcp())
        .with_confirm_token(&tok)
        .with_approval(Approval::elicitation("claude-code"));
    let env = run(&first.inv, req);
    assert!(env.ok, "{env:?}");
    let line = first.backend.audit_lines().pop().unwrap();
    assert_eq!(
        line["approval"],
        json!({"source": "elicitation", "by": "claude-code"})
    );
    assert_eq!(line["caller"], json!({"via": "mcp", "os_user": "alice"}));
    // the confirm_token may also arrive inside the raw input
    let second = h();
    let tok = token_of(&dry_as(&second, mcp(), "share.delete", media()));
    let req = InvokeRequest::from_raw_input(
        "share.delete",
        json!({"name": "media", "confirm_token": tok}),
        mcp(),
    )
    .unwrap()
    .with_approval(Approval::elicitation("claude-code"));
    assert!(run(&second.inv, req).ok);
}
