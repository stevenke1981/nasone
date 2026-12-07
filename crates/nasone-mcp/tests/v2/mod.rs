//! L2-04 fixtures: the in-memory v2 backend (copied from the core L2-01
//! tests, serde through rmcp's re-export), high-risk test capabilities, a
//! settable clock, and a raw JSON-RPC client over a duplex that can also
//! answer server-to-client requests (`elicitation/create`). The server runs
//! through the real `serve_server_lines` (line filter + rmcp).
#![allow(dead_code)]

pub mod mem_v2;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nasone_core::backend::{Backend, Txn, View};
use nasone_core::canon;
use nasone_core::domain::{AclAccess, AclEntry, Name, Principal, ShareInput, ShareV2};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::NasError;
use nasone_core::invoke::{Clock, Ctx, LocalInvoker};
use nasone_core::policy::{Profile, ResolvedProfile};
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ReadCapability, Registry, Risk, Stability, WriteCapability,
};
use nasone_mcp::approval::ElicitationApproval;
use nasone_mcp::{NasMcpServer, ServeError, ServeOptions, serve_server_lines};
use rmcp::schemars::JsonSchema;
use rmcp::serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
use tokio::task::JoinHandle;

use crate::common::check_line;
use mem_v2::MemV2;

// ---------------------------------------------------------------------------
// Clock
// ---------------------------------------------------------------------------

/// Effective "now" of the tests, in Unix seconds.
pub const T0: u64 = 1_796_605_323;

/// A settable clock shared by the invoker and the elicitation approval.
#[derive(Default)]
pub struct TestClock(AtomicU64);

impl TestClock {
    pub fn at(secs: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(secs * 1000)))
    }
    pub fn set(&self, secs: u64) {
        self.0.store(secs * 1000, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_millis(self.0.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------
// Capabilities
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
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
#[schemars(crate = "rmcp::schemars")]
pub struct NameInput {
    /// Share name.
    pub name: Name,
}

#[derive(Deserialize, JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
#[schemars(crate = "rmcp::schemars")]
pub struct CreateInput {
    /// Share name.
    pub name: Name,
    /// Volume.
    pub volume: String,
}

#[derive(Serialize, JsonSchema)]
#[serde(crate = "rmcp::serde")]
#[schemars(crate = "rmcp::schemars")]
pub struct Deleted {
    pub deleted: String,
    pub uid: u64,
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

pub struct ShareCreate;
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
        if find(view, &i.name).is_ok() {
            return Err(NasError::already_exists("share exists"));
        }
        let target = json!({"name": i.name.as_str(), "volume": i.volume});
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
            description: None,
        })
    }
}

pub struct ShareDelete;
impl WriteCapability for ShareDelete {
    type Input = NameInput;
    type Output = Deleted;
    const SPEC: CapabilitySpec = spec("share.delete", Risk::Destructive, false);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        let acl = view.share_acl(share.uid)?.to_vec();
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
pub struct ShareSeal;
impl WriteCapability for ShareSeal {
    type Input = NameInput;
    type Output = ShareV2;
    const SPEC: CapabilitySpec = spec("share.seal", Risk::Admin, true);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        Ok(Plan {
            steps: vec![step("update", "share", share.name.as_str())],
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

#[derive(Deserialize, JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
#[schemars(crate = "rmcp::schemars")]
pub struct PasswordInput {
    /// User name.
    pub name: Name,
    /// New password.
    #[schemars(extend("x-nasone-secret" = true))]
    pub password: String,
}

/// Admin with a secret field: CLI only.
pub struct PasswordSet;
impl WriteCapability for PasswordSet {
    type Input = PasswordInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = CapabilitySpec {
        examples: &[Example {
            title: "set",
            args: r#"{"name":"bob"}"#,
            note: "the password comes from --password-stdin",
        }],
        ..spec("user.password.set", Risk::Admin, false)
    };
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &PasswordInput) -> Result<Plan, NasError> {
        panic!("a secret capability must never be planned over MCP");
    }
    fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: PasswordInput) -> Result<NoInput, NasError> {
        panic!("a secret capability must never be applied over MCP");
    }
}

/// Number of items in the `share.wipe` basis (more than the 20 of J10).
pub const WIPE_ITEMS: usize = 25;
/// Value of the last `share.wipe` fact (`semantics.note`).
pub const WIPE_LAST_FACT: &str = "last-fact-marker";

/// A destructive capability with a plan basis of 27 facts, so the approval
/// prompt carries more than 20 of them (L3-03, ADR-003 section 7.2).
pub struct ShareWipe;
impl WriteCapability for ShareWipe {
    type Input = NameInput;
    type Output = ShareV2;
    const SPEC: CapabilitySpec = spec("share.wipe", Risk::Destructive, false);
    const FACT_KEYS: &'static [&'static str] = &["target.name", "target.items", "semantics.note"];
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        Ok(Plan {
            steps: vec![step("wipe", "share", share.name.as_str())],
            affected: vec![ResourceRef::new("share", share.name.as_str())],
            data_loss: DataLoss::Certain,
            reversible: false,
            fingerprint: String::new(),
        })
    }
    fn basis(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<canon::Basis, NasError> {
        let share = find(view, &i.name)?;
        let items: Vec<String> = (0..WIPE_ITEMS).map(|n| format!("item-{n:02}")).collect();
        Ok(canon::Basis {
            target: json!({"uid": share.uid, "name": share.name.as_str(), "items": items}),
            dependents: serde_json::Map::new(),
            semantics: json!({"note": WIPE_LAST_FACT}),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: NameInput) -> Result<ShareV2, NasError> {
        let share = find(&*txn, &i.name)?;
        txn.update_share(share.uid, Some("wiped".into()))
    }
}

// ---------------------------------------------------------------------------
// Job fixtures (L3-03 J15): a Job-starting write and a read that blocks until
// released, answered by `FixtureInvoker` (the v2 backend has no Job records).
// ---------------------------------------------------------------------------

#[derive(Serialize, JsonSchema)]
#[serde(crate = "rmcp::serde")]
#[schemars(crate = "rmcp::schemars")]
pub struct JobOut {
    pub job: Value,
}

/// Starts a (fake) Job; answered by [`FixtureInvoker`] without waiting.
pub struct FixtureStart;
impl WriteCapability for FixtureStart {
    type Input = NameInput;
    type Output = JobOut;
    const SPEC: CapabilitySpec = CapabilitySpec {
        tags: &["job"],
        ..spec("storage.fixture.start", Risk::Write, false)
    };
    const STARTS_JOB: bool = true;
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &NameInput) -> Result<Plan, NasError> {
        unreachable!("answered by FixtureInvoker")
    }
    fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: NameInput) -> Result<JobOut, NasError> {
        unreachable!("answered by FixtureInvoker")
    }
}

/// A read that blocks in the invoker until the gate opens.
pub struct FixtureSlow;
impl ReadCapability for FixtureSlow {
    type Input = NameInput;
    type Output = Deleted;
    const SPEC: CapabilitySpec = spec("storage.fixture.slow", Risk::Read, true);
    fn read(&self, _: &Ctx<'_>, _: &dyn View, _: NameInput) -> Result<Deleted, NasError> {
        unreachable!("answered by FixtureInvoker")
    }
}

/// Opens when released; `FixtureSlow` calls wait on it.
#[derive(Default)]
pub struct Gate {
    open: std::sync::Mutex<bool>,
    cv: std::sync::Condvar,
}

impl Gate {
    pub fn release(&self) {
        *self.open.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.cv.notify_all();
    }
    fn wait(&self) {
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        while !*open {
            open = self.cv.wait(open).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Answers the fixtures itself and delegates everything else.
pub struct FixtureInvoker {
    pub inner: LocalInvoker,
    pub gate: Arc<Gate>,
}

impl FixtureInvoker {
    fn answer(cap: &str, data: Value) -> nasone_core::envelope::Envelope {
        nasone_core::envelope::Envelope::success(
            cap,
            "req-fixture",
            data,
            nasone_core::envelope::Meta {
                profile: "default".into(),
                backend: "mem".into(),
                simulated: true,
                revision: Some(1),
                duration_ms: 0,
            },
        )
    }
}

impl nasone_core::invoke::Invoker for FixtureInvoker {
    fn invoke(&self, req: nasone_core::invoke::InvokeRequest) -> nasone_core::envelope::Envelope {
        match req.capability.as_str() {
            "storage.fixture.start" => Self::answer(
                "storage.fixture.start",
                json!({"job": {"id": 7, "capability": "storage.fixture.start",
                               "phase": "running"}}),
            ),
            "storage.fixture.slow" => {
                self.gate.wait();
                Self::answer("storage.fixture.slow", json!({"deleted": "-", "uid": 0}))
            }
            _ => self.inner.invoke(req),
        }
    }
    fn approval_verdict(
        &self,
        req: &nasone_core::invoke::InvokeRequest,
    ) -> Result<nasone_core::invoke::ApprovalVerdict, NasError> {
        self.inner.approval_verdict(req)
    }
}

pub const SUPPORTED: &[&str] = &[
    "storage.fixture.start",
    "storage.fixture.slow",
    "share.wipe",
    "share.create",
    "share.delete",
    "share.seal",
    "user.password.set",
];

pub fn registry() -> Arc<Registry> {
    registry_with(false, false)
}

/// The test registry, with `share.wipe` (a basis of 27 facts) when `wipe`.
pub fn registry_with(wipe: bool, jobs: bool) -> Arc<Registry> {
    let mut r = Registry::new();
    if jobs {
        r.register_write(FixtureStart).expect("fixture.start");
        r.register_read(FixtureSlow).expect("fixture.slow");
    }
    if wipe {
        r.register_write(ShareWipe).expect("share.wipe");
    }
    r.register_write(ShareCreate).expect("share.create");
    r.register_write(ShareDelete).expect("share.delete");
    r.register_write(ShareSeal).expect("share.seal");
    r.register_write(PasswordSet).expect("user.password.set");
    Arc::new(r)
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "nasone-l204-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
    pub fn write_config(&self, text: &str) {
        std::fs::write(self.0.join("config.toml"), text).expect("write config");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub const ADMIN_CONFIG: &str = "[profiles.default]\nmax_risk = \"admin\"\n";

/// How to start the server.
pub struct Setup {
    pub max_risk: Risk,
    pub elicitation: bool,
    /// `capabilities` the client declares in `initialize`.
    pub client_caps: Value,
    pub max_wait: Option<Duration>,
    /// Also register `share.wipe`.
    pub wipe: bool,
    /// Also register the Job fixtures and answer them with
    /// [`FixtureInvoker`].
    pub jobs: bool,
}

impl Setup {
    pub fn ledger(max_risk: Risk) -> Self {
        Self {
            max_risk,
            elicitation: false,
            client_caps: json!({}),
            max_wait: None,
            wipe: false,
            jobs: false,
        }
    }
    pub fn elicitation() -> Self {
        Self {
            max_risk: Risk::Admin,
            elicitation: true,
            client_caps: json!({ "elicitation": {} }),
            max_wait: None,
            wipe: false,
            jobs: false,
        }
    }
}

pub const CLIENT_NAME: &str = "l204-test-client";
pub const OS_USER: &str = "alice";
const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Client {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: Option<WriteHalf<DuplexStream>>,
    server: Option<JoinHandle<Result<(), ServeError>>>,
    backlog: Vec<Value>,
    next_id: u64,
    pub backend: Arc<MemV2>,
    pub clock: Arc<TestClock>,
    pub config: TempDir,
    pub media: ShareV2,
    pub max_risk: Risk,
    pub wipe: bool,
    pub jobs: bool,
    /// Opens the `storage.fixture.slow` gate.
    pub gate: Arc<Gate>,
}

/// A v2 backend with share `media` (two ACL entries), a config dir whose
/// `default` profile allows `admin`, an invoker re-reading it, and the
/// server, initialized.
pub async fn start(setup: Setup) -> Client {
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
    let config = TempDir::new("cfg");
    config.write_config(ADMIN_CONFIG);
    let registry = registry_with(setup.wipe, setup.jobs);
    let invoker = LocalInvoker::new(
        Arc::clone(&registry),
        Arc::clone(&backend) as Arc<dyn Backend>,
        ResolvedProfile {
            profile: Profile::builtin_default(),
            config_error: None,
        },
    )
    .with_max_risk(setup.max_risk)
    .with_clock(clock.clone())
    .with_os_user(OS_USER)
    .with_config_dir(&config.0);
    let gate = Arc::new(Gate::default());
    let shared: nasone_mcp::SharedInvoker = if setup.jobs {
        Arc::new(FixtureInvoker {
            inner: invoker,
            gate: Arc::clone(&gate),
        })
    } else {
        Arc::new(invoker)
    };
    let mut server = NasMcpServer::new(
        registry,
        shared,
        ServeOptions {
            max_risk: setup.max_risk,
        },
    );
    if setup.elicitation {
        let mut el = ElicitationApproval::new(Arc::clone(&backend) as Arc<dyn Backend>, "default")
            .with_os_user(OS_USER)
            .with_clock(clock.clone());
        if let Some(w) = setup.max_wait {
            el = el.with_max_wait(w);
        }
        server = server.with_elicitation(el);
    }
    let (client_side, server_side) = tokio::io::duplex(1 << 20);
    let (server_in, server_out) = tokio::io::split(server_side);
    let task = tokio::spawn(serve_server_lines(server, server_in, server_out));
    let (r, w) = tokio::io::split(client_side);
    let mut c = Client {
        reader: BufReader::new(r),
        writer: Some(w),
        server: Some(task),
        backlog: Vec::new(),
        next_id: 1,
        backend,
        clock,
        config,
        media,
        max_risk: setup.max_risk,
        wipe: setup.wipe,
        jobs: setup.jobs,
        gate,
    };
    let init = c
        .request(
            "initialize",
            json!({"protocolVersion":"2025-11-25","capabilities":setup.client_caps,
                   "clientInfo":{"name":CLIENT_NAME,"version":"0"}}),
        )
        .await;
    assert!(init.get("result").is_some(), "initialize failed: {init}");
    c.notify("notifications/initialized", json!({})).await;
    c
}

impl Client {
    pub async fn send(&mut self, msg: &Value) {
        let w = self.writer.as_mut().expect("writer open");
        w.write_all(msg.to_string().as_bytes())
            .await
            .expect("write");
        w.write_all(b"\n").await.expect("write");
        w.flush().await.expect("flush");
    }

    pub async fn notify(&mut self, method: &str, params: Value) {
        self.send(&json!({"jsonrpc":"2.0","method":method,"params":params}))
            .await;
    }

    pub async fn send_request(&mut self, method: &str, params: Value) -> Value {
        let id = json!(self.next_id);
        self.next_id += 1;
        self.send(&json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await;
        id
    }

    /// Next server line within `timeout`, `None` on timeout.
    pub async fn recv_within(&mut self, timeout: Duration) -> Option<Value> {
        let mut buf = Vec::new();
        let n = tokio::time::timeout(timeout, self.reader.read_until(b'\n', &mut buf))
            .await
            .ok()?
            .expect("read");
        assert!(n > 0, "server closed the stream");
        Some(check_line(&buf))
    }

    pub async fn recv(&mut self) -> Value {
        self.recv_within(TIMEOUT)
            .await
            .expect("timed out waiting for a server line")
    }

    /// The response to `id`; server requests and notifications seen while
    /// waiting go to the backlog.
    pub async fn wait_id(&mut self, id: &Value) -> Value {
        if let Some(pos) = self
            .backlog
            .iter()
            .position(|m| m.get("id") == Some(id) && m.get("method").is_none())
        {
            return self.backlog.remove(pos);
        }
        loop {
            let msg = self.recv().await;
            if msg.get("id") == Some(id) && msg.get("method").is_none() {
                return msg;
            }
            self.backlog.push(msg);
        }
    }

    /// The next server-to-client request with `method`.
    pub async fn wait_server_request(&mut self, method: &str) -> Value {
        if let Some(pos) = self
            .backlog
            .iter()
            .position(|m| m["method"] == json!(method) && m.get("id").is_some())
        {
            return self.backlog.remove(pos);
        }
        loop {
            let msg = self.recv().await;
            if msg["method"] == json!(method) && msg.get("id").is_some() {
                return msg;
            }
            self.backlog.push(msg);
        }
    }

    /// Whether a message with `method` is in the backlog or arrives within
    /// 3 s (consumed).
    pub async fn backlog_or_next(&mut self, method: &str) -> bool {
        if let Some(pos) = self
            .backlog
            .iter()
            .position(|m| m["method"] == json!(method))
        {
            self.backlog.remove(pos);
            return true;
        }
        while let Some(msg) = self.recv_within(Duration::from_secs(3)).await {
            if msg["method"] == json!(method) {
                return true;
            }
            self.backlog.push(msg);
        }
        false
    }

    /// Whether any server request with `method` was received so far.
    pub fn saw(&self, method: &str) -> bool {
        self.backlog.iter().any(|m| m["method"] == json!(method))
    }

    pub async fn reply(&mut self, request: &Value, result: Value) {
        let id = request["id"].clone();
        self.send(&json!({"jsonrpc":"2.0","id":id,"result":result}))
            .await;
    }

    pub async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request(method, params).await;
        self.wait_id(&id).await
    }

    pub async fn list_tools(&mut self) -> Vec<Value> {
        let resp = self.request("tools/list", json!({})).await;
        resp["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("tools/list failed: {resp}"))
            .clone()
    }

    /// Starts a `tools/call` without waiting; returns its id.
    pub async fn start_call(&mut self, tool: &str, args: Value) -> Value {
        self.send_request("tools/call", json!({"name": tool, "arguments": args}))
            .await
    }

    /// The envelope of a finished `tools/call`.
    pub async fn finish_call(&mut self, id: &Value) -> Value {
        let resp = self.wait_id(id).await;
        let result = resp
            .get("result")
            .unwrap_or_else(|| panic!("expected a tool result, got {resp}"));
        crate::support::envelope_of(result)
    }

    pub async fn call(&mut self, tool: &str, args: Value) -> Value {
        let id = self.start_call(tool, args).await;
        self.finish_call(&id).await
    }

    /// Dry-run of `share.delete media`; returns the token.
    pub async fn issue_delete(&mut self) -> String {
        let env = self
            .call(
                "nas_share_delete",
                json!({"name": "media", "dry_run": true}),
            )
            .await;
        assert_eq!(env["ok"], json!(true), "{env}");
        env["plan"]["confirmation"]["token"]
            .as_str()
            .unwrap_or_else(|| panic!("no token: {env}"))
            .to_owned()
    }

    /// An invoker identical to the server's (same backend, config dir,
    /// clock, OS user and `--max-risk`).
    pub fn invoker(&self) -> LocalInvoker {
        LocalInvoker::new(
            registry_with(self.wipe, self.jobs),
            Arc::clone(&self.backend) as Arc<dyn Backend>,
            ResolvedProfile {
                profile: Profile::builtin_default(),
                config_error: None,
            },
        )
        .with_max_risk(self.max_risk)
        .with_clock(self.clock.clone())
        .with_os_user(OS_USER)
        .with_config_dir(&self.config.0)
    }

    pub fn media_exists(&self) -> bool {
        self.backend
            .state()
            .shares
            .iter()
            .any(|s| s.uid == self.media.uid)
    }

    pub fn audit_kinds(&self) -> Vec<String> {
        self.backend
            .audit_lines()
            .iter()
            .map(|l| l["kind"].as_str().unwrap_or_default().to_owned())
            .collect()
    }

    /// Closes the client's write side and waits for the server to stop.
    pub async fn close(&mut self) {
        if let Some(mut w) = self.writer.take() {
            let _ = w.shutdown().await;
        }
        if let Some(server) = self.server.take() {
            let res = tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("server did not stop within 5s of EOF")
                .expect("server task panicked");
            res.expect("server returned an error");
        }
    }
}
