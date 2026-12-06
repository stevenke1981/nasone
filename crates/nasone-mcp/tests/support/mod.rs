//! In-process test fixtures for `nasone_mcp::serve_lines` (filter + rmcp): an in-memory
//! backend, a test registry (probe, read, write, a destructive write and a
//! gated slow probe) and a raw JSON-RPC client over a `tokio::io::duplex`.
//!
//! Serde derives and schemars come through `rmcp`'s re-exports because the
//! crate declares no direct dependency on them.
#![allow(dead_code)]

use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use nasone_core::backend::{
    Backend, BackendInfo, StateProbe, Txn, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{Revision, Share, ShareName, SystemInfo};
use nasone_core::envelope::{DataLoss, Envelope, Plan, PlanStep, ResourceRef};
use nasone_core::error::NasError;
use nasone_core::invoke::{Ctx, LocalInvoker};
use nasone_core::policy::{Profile, ResolvedProfile};
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ProbeCapability, ReadCapability, Registry, Risk, Stability,
    WriteCapability,
};
use nasone_mcp::{ServeError, ServeOptions, serve_lines};
use rmcp::schemars::JsonSchema;
use rmcp::serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};
use tokio::task::JoinHandle;

use crate::common::check_line;

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// In-memory backend
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct MemState {
    pub revision: Revision,
    pub shares: Vec<Share>,
    pub volumes: Vec<String>,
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
                "share `{}` already exists",
                share.name
            )));
        }
        self.shares.push(share);
        Ok(())
    }
}

pub const SUPPORTED: &[&str] = &[
    "system.info",
    "share.list",
    "share.create",
    "share.wipe",
    "test.slow",
];

/// In-memory backend recording committed audit records.
pub struct MemBackend {
    pub state: Mutex<MemState>,
    pub audit: Mutex<Vec<Map<String, Value>>>,
}

impl MemBackend {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MemState {
                revision: 0,
                shares: Vec::new(),
                volumes: vec!["volume1".into()],
            }),
            audit: Mutex::new(Vec::new()),
        }
    }

    pub fn snapshot(&self) -> MemState {
        lock(&self.state).clone()
    }
}

impl Backend for MemBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "memory",
            simulated: true,
            supported: SUPPORTED,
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
                let record =
                    audit(revision).map_err(|source| WriteError::Committed { revision, source })?;
                lock(&self.audit).push(record);
                Ok(WriteOutcome::Committed(revision))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Test capabilities
// ---------------------------------------------------------------------------

const fn spec(
    id: &'static str,
    risk: Risk,
    idempotent: bool,
    examples: &'static [Example],
) -> CapabilitySpec {
    CapabilitySpec {
        id,
        summary: "test capability",
        description: "Used by the nas-mcp tests.",
        risk,
        idempotent,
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

pub struct SystemInfoCap;
impl ProbeCapability for SystemInfoCap {
    type Input = NoInput;
    type Output = SystemInfo;
    const SPEC: CapabilitySpec = spec("system.info", Risk::Read, true, NO_ARGS);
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
#[serde(crate = "rmcp::serde")]
#[schemars(crate = "rmcp::schemars")]
pub struct ShareListOut {
    pub shares: Vec<Share>,
}

pub struct ShareList;
impl ReadCapability for ShareList {
    type Input = NoInput;
    type Output = ShareListOut;
    const SPEC: CapabilitySpec = spec("share.list", Risk::Read, true, NO_ARGS);
    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<ShareListOut, NasError> {
        Ok(ShareListOut {
            shares: view.shares().to_vec(),
        })
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
#[schemars(crate = "rmcp::schemars")]
pub struct ShareCreateInput {
    /// Share name.
    pub name: ShareName,
    /// Existing volume.
    pub volume: String,
    /// Optional description.
    pub description: Option<String>,
}

const CREATE_ARGS: &[Example] = &[Example {
    title: "create",
    args: r#"{"name":"media","volume":"volume1"}"#,
    note: "",
}];

pub struct ShareCreate;
impl WriteCapability for ShareCreate {
    type Input = ShareCreateInput;
    type Output = Share;
    const SPEC: CapabilitySpec = spec("share.create", Risk::Write, false, CREATE_ARGS);
    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &ShareCreateInput,
    ) -> Result<Plan, NasError> {
        if !view.volume_exists(&input.volume) {
            return Err(NasError::not_found(format!(
                "volume `{}` not found",
                input.volume
            )));
        }
        let key = input.name.comparison_key();
        if view.shares().iter().any(|s| s.name.comparison_key() == key) {
            return Err(
                NasError::already_exists(format!("share `{}` already exists", input.name))
                    .with_detail("name", input.name.as_str()),
            );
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

/// Destructive write that must never run (first-batch cap).
pub struct ShareWipe;
impl WriteCapability for ShareWipe {
    type Input = NoInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = spec("share.wipe", Risk::Destructive, true, NO_ARGS);
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &NoInput) -> Result<Plan, NasError> {
        Err(NasError::internal("must not plan"))
    }
    fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: NoInput) -> Result<NoInput, NasError> {
        Err(NasError::internal("must not apply"))
    }
}

/// A gate a probe can block on, released from the test.
#[derive(Default)]
pub struct Gate {
    state: Mutex<(bool, bool)>, // (entered, released)
    cv: Condvar,
}

impl Gate {
    pub fn release(&self) {
        lock(&self.state).1 = true;
        self.cv.notify_all();
    }

    /// Waits (blocking) until the probe has entered the gate.
    pub fn wait_entered(&self, timeout: Duration) -> bool {
        let guard = lock(&self.state);
        let (guard, _) = self
            .cv
            .wait_timeout_while(guard, timeout, |s| !s.0)
            .unwrap_or_else(|e| e.into_inner());
        guard.0
    }

    fn pass(&self) {
        let mut guard = lock(&self.state);
        guard.0 = true;
        self.cv.notify_all();
        let (guard, _) = self
            .cv
            .wait_timeout_while(guard, Duration::from_secs(20), |s| !s.1)
            .unwrap_or_else(|e| e.into_inner());
        drop(guard);
    }
}

/// Probe that blocks its (blocking-pool) thread until the gate is released.
pub struct SlowProbe(pub Arc<Gate>);
impl ProbeCapability for SlowProbe {
    type Input = NoInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = spec("test.slow", Risk::Read, true, NO_ARGS);
    fn run(&self, _: &Ctx<'_>, _: NoInput) -> Result<NoInput, NasError> {
        self.0.pass();
        Ok(NoInput {})
    }
}

/// Test registry; also returns the gate of `test.slow`.
pub fn registry() -> (Arc<Registry>, Arc<Gate>) {
    let gate = Arc::new(Gate::default());
    let mut r = Registry::new();
    r.register_probe(SystemInfoCap).expect("system.info");
    r.register_read(ShareList).expect("share.list");
    r.register_write(ShareCreate).expect("share.create");
    r.register_write(ShareWipe).expect("share.wipe");
    r.register_probe(SlowProbe(Arc::clone(&gate)))
        .expect("test.slow");
    (Arc::new(r), gate)
}

// ---------------------------------------------------------------------------
// Raw JSON-RPC client over an in-memory duplex
// ---------------------------------------------------------------------------

pub const CLIENT_NAME: &str = "inproc-test-client";
const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Client {
    reader: BufReader<ReadHalf<DuplexStream>>,
    writer: Option<WriteHalf<DuplexStream>>,
    server: Option<JoinHandle<Result<(), ServeError>>>,
    /// Messages received while waiting for another id.
    backlog: Vec<Value>,
    next_id: u64,
    pub backend: Arc<MemBackend>,
    pub gate: Arc<Gate>,
}

/// Starts `serve_transport` with the test registry, a fresh memory backend
/// and a `LocalInvoker` limited to `max_risk` (as `main` does), then
/// performs initialize + notifications/initialized.
pub async fn start(max_risk: Risk) -> Client {
    let (registry, gate) = registry();
    let backend = Arc::new(MemBackend::new());
    let invoker = LocalInvoker::new(
        Arc::clone(&registry),
        Arc::clone(&backend) as Arc<dyn Backend>,
        ResolvedProfile {
            profile: Profile::builtin_default(),
            config_error: None,
        },
    )
    .with_max_risk(max_risk);
    let (client_side, server_side) = tokio::io::duplex(1 << 20);
    let (server_in, server_out) = tokio::io::split(server_side);
    let server = tokio::spawn(serve_lines(
        registry,
        Arc::new(invoker),
        ServeOptions { max_risk },
        server_in,
        server_out,
    ));
    let (r, w) = tokio::io::split(client_side);
    let mut client = Client {
        reader: BufReader::new(r),
        writer: Some(w),
        server: Some(server),
        backlog: Vec::new(),
        next_id: 1,
        backend,
        gate,
    };
    let init = client
        .request(
            "initialize",
            json!({"protocolVersion":"2025-06-18","capabilities":{},
                   "clientInfo":{"name":CLIENT_NAME,"version":"0"}}),
        )
        .await;
    assert!(init.get("result").is_some(), "initialize failed: {init}");
    client.notify("notifications/initialized", json!({})).await;
    client
}

impl Client {
    pub async fn send_raw(&mut self, line: &str) {
        let w = self.writer.as_mut().expect("writer open");
        w.write_all(line.as_bytes()).await.expect("write");
        w.write_all(b"\n").await.expect("write");
        w.flush().await.expect("flush");
    }

    pub async fn notify(&mut self, method: &str, params: Value) {
        self.send_raw(&json!({"jsonrpc":"2.0","method":method,"params":params}).to_string())
            .await;
    }

    /// Sends a request and returns its id without waiting.
    pub async fn send_request(&mut self, method: &str, params: Value) -> Value {
        let id = json!(self.next_id);
        self.next_id += 1;
        self.send_raw(
            &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string(),
        )
        .await;
        id
    }

    /// Next line from the server, validated by the G5 line rule.
    pub async fn recv(&mut self) -> Value {
        let mut buf = Vec::new();
        let n = tokio::time::timeout(TIMEOUT, self.reader.read_until(b'\n', &mut buf))
            .await
            .expect("timed out waiting for a server line")
            .expect("read");
        assert!(n > 0, "server closed the stream");
        check_line(&buf)
    }

    pub async fn wait_id(&mut self, id: &Value) -> Value {
        if let Some(pos) = self.backlog.iter().position(|m| m.get("id") == Some(id)) {
            return self.backlog.remove(pos);
        }
        loop {
            let msg = self.recv().await;
            if msg.get("id") == Some(id) {
                return msg;
            }
            self.backlog.push(msg);
        }
    }

    pub async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.send_request(method, params).await;
        self.wait_id(&id).await
    }

    /// `tools/call`; returns the whole JSON-RPC response.
    pub async fn call(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": args}))
            .await
    }

    /// `tools/call` expected to produce a tool result; checks the result
    /// contract (structuredContent = envelope, content = same JSON as text,
    /// isError = !ok, envelope invariants) and returns the envelope.
    pub async fn call_envelope(&mut self, name: &str, args: Value) -> Value {
        let resp = self.call(name, args).await;
        let result = resp
            .get("result")
            .unwrap_or_else(|| panic!("expected a tool result, got {resp}"))
            .clone();
        envelope_of(&result)
    }

    pub async fn list_tools(&mut self) -> Vec<Value> {
        let resp = self.request("tools/list", json!({})).await;
        resp["result"]["tools"]
            .as_array()
            .unwrap_or_else(|| panic!("tools/list failed: {resp}"))
            .clone()
    }

    /// Closes the client's write side (EOF) and requires the server task to
    /// finish cleanly within 5 s.
    pub async fn close(&mut self) {
        let mut w = self.writer.take().expect("writer open");
        w.shutdown().await.expect("shutdown");
        drop(w);
        let server = self.server.take().expect("server running");
        let res = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("server did not stop within 5s of EOF")
            .expect("server task panicked");
        res.expect("server returned an error");
    }
}

/// Checks the tool-result contract and returns the envelope.
pub fn envelope_of(result: &Value) -> Value {
    let sc = result["structuredContent"].clone();
    assert!(sc.is_object(), "structuredContent missing: {result}");
    let text = result["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("content[0].text missing: {result}"));
    assert_eq!(result["content"][0]["type"], json!("text"));
    let parsed: Value = serde_json::from_str(text).expect("content text is JSON");
    assert_eq!(parsed, sc, "content text differs from structuredContent");
    let ok = sc["ok"].as_bool().expect("ok is bool");
    assert_eq!(
        result["isError"],
        json!(!ok),
        "isError must be !ok: {result}"
    );
    let env: Envelope =
        serde_json::from_value(sc.clone()).expect("structuredContent is an Envelope");
    env.check_invariants()
        .unwrap_or_else(|e| panic!("envelope invariant: {e}: {sc}"));
    for key in [
        "ok",
        "api_version",
        "capability",
        "request_id",
        "dry_run",
        "data",
        "plan",
        "error",
        "warnings",
        "meta",
    ] {
        assert!(sc.get(key).is_some(), "envelope lacks `{key}`: {sc}");
    }
    sc
}

pub fn error_code(env: &Value) -> &str {
    env["error"]["code"].as_str().unwrap_or("")
}
