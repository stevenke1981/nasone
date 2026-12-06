//! L-00 spike: tiny stdio MCP server built on rmcp, mirroring ADR-001 4.2 / 3.2.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::{tool, tool_handler, tool_router, ServiceExt};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const API_VERSION: &str = "nasone/v1-draft";

/// ADR 3.2 flat envelope; `data` is capability-specific.
#[derive(Serialize, JsonSchema)]
struct Envelope<T> {
    ok: bool,
    api_version: String,
    capability: String,
    request_id: String,
    dry_run: bool,
    data: Option<T>,
    plan: Option<Value>,
    error: Option<ErrorBody>,
    warnings: Vec<Warning>,
    meta: Meta,
}

#[derive(Serialize, JsonSchema)]
struct ErrorBody {
    code: String,
    message: String,
    details: Option<Value>,
    hint: Option<String>,
    retryable: bool,
}

#[derive(Serialize, JsonSchema)]
struct Warning {
    code: String,
    message: String,
}

#[derive(Serialize, JsonSchema)]
struct Meta {
    profile: String,
    backend: String,
    simulated: bool,
    revision: u64,
    duration_ms: u64,
}

#[derive(Serialize, JsonSchema)]
struct SystemInfo {
    hostname: String,
    os: String,
}

#[derive(Serialize, JsonSchema)]
struct ShareData {
    name: String,
    volume: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShareCreateInput {
    name: String,
    volume: String,
    description: Option<String>,
    dry_run: Option<bool>,
}

#[derive(Clone)]
struct NasServer {
    tool_router: ToolRouter<Self>,
    shares: Arc<Mutex<Vec<String>>>,
    seq: Arc<AtomicU64>,
}

impl NasServer {
    fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
            shares: Arc::default(),
            seq: Arc::default(),
        }
    }

    fn envelope<T: Serialize>(
        &self,
        cap: &str,
        dry_run: bool,
        f: impl FnOnce(&mut Env<T>),
    ) -> Value {
        let n = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let revision = self.shares.lock().unwrap().len() as u64;
        let mut e = Env {
            data: None,
            plan: None,
            error: None,
        };
        f(&mut e);
        let env = Envelope::<T> {
            ok: e.error.is_none(),
            api_version: API_VERSION.into(),
            capability: cap.into(),
            request_id: format!("req-{n}"),
            dry_run,
            data: e.data,
            plan: e.plan,
            error: e.error,
            warnings: vec![],
            meta: Meta {
                profile: "spike".into(),
                backend: "fake".into(),
                simulated: true,
                revision,
                duration_ms: 0,
            },
        };
        serde_json::to_value(env).expect("envelope serializes")
    }
}

struct Env<T> {
    data: Option<T>,
    plan: Option<Value>,
    error: Option<ErrorBody>,
}

#[tool_router]
impl NasServer {
    /// Read basic system information.
    #[tool(
        name = "nas_system_info",
        annotations(read_only_hint = true, open_world_hint = false),
        output_schema = schema_for_type::<Envelope<SystemInfo>>()
    )]
    async fn nas_system_info(&self) -> CallToolResult {
        let v = self.envelope::<SystemInfo>("system.info", false, |e| {
            e.data = Some(SystemInfo {
                hostname: "spike-nas".into(),
                os: "fake".into(),
            });
        });
        CallToolResult::structured(v)
    }

    /// Create an SMB share (in-memory fake).
    #[tool(
        name = "nas_share_create",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        ),
        output_schema = schema_for_type::<Envelope<ShareData>>()
    )]
    async fn nas_share_create(
        &self,
        Parameters(p): Parameters<ShareCreateInput>,
    ) -> CallToolResult {
        let dry = p.dry_run.unwrap_or(false);
        let _ = &p.description;
        let exists = self.shares.lock().unwrap().contains(&p.name) || p.name == "dup";
        if exists {
            let v = self.envelope::<ShareData>("share.create", dry, |e| {
                e.error = Some(ErrorBody {
                    code: "E_ALREADY_EXISTS".into(),
                    message: format!("share '{}' already exists", p.name),
                    details: Some(json!({ "name": p.name })),
                    hint: None,
                    retryable: false,
                });
            });
            return CallToolResult::structured_error(v);
        }
        let v = if dry {
            self.envelope::<ShareData>("share.create", true, |e| {
                e.plan = Some(json!({ "steps": [format!("create share {}", p.name)] }));
            })
        } else {
            self.shares.lock().unwrap().push(p.name.clone());
            self.envelope::<ShareData>("share.create", false, |e| {
                e.data = Some(ShareData {
                    name: p.name.clone(),
                    volume: p.volume.clone(),
                });
            })
        };
        CallToolResult::structured(v)
    }
}

#[tool_handler(router = self.tool_router)]
impl rmcp::ServerHandler for NasServer {}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    eprintln!("rmcp-spike: starting (logs go to stderr)");
    let service = NasServer::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    eprintln!("rmcp-spike: stdin closed, exiting");
    Ok(())
}
