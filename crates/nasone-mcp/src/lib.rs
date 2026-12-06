//! `nas-mcp`: stdio MCP server projecting the capability registry as tools
//! (ADR-001 §4.2, task L-04).
//!
//! - Tools come from the [`Registry`]: name `nas_` + id with `.` → `_`,
//!   `inputSchema` = [`RegisteredCapability::mcp_input_schema`], `outputSchema`
//!   = the flat envelope with typed `data`
//!   ([`RegisteredCapability::mcp_output_schema`]).
//! - `tools/call` builds an [`InvokeRequest`] (actor kind `agent`, via `mcp`)
//!   from the raw arguments and hands it to the [`Invoker`] on the blocking
//!   pool, so the read loop keeps answering while a tool runs. The envelope
//!   is returned as `structuredContent` and as JSON text in `content`;
//!   `isError = !ok`.
//! - Arguments are taken as raw JSON (spike deviations D2/D3), so invalid
//!   arguments produce an `E_VALIDATION` envelope instead of rmcp's plain-text
//!   error.
//! - Unknown tools and malformed requests are JSON-RPC errors, never tool
//!   results.
//! - Tools above `--max-risk` are not listed; a direct call to one still goes
//!   to the invoker, which is the only permission boundary and refuses it
//!   (G9).
//!
//! - On stdio, a line pre-filter ([`stdio`]) answers unparseable lines with
//!   `-32700` and non-JSON-RPC messages with `-32600` (`id: null` when the id
//!   cannot be identified); rmcp 3.12.1 would drop or misanswer them.
//!
//! stdout carries protocol lines only; diagnostics go to stderr.

pub mod args;
pub mod compose;
pub mod stdio;

use std::sync::Arc;

use nasone_core::envelope::Envelope;
use nasone_core::invoke::{Actor, ActorKind, InvokeRequest, Invoker, Via};
use nasone_core::policy::FIRST_BATCH_MAX_RISK;
use nasone_core::registry::{CapabilityKind, RegisteredCapability, Registry, Risk};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, InitializeResult,
    JsonObject, ListToolsResult, PaginatedRequestParams, ServerCapabilities, Tool, ToolAnnotations,
};
use rmcp::service::{RequestContext, ServerInitializeError};
use rmcp::transport::IntoTransport;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::{Value, json};

/// Server name reported in `initialize`.
pub const SERVER_NAME: &str = "nas-mcp";

/// Actor name used when the client did not identify itself.
pub const DEFAULT_ACTOR_NAME: &str = "mcp-client";

/// Invoker shared with the blocking pool.
pub type SharedInvoker = Arc<dyn Invoker + Send + Sync>;

/// Server options.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeOptions {
    /// Process `--max-risk`: tools above it are not listed. It is a
    /// presentation filter only; the invoker must be built with the same
    /// limit (`LocalInvoker::with_max_risk`), which is what enforces it.
    pub max_risk: Risk,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            max_risk: Risk::Write,
        }
    }
}

/// Error returned by [`serve`] / [`serve_transport`].
#[derive(Debug)]
pub enum ServeError {
    /// The MCP initialize handshake failed.
    Initialize(String),
    /// The service task ended abnormally.
    Join(String),
}

impl std::fmt::Display for ServeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServeError::Initialize(e) => write!(f, "MCP initialize failed: {e}"),
            ServeError::Join(e) => write!(f, "MCP service ended abnormally: {e}"),
        }
    }
}

impl std::error::Error for ServeError {}

/// MCP tool name → capability id projection of one registry.
#[derive(Clone)]
pub struct NasMcpServer {
    registry: Arc<Registry>,
    invoker: SharedInvoker,
    opts: ServeOptions,
}

impl NasMcpServer {
    /// Creates the handler.
    pub fn new(registry: Arc<Registry>, invoker: SharedInvoker, opts: ServeOptions) -> Self {
        Self {
            registry,
            invoker,
            opts,
        }
    }

    /// Capabilities that are listed as tools: executable, and not above the
    /// process `--max-risk` nor the first-batch cap.
    fn listed(&self) -> impl Iterator<Item = &RegisteredCapability> {
        self.registry
            .iter()
            .filter(move |c| is_listed(c, self.opts.max_risk))
    }

    /// All listed tools, in registry order.
    pub fn tools(&self) -> Vec<Tool> {
        self.listed().map(project_tool).collect()
    }

    /// Runs one tool call and wraps the envelope as a tool result.
    ///
    /// Unknown tool names (including registered but non-executable
    /// descriptors) are a JSON-RPC `invalid_params` error. Known tools that
    /// are not listed (above `--max-risk`) still reach the invoker.
    pub async fn call(
        &self,
        name: &str,
        arguments: Option<JsonObject>,
        actor_name: &str,
    ) -> Result<CallToolResult, ErrorData> {
        let cap = self.registry.by_mcp_tool(name).ok_or_else(|| {
            ErrorData::invalid_params(
                format!("unknown tool `{name}`"),
                Some(json!({ "tool": name })),
            )
        })?;
        let input = Value::Object(arguments.unwrap_or_default());
        let actor = Actor::new(ActorKind::Agent, actor_name, Via::Mcp);
        let req = raw_request(cap.id(), input, actor);
        let invoker = Arc::clone(&self.invoker);
        let envelope = tokio::task::spawn_blocking(move || invoker.invoke(req))
            .await
            .map_err(|e| {
                ErrorData::internal_error(
                    format!("tool `{name}` failed: {e}"),
                    Some(json!({ "tool": name })),
                )
            })?;
        Ok(envelope_result(&envelope))
    }
}

/// Builds the request with the transport fields still inside `input`.
///
/// `LocalInvoker` strips and checks `dry_run`/`confirm_token` itself, with
/// the full core rules: wrong types and `null` are `E_VALIDATION`
/// (`type_mismatch`), `confirm_token` is refused
/// (`transport_field_not_supported`), and so is any `dry_run` on a
/// non-write capability. Pre-stripping with `InvokeRequest::from_raw_input`
/// would drop an explicit `dry_run: false`, so a read tool would silently
/// accept it; leaving the fields in place keeps the envelope identical to
/// what the core pipeline answers for the same raw input.
pub fn raw_request(capability: &str, input: Value, actor: Actor) -> InvokeRequest {
    InvokeRequest::new(capability, input, actor)
}

fn is_listed(cap: &RegisteredCapability, max_risk: Risk) -> bool {
    let risk = cap.spec().risk;
    risk <= max_risk && risk <= FIRST_BATCH_MAX_RISK
}

/// Converts a JSON value into a JSON-Schema object for rmcp.
fn schema_object(schema: Value) -> Arc<JsonObject> {
    match schema {
        Value::Object(map) => Arc::new(map),
        other => {
            let mut map = JsonObject::new();
            map.insert("allOf".to_owned(), Value::Array(vec![other]));
            Arc::new(map)
        }
    }
}

/// Annotations per ADR-001 §4.2: Read/Probe → `readOnlyHint`; Write →
/// not read-only, not destructive, `idempotentHint = spec.idempotent`;
/// `openWorldHint` is always false.
pub fn annotations(cap: &RegisteredCapability) -> ToolAnnotations {
    let base = ToolAnnotations::new().open_world(false);
    match cap.kind() {
        CapabilityKind::Probe | CapabilityKind::Read => base.read_only(true),
        CapabilityKind::Write => base
            .read_only(false)
            .destructive(cap.spec().risk > Risk::Write)
            .idempotent(cap.spec().idempotent),
    }
}

/// Projects one capability as an MCP tool.
pub fn project_tool(cap: &RegisteredCapability) -> Tool {
    let spec = cap.spec();
    let description = if spec.description.is_empty() {
        spec.summary.to_owned()
    } else {
        format!("{}\n\n{}", spec.summary, spec.description)
    };
    Tool::new(
        cap.mcp_tool().to_owned(),
        description,
        schema_object(cap.mcp_input_schema()),
    )
    .with_raw_output_schema(schema_object(cap.mcp_output_schema()))
    .with_annotations(annotations(cap))
}

/// Wraps an envelope: `structuredContent` = envelope, `content` = the same
/// JSON as text, `isError = !ok`.
pub fn envelope_result(envelope: &Envelope) -> CallToolResult {
    let value = serde_json::to_value(envelope).unwrap_or_else(|e| {
        json!({ "ok": false, "error": { "code": "E_INTERNAL",
            "message": format!("cannot serialize envelope: {e}") } })
    });
    if envelope.ok {
        CallToolResult::structured(value)
    } else {
        CallToolResult::structured_error(value)
    }
}

impl ServerHandler for NasMcpServer {
    fn get_info(&self) -> InitializeResult {
        InitializeResult::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(SERVER_NAME, env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "NASone tools. Every result is a flat envelope {ok, data, plan, error, ...}. \
                 Write tools accept `dry_run: true` to return a plan without changing anything.",
            )
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(self.tools()))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.listed()
            .find(|c| c.mcp_tool() == name)
            .map(project_tool)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let actor_name = context
            .peer
            .peer_info()
            .map(|info| info.client_info.name.clone())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| DEFAULT_ACTOR_NAME.to_owned());
        self.call(&request.name, request.arguments, &actor_name)
            .await
            .map(CallToolResponse::from)
    }
}

/// Serves MCP over `transport` until the peer disconnects (EOF).
pub async fn serve_transport<T, E, A>(
    registry: Arc<Registry>,
    invoker: SharedInvoker,
    opts: ServeOptions,
    transport: T,
) -> Result<(), ServeError>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
    let server = NasMcpServer::new(registry, invoker, opts);
    let running = match server.serve(transport).await {
        Ok(r) => r,
        // EOF before the handshake finished: nothing to serve, a clean exit.
        Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
        Err(e) => return Err(ServeError::Initialize(e.to_string())),
    };
    running
        .waiting()
        .await
        .map(|_| ())
        .map_err(|e| ServeError::Join(e.to_string()))
}

/// Serves MCP over newline-delimited `input`/`output` through the
/// [`stdio`] pre-filter (`-32700`/`-32600` with `id: null` for lines rmcp
/// would drop or misanswer) until `input` reaches EOF.
pub async fn serve_lines<I, O>(
    registry: Arc<Registry>,
    invoker: SharedInvoker,
    opts: ServeOptions,
    input: I,
    output: O,
) -> Result<(), ServeError>
where
    I: tokio::io::AsyncRead + Unpin + Send + 'static,
    O: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    stdio::filtered(input, output, |transport| {
        serve_transport(registry, invoker, opts, transport)
    })
    .await
}

/// Serves MCP over stdin/stdout on the current runtime until stdin EOF.
pub async fn serve(
    registry: Arc<Registry>,
    invoker: SharedInvoker,
    opts: ServeOptions,
) -> Result<(), ServeError> {
    serve_lines(
        registry,
        invoker,
        opts,
        tokio::io::stdin(),
        tokio::io::stdout(),
    )
    .await
}
