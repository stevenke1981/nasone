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
//! - High-risk (destructive/admin) tools carry `destructiveHint = true` and
//!   `dry_run` + `confirm_token` in `inputSchema` (ADR-002 §3). A dry-run
//!   returns `plan.confirmation`; redeeming needs a human approval: the
//!   ledger (`nas approve`), or with `--approval elicitation` an MCP
//!   elicitation inside the same call ([`approval`]).
//! - Capabilities with secret input are never listed (ADR-002 K12, §8). A
//!   direct call reaches the invoker with an empty input, so the arguments
//!   are never decoded or forwarded, and is refused with
//!   `E_PERMISSION_DENIED`/`secret_input_not_allowed_via_mcp`. The server
//!   offers no resources and no catalog.
//!
//! - On stdio, a line pre-filter ([`stdio`]) answers unparseable lines with
//!   `-32700` and non-JSON-RPC messages with `-32600` (`id: null` when the id
//!   cannot be identified); rmcp 3.12.1 would drop or misanswer them.
//!
//! stdout carries protocol lines only; diagnostics go to stderr.

pub mod approval;
pub mod args;
pub mod compose;
pub mod stdio;

use std::sync::Arc;

use nasone_core::envelope::Envelope;
use nasone_core::invoke::{
    Actor, ActorKind, Approval, ApprovalVerdict, InvokeRequest, Invoker, Via,
};
use nasone_core::registry::{CapabilityKind, RegisteredCapability, Registry, Risk};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, InitializeResult,
    JsonObject, ListToolsResult, PaginatedRequestParams, ProtocolVersion, ServerCapabilities, Tool,
    ToolAnnotations,
};
use rmcp::service::{Peer, RequestContext, ServerInitializeError};
use rmcp::transport::IntoTransport;
use rmcp::{ErrorData, RoleServer, ServerHandler, ServiceExt};
use serde_json::{Value, json};

use crate::approval::{ElicitAnswer, ElicitationApproval, client_can_elicit, note_not_asked};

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
    elicitation: Option<Arc<ElicitationApproval>>,
    fault_injection: bool,
}

/// The client side of one `tools/call`, for elicitation.
pub struct CallPeer<'a> {
    /// The peer handle of the request.
    pub peer: &'a Peer<RoleServer>,
    /// The request's protocol version.
    pub protocol: Option<ProtocolVersion>,
}

impl NasMcpServer {
    /// Creates the handler (ledger approval only).
    pub fn new(registry: Arc<Registry>, invoker: SharedInvoker, opts: ServeOptions) -> Self {
        Self {
            registry,
            invoker,
            opts,
            elicitation: None,
            fault_injection: false,
        }
    }

    /// The backend injects faults (`NASONE_MOCK_FAULT`, ADR-002 §9): every
    /// tool-call envelope then carries `W_FAULT_INJECTION_ACTIVE`. Set it
    /// once the backend was opened ([`compose::fault_injection_active`]).
    #[must_use]
    pub fn with_fault_injection(mut self, active: bool) -> Self {
        self.fault_injection = active;
        self
    }

    fn result(&self, envelope: &Envelope) -> CallToolResult {
        if !self.fault_injection {
            return envelope_result(envelope);
        }
        let mut e = envelope.clone();
        note_fault_injection(&mut e);
        envelope_result(&e)
    }

    /// Enables `--approval elicitation` ([`approval`]). `elicitation` must
    /// use the invoker's backend, profile, OS user and clock.
    #[must_use]
    pub fn with_elicitation(mut self, elicitation: ElicitationApproval) -> Self {
        self.elicitation = Some(Arc::new(elicitation));
        self
    }

    /// Whether elicitation approval is enabled.
    pub fn elicitation_enabled(&self) -> bool {
        self.elicitation.is_some()
    }

    /// Capabilities that are listed as tools: executable, not above the
    /// process `--max-risk`, without secret input.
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
    ///
    /// Capabilities with secret input get an empty input: the arguments are
    /// dropped unread and the invoker refuses the call
    /// (`secret_input_not_allowed_via_mcp`). With elicitation enabled and a
    /// `peer`, a redeeming call of a high-risk tool asks the human first
    /// ([`approval`]).
    pub async fn call(
        &self,
        name: &str,
        arguments: Option<JsonObject>,
        actor_name: &str,
        peer: Option<CallPeer<'_>>,
    ) -> Result<CallToolResult, ErrorData> {
        let cap = self.registry.by_mcp_tool(name).ok_or_else(|| {
            ErrorData::invalid_params(
                format!("unknown tool `{name}`"),
                Some(json!({ "tool": name })),
            )
        })?;
        let input = if cap.has_secret_input() {
            // ADR-002 §8: refused before decoding; never forward the values.
            drop(arguments);
            Value::Object(JsonObject::new())
        } else {
            Value::Object(arguments.unwrap_or_default())
        };
        let actor = Actor::new(ActorKind::Agent, actor_name, Via::Mcp);
        let req = raw_request(cap.id(), input, actor);
        let internal = |e: tokio::task::JoinError| {
            ErrorData::internal_error(
                format!("tool `{name}` failed: {e}"),
                Some(json!({ "tool": name })),
            )
        };

        let elicit = match (&self.elicitation, peer) {
            (Some(el), Some(peer)) if !cap.has_secret_input() && cap.is_high_risk() => {
                redeemed_token(&req.input).map(|_| (Arc::clone(el), peer))
            }
            _ => None,
        };
        let Some((el, peer)) = elicit else {
            let envelope = self.invoke(req).await.map_err(internal)?;
            return Ok(self.result(&envelope));
        };

        if let Err(why) = client_can_elicit(peer.peer, peer.protocol.as_ref()) {
            let mut envelope = self.invoke(req).await.map_err(internal)?;
            note_not_asked(&mut envelope, why);
            return Ok(self.result(&envelope));
        }
        let started = std::time::Instant::now();
        // ADR-002 §4.4 steps 0–7 under the shared lock (core code shared
        // with the exclusive-lock path). Only "approval missing" is shown to
        // a human; any other verdict goes to the invoker unprompted, which
        // answers with the same reason and audits the refusal.
        let verdict = {
            let invoker = Arc::clone(&self.invoker);
            let req = req.clone();
            tokio::task::spawn_blocking(move || invoker.approval_verdict(&req))
                .await
                .map_err(internal)?
        };
        let Ok(ApprovalVerdict::Missing(preview)) = verdict else {
            let envelope = self.invoke(req).await.map_err(internal)?;
            return Ok(self.result(&envelope));
        };
        let message = el.message(cap, &preview);
        let timeout = el.timeout(&preview);
        let answer = el.elicitor().ask(peer.peer.clone(), message, timeout).await;
        if answer == ElicitAnswer::Accept {
            // The whole §4.4 verdict runs again under the exclusive lock.
            let req = req.with_approval(Approval::elicitation(actor_name));
            let envelope = self.invoke(req).await.map_err(internal)?;
            return Ok(self.result(&envelope));
        }
        let registry = Arc::clone(&self.registry);
        let id = cap.id();
        let envelope = tokio::task::spawn_blocking(move || {
            let cap = registry.get(id)?;
            Some(el.not_approved(cap, &req.input, &req.actor, &answer, &preview, started))
        })
        .await
        .map_err(internal)?
        .ok_or_else(|| ErrorData::internal_error("capability vanished", None))?;
        Ok(self.result(&envelope))
    }

    async fn invoke(
        &self,
        req: InvokeRequest,
    ) -> Result<nasone_core::envelope::Envelope, tokio::task::JoinError> {
        let invoker = Arc::clone(&self.invoker);
        tokio::task::spawn_blocking(move || invoker.invoke(req)).await
    }
}

/// The `confirm_token` of a call that redeems a plan token: a string
/// `confirm_token` and no `dry_run` other than `false`. Anything else (a
/// dry-run, wrong types) goes straight to the invoker.
fn redeemed_token(input: &Value) -> Option<String> {
    let token = input.get("confirm_token")?.as_str()?.to_owned();
    match input.get("dry_run") {
        None | Some(Value::Bool(false)) => Some(token),
        _ => None,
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

/// Whether `cap` is listed under `max_risk`: not above it and without
/// secret input (ADR-002 §8).
pub fn is_listed(cap: &RegisteredCapability, max_risk: Risk) -> bool {
    cap.spec().risk <= max_risk && !cap.has_secret_input()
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

/// Annotations per ADR-001 §4.2 and ADR-002 §3: Read/Probe →
/// `readOnlyHint`; Write → not read-only, `idempotentHint =
/// spec.idempotent`, `destructiveHint` true for both `destructive` and
/// `admin` (false for `write`); `openWorldHint` is always false.
pub fn annotations(cap: &RegisteredCapability) -> ToolAnnotations {
    let base = ToolAnnotations::new().open_world(false);
    match cap.kind() {
        CapabilityKind::Probe | CapabilityKind::Read => base.read_only(true),
        CapabilityKind::Write => base
            .read_only(false)
            .destructive(cap.spec().risk.is_high())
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

/// Adds `W_FAULT_INJECTION_ACTIVE` once (ADR-002 §9).
pub fn note_fault_injection(env: &mut Envelope) {
    use nasone_core::envelope::{Warning, warning::W_FAULT_INJECTION_ACTIVE};
    if !env
        .warnings
        .iter()
        .any(|w| w.code == W_FAULT_INJECTION_ACTIVE)
    {
        env.warnings.push(Warning::new(
            W_FAULT_INJECTION_ACTIVE,
            "NASONE_MOCK_FAULT or NASONE_MOCK_JOB_SECS is set: the mock backend injects failures or simulated Job durations",
        ));
    }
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
            .with_instructions(if self.elicitation.is_some() {
                INSTRUCTIONS_ELICITATION
            } else {
                INSTRUCTIONS_LEDGER
            })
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
        let peer = CallPeer {
            peer: &context.peer,
            protocol: context.protocol_version(),
        };
        self.call(&request.name, request.arguments, &actor_name, Some(peer))
            .await
            .map(CallToolResponse::from)
    }
}

const INSTRUCTIONS_LEDGER: &str = "NASone tools. Every result is a flat envelope \
{ok, data, plan, error, ...}. Write tools accept `dry_run: true` to return a plan without \
changing anything. High-risk tools (destructiveHint) need three steps: call with \
`dry_run: true` to get `plan.confirmation.token`; a human approves it with \
`nas approve <token>` at a terminal; call again with `confirm_token`. Without the approval \
the call returns E_CONFIRMATION_REQUIRED (approval_pending).";

const INSTRUCTIONS_ELICITATION: &str = "NASone tools. Every result is a flat envelope \
{ok, data, plan, error, ...}. Write tools accept `dry_run: true` to return a plan without \
changing anything. High-risk tools (destructiveHint) need three steps: call with \
`dry_run: true` to get `plan.confirmation.token`; call again with `confirm_token`, and this \
server asks the human to approve the plan through your client (elicitation) during that \
call, or a human approves it beforehand with `nas approve <token>` at a terminal. A \
declined, cancelled or unanswered prompt approves nothing: E_CONFIRMATION_REQUIRED \
(approval_pending).";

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
    serve_server(NasMcpServer::new(registry, invoker, opts), transport).await
}

/// Serves `server` over `transport` until the peer disconnects (EOF).
pub async fn serve_server<T, E, A>(server: NasMcpServer, transport: T) -> Result<(), ServeError>
where
    T: IntoTransport<RoleServer, E, A>,
    E: std::error::Error + Send + Sync + 'static,
{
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
    serve_server_lines(NasMcpServer::new(registry, invoker, opts), input, output).await
}

/// [`serve_lines`] for a configured `server`.
pub async fn serve_server_lines<I, O>(
    server: NasMcpServer,
    input: I,
    output: O,
) -> Result<(), ServeError>
where
    I: tokio::io::AsyncRead + Unpin + Send + 'static,
    O: tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    stdio::filtered(input, output, |transport| serve_server(server, transport)).await
}

/// Serves `server` over stdin/stdout on the current runtime until stdin EOF.
pub async fn serve(server: NasMcpServer) -> Result<(), ServeError> {
    serve_server_lines(server, tokio::io::stdin(), tokio::io::stdout()).await
}
