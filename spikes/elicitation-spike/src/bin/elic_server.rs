//! L2-00 spike server: `nas_share_delete` asks for approval via MCP elicitation
//! inside the same tools/call (ADR-002 4.5(c)).
//!
//! Env: ELIC_TIMEOUT_MS (server-side wait deadline, default 5000),
//!      ELIC_FLAG_FILE (if it exists after the answer, approval is voided; its
//!      content is the reason, e.g. "policy_changed" / "token_expired"),
//!      ELIC_LOG (append-only event log used by tests).
use std::io::Write;
use std::time::Duration;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ElicitRequestParams, ElicitationAction, ElicitationSchema};
use rmcp::schemars::JsonSchema;
use rmcp::serde::Deserialize;
use rmcp::serde_json::json;
use rmcp::service::{ElicitationMode, RequestContext, RoleServer, ServiceError};
use rmcp::{tool, tool_handler, tool_router, ServiceExt};

#[derive(Deserialize, JsonSchema)]
#[serde(crate = "rmcp::serde")]
#[schemars(crate = "rmcp::schemars")]
struct DeleteInput {
    name: String,
    confirm_token: String,
}

#[derive(Clone)]
struct Srv {
    tool_router: ToolRouter<Self>,
}

fn log(ev: &str) {
    if let Ok(p) = std::env::var("ELIC_LOG") {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
        {
            let _ = writeln!(f, "{ev}");
        }
    }
}

fn pending(reason: &str) -> CallToolResult {
    log(&format!("pending:{reason}"));
    CallToolResult::structured_error(json!({
        "ok": false,
        "error": { "code": "approval_pending", "reason": reason },
    }))
}

#[tool_router]
impl Srv {
    #[tool(
        name = "nas_share_delete",
        description = "Delete a share (needs approval)"
    )]
    async fn nas_share_delete(
        &self,
        Parameters(p): Parameters<DeleteInput>,
        ctx: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let timeout_ms: u64 = std::env::var("ELIC_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(5000);
        // 1. capability gate: never send the request to a client that did not declare it.
        if !ctx
            .peer
            .supported_elicitation_modes()
            .contains(&ElicitationMode::Form)
        {
            return pending("no_capability");
        }
        // 2. same tools/call: show the plan summary and wait (no lock held here).
        let summary = format!(
            "Plan: delete share '{}' (data_loss=true). token={}",
            p.name, p.confirm_token
        );
        let schema = ElicitationSchema::builder().build_unchecked();
        log("elicit_sent");
        let res = ctx
            .peer
            .create_elicitation_with_timeout(
                ElicitRequestParams::FormElicitationParams {
                    meta: None,
                    message: summary,
                    requested_schema: schema,
                },
                Some(Duration::from_millis(timeout_ms)),
            )
            .await;
        let action = match res {
            Ok(r) => r.action,
            Err(ServiceError::Timeout { .. }) => return pending("timeout"),
            Err(ServiceError::TransportClosed) => return pending("disconnected"),
            Err(e) => return pending(&format!("error:{e}")),
        };
        match action {
            ElicitationAction::Decline => return pending("declined"),
            ElicitationAction::Cancel => return pending("cancelled"),
            ElicitationAction::Accept => {}
            _ => return pending("unknown_action"),
        }
        // 3. re-verify after the answer (policy / token expiry), as ADR 4.4 requires.
        if let Ok(flag) = std::env::var("ELIC_FLAG_FILE") {
            if let Ok(reason) = std::fs::read_to_string(&flag) {
                return pending(reason.trim());
            }
        }
        log(&format!("deleted:{}", p.name));
        CallToolResult::structured(json!({ "ok": true, "deleted": p.name }))
    }
}

#[tool_handler(router = self.tool_router)]
impl rmcp::ServerHandler for Srv {}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let srv = Srv {
        tool_router: Srv::tool_router(),
    };
    let running = srv.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    log("server_exit");
    Ok(())
}
