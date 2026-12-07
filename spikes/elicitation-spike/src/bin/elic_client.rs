//! L2-00 spike client (rmcp client declaring the elicitation capability).
//! Usage: elic-client <server-exe> <mode> [flag-file]
//! mode: accept | decline | cancel | hang | exit | nocap
//! The tools/call result is printed as one JSON line on stdout.
use std::time::Duration;

use rmcp::model::{
    CallToolRequestParams, CancelledNotificationParam, ClientCapabilities, ClientConfig,
    ElicitRequestParams, ElicitResult, ElicitationAction, Implementation,
};
use rmcp::serde_json::{self, json};
use rmcp::service::{NotificationContext, RequestContext, RoleClient};
use rmcp::{ClientHandler, ErrorData as McpError, ServiceExt};

#[derive(Clone)]
struct Cli {
    mode: String,
    flag: Option<String>,
}

impl ClientHandler for Cli {
    fn get_info(&self) -> ClientConfig {
        let caps = if self.mode == "nocap" {
            ClientCapabilities::builder().build()
        } else {
            ClientCapabilities::builder().enable_elicitation().build()
        };
        ClientConfig::new(caps, Implementation::new("elic-client", "0.0.0"))
    }

    async fn create_elicitation(
        &self,
        request: ElicitRequestParams,
        _ctx: RequestContext<RoleClient>,
    ) -> Result<ElicitResult, McpError> {
        if let ElicitRequestParams::FormElicitationParams { message, .. } = &request {
            eprintln!("ELICIT message={message}");
        }
        if let Some(f) = &self.flag {
            // simulate "policy changed / token expired" during the wait
            let reason =
                std::env::var("ELIC_FLAG_REASON").unwrap_or_else(|_| "policy_changed".into());
            let _ = std::fs::write(f, reason);
        }
        let action = match self.mode.as_str() {
            "accept" => ElicitationAction::Accept,
            "decline" => ElicitationAction::Decline,
            "cancel" => ElicitationAction::Cancel,
            "hang" => std::future::pending().await,
            "exit" => std::process::exit(3),
            _ => ElicitationAction::Decline,
        };
        Ok(ElicitResult::new(action))
    }

    async fn on_cancelled(
        &self,
        p: CancelledNotificationParam,
        _ctx: NotificationContext<RoleClient>,
    ) {
        eprintln!(
            "CANCELLED request_id={:?} reason={:?}",
            p.request_id, p.reason
        );
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a: Vec<String> = std::env::args().collect();
    let mode = a[2].clone();
    let flag = a.get(3).cloned();
    let mut child = tokio::process::Command::new(&a[1])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()?;
    let io = (child.stdout.take().unwrap(), child.stdin.take().unwrap());
    let client = Cli { mode, flag }.serve(io).await?;
    let args = json!({"name": "media", "confirm_token": "tok-1"});
    let r = client
        .call_tool(
            CallToolRequestParams::new("nas_share_delete")
                .with_arguments(args.as_object().unwrap().clone()),
        )
        .await;
    match r {
        Ok(v) => println!("{}", serde_json::to_string(&v)?),
        Err(e) => println!("{}", json!({"client_error": e.to_string()})),
    }
    let _ = client.cancel().await;
    let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
    Ok(())
}
