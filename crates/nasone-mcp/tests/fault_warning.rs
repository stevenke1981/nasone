//! ADR-002 §9: once the backend reports fault injection, every tool-call
//! envelope carries `W_FAULT_INJECTION_ACTIVE` (exactly once). Uses a fake
//! seam value; the real `NASONE_MOCK_FAULT` end to end is in the CLI
//! acceptance tests (`needs C2-02`).

mod common;
mod support;

use std::sync::Arc;

use nasone_core::backend::Backend;
use nasone_core::invoke::LocalInvoker;
use nasone_core::policy::{Profile, ResolvedProfile};
use nasone_mcp::{NasMcpServer, ServeOptions};
use serde_json::{Value, json};
use support::{MemBackend, registry};

fn server(fault: bool) -> NasMcpServer {
    let (registry, _gate) = registry();
    let backend = Arc::new(MemBackend::new()) as Arc<dyn Backend>;
    let invoker = LocalInvoker::new(
        Arc::clone(&registry),
        backend,
        ResolvedProfile {
            profile: Profile::builtin_default(),
            config_error: None,
        },
    );
    NasMcpServer::new(registry, Arc::new(invoker), ServeOptions::default())
        .with_fault_injection(fault)
}

fn warning_codes(env: &Value) -> Vec<String> {
    env["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .map(|w| w["code"].as_str().unwrap_or("").to_owned())
        .collect()
}

async fn call(s: &NasMcpServer, tool: &str, args: Value) -> Value {
    let r = s
        .call(tool, args.as_object().cloned(), "t", None)
        .await
        .expect("tool result");
    r.structured_content.expect("structuredContent")
}

#[tokio::test]
async fn every_envelope_carries_the_warning_once_when_active() {
    let s = server(true);
    let ok = call(&s, "nas_share_list", json!({})).await;
    assert_eq!(ok["ok"], json!(true));
    let n = warning_codes(&ok)
        .iter()
        .filter(|c| *c == "W_FAULT_INJECTION_ACTIVE")
        .count();
    assert_eq!(n, 1, "{ok}");
    // A failed call carries it too.
    let bad = call(&s, "nas_share_create", json!({"name": "", "volume": "v"})).await;
    assert_eq!(bad["ok"], json!(false), "{bad}");
    assert!(warning_codes(&bad).contains(&"W_FAULT_INJECTION_ACTIVE".to_owned()));
}

#[tokio::test]
async fn no_warning_when_inactive() {
    let s = server(false);
    let ok = call(&s, "nas_share_list", json!({})).await;
    assert!(!warning_codes(&ok).contains(&"W_FAULT_INJECTION_ACTIVE".to_owned()));
}
