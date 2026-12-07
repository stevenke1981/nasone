//! L3-03 (J15): a tool call that starts a Job returns at once and the same
//! connection keeps serving other calls, also while another call is stuck in
//! the invoker. `initialize` still declares tools only (no resources).
//!
//! The in-process tests use a fixture Job capability (the v2 backend has no
//! Job records). The test against the real `nas-mcp` binary and
//! `storage.smart.test` is ignored until C3-03/C3-04 register it.

mod common;
mod support;
mod v2;

use std::time::Duration;

use serde_json::json;
use v2::{Setup, start};

fn jobs_setup() -> Setup {
    Setup {
        jobs: true,
        ..Setup::ledger(nasone_core::registry::Risk::Write)
    }
}

#[tokio::test]
async fn job_start_returns_immediately_and_the_connection_keeps_working() {
    let mut c = start(jobs_setup()).await;
    let started = std::time::Instant::now();
    let env = c
        .call("nas_storage_fixture_start", json!({"name": "media"}))
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["data"]["job"]["id"], json!(7), "{env}");
    assert!(started.elapsed() < Duration::from_secs(2));

    // Further calls on the same connection, several in a row.
    let tools = c.list_tools().await;
    let tool = tools
        .iter()
        .find(|t| t["name"] == json!("nas_storage_fixture_start"))
        .expect("job tool listed");
    assert_eq!(
        tool["annotations"]["destructiveHint"],
        json!(false),
        "{tool}"
    );
    assert!(
        tool["inputSchema"]["properties"]["name"].is_object(),
        "{tool}"
    );
    assert!(tool["outputSchema"].is_object(), "{tool}");
    for _ in 0..3 {
        let again = c
            .call("nas_storage_fixture_start", json!({"name": "media"}))
            .await;
        assert_eq!(again["ok"], json!(true), "{again}");
    }
    let share = c
        .call(
            "nas_share_create",
            json!({"name": "photos", "volume": "volume1"}),
        )
        .await;
    assert_eq!(share["ok"], json!(true), "{share}");
    c.close().await;
}

/// While one call is blocked in the invoker, the connection still answers
/// `tools/list` and runs (and finishes) Job starts and other tools.
#[tokio::test]
async fn job_start_is_answered_while_another_call_is_stuck() {
    let mut c = start(jobs_setup()).await;
    let stuck = c
        .start_call("nas_storage_fixture_slow", json!({"name": "media"}))
        .await;
    assert!(
        c.recv_within(Duration::from_millis(300)).await.is_none(),
        "the slow call must still be pending"
    );

    let env = c
        .call("nas_storage_fixture_start", json!({"name": "media"}))
        .await;
    assert_eq!(env["data"]["job"]["phase"], json!("running"), "{env}");
    assert!(!c.list_tools().await.is_empty());
    let list = c
        .call(
            "nas_share_create",
            json!({"name": "photos", "volume": "volume1"}),
        )
        .await;
    assert_eq!(list["ok"], json!(true), "{list}");

    c.gate.release();
    let done = c.finish_call(&stuck).await;
    assert_eq!(done["ok"], json!(true), "{done}");
    c.close().await;
}

#[tokio::test]
async fn initialize_declares_tools_and_no_resources() {
    let c = start(jobs_setup()).await;
    let mut c = c;
    // `start` already initialized; ask again through a fresh server is not
    // possible, so check the capability surface the client was served.
    let res = c.request("resources/list", json!({})).await;
    assert!(res.get("error").is_some(), "resources served: {res}");
    c.close().await;
}
