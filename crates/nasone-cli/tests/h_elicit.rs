//! X2-01a, ADR-002 section 10 gate H21 (MCP elicitation), through the REAL
//! `nas-mcp` binary over stdio: the client declares the `elicitation`
//! capability, completes `initialize`, redeems a high-risk token and answers
//! the server's `elicitation/create` request with accept or decline. (The
//! in-memory protocol cases stay in `nasone-mcp/tests/l204_high_risk.rs`.)
//!
//! Note on "initialize never completed" (Codex's native probe): the first
//! start of a freshly linked `nas-mcp.exe` can take several seconds before
//! it prints anything (not even its stderr banner: the process is not yet in
//! `main`), then answers `initialize` in milliseconds. [`warm_up`] runs the
//! binary once before the protocol starts; see the X2-01a report.

mod acc;

use std::time::{Duration, Instant};

use acc::high::*;
use acc::{McpProc, Root, mcp_exe};
use serde_json::{Value, json};

const CAP: &str = "share.delete";

/// Runs the binary once so its first-execution cost is not charged to the
/// protocol timeouts.
fn warm_up() {
    let out = std::process::Command::new(mcp_exe())
        .arg("--help")
        .output()
        .expect("spawn nas-mcp --help");
    assert!(out.status.success());
}

/// A real `nas-mcp --approval elicitation` that has completed `initialize`
/// with the given client capabilities.
fn start(root: &Root, caps: Value) -> McpProc {
    warm_up();
    let state = root.state();
    let mut p = McpProc::spawn(
        mcp_exe().to_str().expect("utf-8"),
        &[
            "--profile",
            "default",
            "--state-dir",
            state.to_str().expect("utf-8"),
            "--max-risk",
            "destructive",
            "--approval",
            "elicitation",
        ],
    );
    let init = p.request(
        "initialize",
        json!({"protocolVersion": "2025-11-25", "capabilities": caps,
               "clientInfo": {"name": "acc-elicit", "version": "0"}}),
    );
    assert!(
        init["result"]["serverInfo"]["name"] == json!("nas-mcp"),
        "{init}"
    );
    p.notify("notifications/initialized", json!({}));
    p
}

const CALL: u64 = 100;

/// Every `elicitation/create` request among ALL frames the process printed.
/// `McpProc::recv` records each raw stdout line in `seen` no matter who read
/// it (the reply wait, `wait_request`, a quiet-window poll or the final
/// drain), so a prompt cannot slip by before or after the reply.
fn prompts_seen(p: &McpProc) -> Vec<Value> {
    p.seen
        .iter()
        .map(|raw| serde_json::from_slice::<Value>(raw).expect("frame is JSON"))
        .filter(|v| v["method"] == json!("elicitation/create"))
        .collect()
}

/// Closes the process cleanly (reading every remaining frame) and requires
/// that it asked exactly `expected` times over its whole life.
fn finish_expecting_prompts(mut p: McpProc, expected: usize) {
    let status = p.close_and_wait_exit();
    assert!(status.success(), "nas-mcp exit status {status:?}");
    let prompts = prompts_seen(&p);
    assert_eq!(
        prompts.len(),
        expected,
        "elicitation/create frames over the whole session: {prompts:?}"
    );
}

fn call_start(p: &mut McpProc, id: u64, args: Value) {
    p.send_raw(
        &json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": "nas_share_delete", "arguments": args}})
        .to_string(),
    );
}

/// Reads server messages until a request with `method` arrives.
fn wait_request(p: &mut McpProc, method: &str) -> Value {
    let end = Instant::now() + Duration::from_secs(20);
    while Instant::now() < end {
        if let Some(v) = p.recv(Duration::from_millis(200))
            && v["method"] == json!(method)
        {
            return v;
        }
    }
    panic!("no `{method}` request from nas-mcp within 20 s");
}

fn finish(p: &mut McpProc, id: u64) -> Value {
    acc::envelope(&p.wait_id(json!(id)))
}

fn issue(p: &mut McpProc) -> String {
    let r = p.call_tool(
        "nas_share_delete",
        json!({"name": "media", "dry_run": true}),
    );
    token_of(&acc::envelope(&r))
}

#[test]
fn h21_accept_runs_the_delete_with_an_elicitation_approval() {
    let root = Root::v2("h21a", &["media", "keep"]);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);

    let audit0 = root.audit_lines().len();
    call_start(&mut p, CALL, json!({"name": "media", "confirm_token": tok}));
    let req = wait_request(&mut p, "elicitation/create");
    let params = &req["params"];
    assert_eq!(params["mode"], json!("form"), "{req}");
    assert!(params["requestedSchema"].is_object(), "{req}");
    let msg = params["message"].as_str().expect("message");
    for needle in [CAP, "media", "profile `default`", "Data loss: certain"] {
        assert!(msg.contains(needle), "message lacks {needle:?}: {msg}");
    }
    assert!(!msg.contains(&tok), "the token is never shown");
    assert!(
        root.share_names().contains(&"media".to_owned()),
        "nothing runs before the answer"
    );
    p.send_raw(
        &json!({"jsonrpc": "2.0", "id": req["id"], "result": {"action": "accept"}}).to_string(),
    );
    let env = finish(&mut p, CALL);
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(root.share_names(), ["keep"]);
    let lines = root.audit_lines();
    let commit = lines.last().expect("commit line");
    assert_eq!(
        lines.len(),
        audit0 + 1,
        "no ledger approval line: the answer is the approval"
    );
    assert_eq!(commit["kind"], json!("commit"), "{commit}");
    assert_eq!(
        commit["approval"]["source"],
        json!("elicitation"),
        "{commit}"
    );
    assert_eq!(commit["approval"]["by"], json!("acc-elicit"), "{commit}");
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(0)
    );

    // The same token again: replayed, and no new prompt.
    let r = p.call_tool(
        "nas_share_delete",
        json!({"name": "media", "confirm_token": tok}),
    );
    assert_refused(&acc::envelope(&r), "E_PLAN_INVALID", "replayed");
    assert!(
        p.recv(Duration::from_millis(300)).is_none(),
        "no second prompt"
    );
    // Exactly the one prompt that was answered; none during the replay
    // reply, before it, or after it.
    finish_expecting_prompts(p, 1);
}

#[test]
fn h21_decline_and_cancel_approve_nothing_and_are_not_resent() {
    for (answer, outcome) in [("decline", "declined"), ("cancel", "cancelled")] {
        let root = Root::v2(&format!("h21-{answer}"), &["media"]);
        let mut p = start(&root, json!({"elicitation": {}}));
        let tok = issue(&mut p);
        let before = root.files();
        call_start(&mut p, CALL, json!({"name": "media", "confirm_token": tok}));
        let req = wait_request(&mut p, "elicitation/create");
        p.send_raw(
            &json!({"jsonrpc": "2.0", "id": req["id"], "result": {"action": answer}}).to_string(),
        );
        let env = finish(&mut p, CALL);
        assert_refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
        assert_eq!(
            env["error"]["details"]["elicitation"],
            json!(outcome),
            "{env}"
        );
        assert!(root.share_names().contains(&"media".to_owned()));
        assert_one_refusal(
            &before,
            &root.files(),
            CAP,
            "E_CONFIRMATION_REQUIRED",
            "approval_pending",
            &tok,
        );
        assert_eq!(
            root.state_doc()["approvals"].as_array().map(Vec::len),
            Some(0),
            "no ledger record"
        );
        assert!(p.recv(Duration::from_millis(300)).is_none(), "not re-sent");
        finish_expecting_prompts(p, 1);
    }
}

#[test]
fn h21_a_client_that_did_not_declare_elicitation_is_never_asked() {
    let root = Root::v2("h21n", &["media"]);
    let mut p = start(&root, json!({}));
    let tok = issue(&mut p);
    let before = root.files();
    let r = p.call_tool(
        "nas_share_delete",
        json!({"name": "media", "confirm_token": tok}),
    );
    let env = acc::envelope(&r);
    assert_refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert!(
        p.recv(Duration::from_millis(300)).is_none(),
        "no elicitation request was sent"
    );
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_CONFIRMATION_REQUIRED",
        "approval_pending",
        &tok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));
    // No elicitation/create frame at all: not before the reply (consumed
    // while waiting for it), not after.
    finish_expecting_prompts(p, 0);
}
