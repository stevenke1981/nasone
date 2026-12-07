//! X2-01a + X2-01b, ADR-002 section 10 gate H21 (MCP elicitation), through the REAL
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
use acc::{McpProc, Root, mcp_exe, nas};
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
    start_at(root, caps, "destructive")
}

/// Same with the process risk ceiling `ceiling` (`admin` for the admin
/// capabilities).
fn start_at(root: &Root, caps: Value, ceiling: &str) -> McpProc {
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
            ceiling,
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
    let root = Root::current("h21a", &["media", "keep"]);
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
        let root = Root::current(&format!("h21-{answer}"), &["media"]);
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
    let root = Root::current("h21n", &["media"]);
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

// ===========================================================================
// X2-01b: the rest of H21 against the real binary
//
// H21: "elicitation: accept, decline, cancel, timeout, disconnect, no
// capability declared, a policy change during the wait, expiry" -> "only an
// accept that survives the re-verification executes".
//
// "Expiry during the wait" is covered in two layers.
//
// The real binary CAN reach an accept after `exp`: `approval.rs` arms a
// relative timer of the token's remaining lifetime in whole seconds
// (`exp - now`, both truncated to seconds), so rounding, the time the prompt
// takes to reach the client and re-taking the lock after the reply leave
// slack at the boundary. That boundary is not controllable from outside the
// process, so the native stdio tests below cover what is observable in real
// time: the timeout (`approval_pending`), a late reply that is dropped, and
// the same token refused as `expired` on retry.
//
// The accept-then-expired path itself (accept -> ADR-002 §4.4 re-verify
// under the exclusive lock -> `E_PLAN_STALE`/`expired`) runs in process with
// a controllable clock: `nasone-mcp/tests/l204_high_risk.rs`.
// ===========================================================================

use acc::ident::{effective, entries, perm};

const TTL5: &str = "[profiles.default]\nmax_risk = \"admin\"\ntoken_ttl_secs = 5\n";

/// The response to request `id`, waiting up to 60 s (the wait is for an
/// observable event, never a tuned delay).
fn response(p: &mut McpProc, id: u64) -> Value {
    let end = Instant::now() + Duration::from_secs(60);
    while Instant::now() < end {
        if let Some(v) = p.recv(Duration::from_millis(200))
            && v.get("id") == Some(&json!(id))
            && v.get("method").is_none()
        {
            return v;
        }
    }
    panic!("no response to request {id} within 60 s");
}

fn answer(p: &mut McpProc, req: &Value, action: &str) {
    p.send_raw(
        &json!({"jsonrpc": "2.0", "id": req["id"], "result": {"action": action}}).to_string(),
    );
}

fn tok_exp_ms(tok: &str) -> u128 {
    u128::from(payload_of(tok)["exp"].as_u64().expect("exp")) * 1000
}

fn call_tool_start(p: &mut McpProc, id: u64, tool: &str, args: Value) {
    p.send_raw(
        &json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
                "params": {"name": tool, "arguments": args}})
        .to_string(),
    );
}

#[test]
fn h21_timeout_approves_nothing_a_late_accept_is_dropped_and_the_token_then_expires() {
    let root = Root::current("h21t", &["media"]);
    root.config(TTL5);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);
    let before = root.files();
    call_start(&mut p, CALL, json!({"name": "media", "confirm_token": tok}));
    let req = wait_request(&mut p, "elicitation/create");
    // No answer: the wait ends by itself, at the latest when the token
    // would expire.
    let reply = response(&mut p, CALL);
    let env = acc::envelope(&reply);
    assert_refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("timeout"),
        "{env}"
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
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(0)
    );

    // The accept that arrives after the wait ended is not a request any
    // more: it approves nothing and nothing breaks.
    answer(&mut p, &req, "accept");
    let after_late = root.files();
    let list = p.request("tools/list", json!({}));
    assert!(list["result"]["tools"].is_array(), "{list}");
    assert_eq!(root.files(), after_late, "a dropped answer wrote");
    assert!(root.share_names().contains(&"media".to_owned()));

    // Once the clock has passed the token's expiry the same token is
    // `expired`, without a new prompt.
    sleep_until_unix_ms(tok_exp_ms(&tok) + 300);
    let before = root.files();
    let r = p.call_tool(
        "nas_share_delete",
        json!({"name": "media", "confirm_token": tok}),
    );
    assert_refused(&acc::envelope(&r), "E_PLAN_STALE", "expired");
    assert_one_refusal(&before, &root.files(), CAP, "E_PLAN_STALE", "expired", &tok);
    assert!(root.share_names().contains(&"media".to_owned()));
    finish_expecting_prompts(p, 1);
}

#[test]
fn h21_disconnect_while_the_prompt_is_open_executes_nothing() {
    let root = Root::current("h21d", &["media"]);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);
    let before = root.files();
    call_start(&mut p, CALL, json!({"name": "media", "confirm_token": tok}));
    let _ = wait_request(&mut p, "elicitation/create");
    // The client goes away without answering (stdin closes).
    let status = p.close_and_wait_exit();
    assert!(status.success(), "nas-mcp exit status {status:?}");
    assert_eq!(prompts_seen(&p).len(), 1, "exactly the one prompt");
    // Nothing ran, nothing was approved.
    assert!(root.share_names().contains(&"media".to_owned()));
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(0)
    );
    let after = root.files();
    assert_eq!(
        after.state, before.state,
        "a disconnect committed something"
    );
    // The refusal is audited like any other `approval_pending` (4.5(c), 6.4):
    // zero or one line, never a commit or an approval.
    let added = json_lines(&after.appended_since(&before));
    assert!(added.len() <= 1, "{added:?}");
    for l in &added {
        assert_eq!(l["kind"], json!("refusal"), "{l}");
        assert_eq!(l["reason"], json!("approval_pending"), "{l}");
    }
}

#[test]
fn h21_an_error_answer_approves_nothing() {
    let root = Root::current("h21e", &["media"]);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);
    let before = root.files();
    call_start(&mut p, CALL, json!({"name": "media", "confirm_token": tok}));
    let req = wait_request(&mut p, "elicitation/create");
    p.send_raw(
        &json!({"jsonrpc": "2.0", "id": req["id"],
                "error": {"code": -32603, "message": "client broke"}})
        .to_string(),
    );
    let env = finish(&mut p, CALL);
    assert_refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("failed"),
        "{env}"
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
    finish_expecting_prompts(p, 1);
}

/// Opens the prompt for `media`'s delete, runs `during` while it is open and
/// accepts afterwards; returns the final envelope.
fn accept_after(p: &mut McpProc, tok: &str, during: impl FnOnce()) -> Value {
    call_start(p, CALL, json!({"name": "media", "confirm_token": tok}));
    let req = wait_request(p, "elicitation/create");
    during();
    answer(p, &req, "accept");
    finish(p, CALL)
}

#[test]
fn h21_a_policy_change_during_the_wait_is_refused_after_the_accept() {
    // (1) the profile no longer allows the risk.
    let root = Root::current("h21p1", &["media"]);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);
    let before = root.files();
    let env = accept_after(&mut p, &tok, || {
        root.config("[profiles.default]\nmax_risk = \"write\"\n");
    });
    assert_eq!(env["ok"], json!(false), "{env}");
    assert_eq!(env["error"]["code"], json!("E_PERMISSION_DENIED"), "{env}");
    assert_eq!(
        env["error"]["details"]["rule"],
        json!("profile.max_risk"),
        "{env}"
    );
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PERMISSION_DENIED",
        "profile.max_risk",
        &tok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));
    finish_expecting_prompts(p, 1);

    // (2) the policy changed but still allows it (an unrelated deny): the
    // token was issued under the old policy.
    let root = Root::current("h21p2", &["media"]);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);
    let before = root.files();
    let env = accept_after(&mut p, &tok, || {
        root.config(&format!("{ADMIN}deny = [\"share.update\"]\n"));
    });
    assert_refused(&env, "E_PLAN_STALE", "policy_changed");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_STALE",
        "policy_changed",
        &tok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));
    finish_expecting_prompts(p, 1);

    // (3) the policy forbids exactly this capability.
    let root = Root::current("h21p3", &["media"]);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);
    let before = root.files();
    let env = accept_after(&mut p, &tok, || {
        root.config(&format!("{ADMIN}deny = [\"share.delete\"]\n"));
    });
    assert_eq!(env["error"]["code"], json!("E_PERMISSION_DENIED"), "{env}");
    assert_eq!(
        env["error"]["details"]["rule"],
        json!("profile.deny"),
        "{env}"
    );
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PERMISSION_DENIED",
        "profile.deny",
        &tok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));
    finish_expecting_prompts(p, 1);
}

#[test]
fn h21_a_state_change_during_the_wait_is_refused_after_the_accept() {
    let root = Root::current("h21s", &["media"]);
    let mut p = start(&root, json!({"elicitation": {}}));
    let tok = issue(&mut p);
    let before = root.files();
    let env = accept_after(&mut p, &tok, || {
        // The real `nas` takes the lock the waiting server does not hold.
        let u = nas(
            &root.state(),
            &[
                "share",
                "update",
                "media",
                "--description",
                "changed during the wait",
            ],
        );
        assert_eq!(u.code, 0, "{}", u.env);
    });
    assert_refused(&env, "E_PLAN_STALE", "state_changed");
    // (The update committed one revision; the refusal is the only line the
    // delete added.)
    let after = root.files();
    let added = json_lines(&after.appended_since(&before));
    let kinds: Vec<_> = added
        .iter()
        .map(|l| l["kind"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(kinds, ["commit", "refusal"], "{added:?}");
    assert!(root.share_names().contains(&"media".to_owned()));
    finish_expecting_prompts(p, 1);
}

#[test]
fn h21_an_admin_capability_is_approved_by_elicitation_too() {
    let root = Root::people("h21a");
    let st = root.state();
    let mut p = start_at(&root, json!({"elicitation": {}}), "admin");
    let args =
        json!({"name": "media", "principal_kind": "user", "principal": "alice", "access": "rw"});
    let tool = "nas_share_permission_set";
    let tok = {
        let mut a = args.clone();
        a["dry_run"] = json!(true);
        token_of(&acc::envelope(&p.call_tool(tool, a)))
    };

    // Decline: nothing changes.
    let before = root.files();
    let mut a = args.clone();
    a["confirm_token"] = json!(tok);
    call_tool_start(&mut p, CALL, tool, a.clone());
    let req = wait_request(&mut p, "elicitation/create");
    let msg = req["params"]["message"].as_str().expect("message");
    for needle in [
        "admin",
        "share.permission.set",
        "permission media/user/alice",
        "profile `default`",
    ] {
        assert!(msg.contains(needle), "prompt lacks {needle:?}: {msg}");
    }
    assert!(!msg.contains(&tok), "the token is never shown");
    answer(&mut p, &req, "decline");
    let env = finish(&mut p, CALL);
    assert_refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_one_refusal(
        &before,
        &root.files(),
        "share.permission.set",
        "E_CONFIRMATION_REQUIRED",
        "approval_pending",
        &tok,
    );
    assert_eq!(entries(&st, "media"), vec![]);

    // Accept (a new redeem of the same, still unspent token): it runs.
    call_tool_start(&mut p, CALL + 1, tool, a);
    let req = wait_request(&mut p, "elicitation/create");
    answer(&mut p, &req, "accept");
    let env = finish(&mut p, CALL + 1);
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(effective(&st, "media", "alice")["access"], json!("rw"));
    let _ = perm; // (the CLI builder is used by the other gates)
    let commit = root.audit_lines().pop().expect("commit");
    assert_eq!(commit["kind"], json!("commit"), "{commit}");
    assert_eq!(commit["risk"], json!("admin"), "{commit}");
    assert_eq!(
        commit["approval"]["source"],
        json!("elicitation"),
        "{commit}"
    );
    assert_eq!(commit["approval"]["by"], json!("acc-elicit"), "{commit}");
    finish_expecting_prompts(p, 2);

    // user.delete (destructive) and group.delete (admin) are asked as well.
    let mut p = start_at(&root, json!({"elicitation": {}}), "admin");
    for (tool, name) in [("nas_user_delete", "bob"), ("nas_group_delete", "blocked")] {
        let tok = {
            let r = p.call_tool(tool, json!({"name": name, "dry_run": true}));
            token_of(&acc::envelope(&r))
        };
        call_tool_start(
            &mut p,
            CALL,
            tool,
            json!({"name": name, "confirm_token": tok}),
        );
        let req = wait_request(&mut p, "elicitation/create");
        assert!(
            req["params"]["message"]
                .as_str()
                .unwrap()
                .contains("Data loss: certain"),
            "{req}"
        );
        answer(&mut p, &req, "accept");
        let env = finish(&mut p, CALL);
        assert_eq!(env["ok"], json!(true), "{tool}: {env}");
    }
    assert_eq!(nas(&st, &["user", "get", "bob"]).code, 3);
    assert_eq!(nas(&st, &["group", "get", "blocked"]).code, 3);
    finish_expecting_prompts(p, 2);
}

#[test]
fn h21_the_secret_capability_is_never_offered_for_elicitation() {
    // user.password.set has no MCP face at all, so no prompt can carry or
    // approve it.
    let root = Root::people("h21sec");
    let mut p = start_at(&root, json!({"elicitation": {}}), "admin");
    let before = root.snapshot();
    let r = p.call_tool(
        "nas_user_password_set",
        json!({"name": "alice", "password": "x", "confirm_token": "nt1.a.b"}),
    );
    let env = acc::envelope(&r);
    assert_eq!(env["error"]["code"], json!("E_PERMISSION_DENIED"), "{env}");
    assert_eq!(
        env["error"]["details"]["reason"],
        json!("secret_input_not_allowed_via_mcp"),
        "{env}"
    );
    assert!(root.snapshot() == before);
    finish_expecting_prompts(p, 0);
}

#[test]
fn h21_a_large_plan_shows_every_affected_and_removed_item_in_the_prompt() {
    // X2-02-01: the prompt used to list only the first 20 items of each
    // list. 25 permission entries for `alice` make `user.delete` cascade 25
    // removals; the human must see all of them, the last one included.
    use acc::ident::{perm_set, share_create, user_create};
    const N: usize = 25;
    let root = Root::current("h21l", &[]);
    let st = root.state();
    user_create(&st, "alice");
    let shares: Vec<String> = (0..N).map(|i| format!("s{i:02}")).collect();
    for s in &shares {
        share_create(&st, s);
        perm_set(&st, s, "user", "alice", "rw");
    }

    let mut p = start(&root, json!({"elicitation": {}}));
    let tool = "nas_user_delete";
    let tok = token_of(&acc::envelope(
        &p.call_tool(tool, json!({"name": "alice", "dry_run": true})),
    ));
    call_tool_start(
        &mut p,
        CALL,
        tool,
        json!({"name": "alice", "confirm_token": tok}),
    );
    let req = wait_request(&mut p, "elicitation/create");
    let msg = req["params"]["message"].as_str().expect("message");
    assert!(msg.contains("user alice"), "prompt lacks the user: {msg}");
    for s in &shares {
        let item = format!("permission {s}/user/alice");
        assert!(msg.contains(&item), "prompt lacks {item:?}: {msg}");
    }
    assert!(!msg.contains("more"), "nothing is summarised away: {msg}");
    assert!(!msg.contains(&tok), "the token is never shown");
    answer(&mut p, &req, "accept");
    let env = finish(&mut p, CALL);
    assert_eq!(env["ok"], json!(true), "{env}");
    for s in &shares {
        assert_eq!(entries(&st, s), vec![], "{s} keeps no entry for alice");
    }
    finish_expecting_prompts(p, 1);
}
