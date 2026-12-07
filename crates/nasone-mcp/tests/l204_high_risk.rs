//! L2-04: high-risk projection, secret exclusion and human approval over MCP
//! (ADR-002 §3, §4.1, §4.5, §8; H9, H20, H21), through the real line filter
//! and rmcp server over a duplex, against an in-memory v2 backend.

mod common;
mod support;
mod v2;

use std::time::Duration;

use nasone_core::backend::ApprovalRecord;
use nasone_core::invoke::{Actor, ActorKind, ApprovalVerdict, Invoker, Via};
use nasone_core::registry::Risk;
use nasone_core::token;
use serde_json::{Value, json};
use v2::mem_v2::initial_key;
use v2::{CLIENT_NAME, Setup, T0, start};

fn props(tool: &Value) -> &serde_json::Map<String, Value> {
    tool["inputSchema"]["properties"]
        .as_object()
        .unwrap_or_else(|| panic!("no properties: {tool}"))
}

fn tool<'a>(tools: &'a [Value], name: &str) -> Option<&'a Value> {
    tools.iter().find(|t| t["name"] == json!(name))
}

fn names(tools: &[Value]) -> Vec<String> {
    let mut v: Vec<String> = tools
        .iter()
        .map(|t| t["name"].as_str().unwrap_or_default().to_owned())
        .collect();
    v.sort();
    v
}

fn refused(env: &Value, code: &str, reason: &str) {
    assert_eq!(env["ok"], json!(false), "{env}");
    assert_eq!(env["error"]["code"], json!(code), "{env}");
    assert_eq!(env["error"]["details"]["reason"], json!(reason), "{env}");
    assert_eq!(env["plan"], Value::Null, "{env}");
    assert_eq!(env["data"], Value::Null, "{env}");
}

// ---------------------------------------------------------------------------
// tools/list projection (H20)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tools_list_projects_high_risk_tools_by_max_risk() {
    for (max_risk, expected) in [
        (Risk::Read, &[][..]),
        (Risk::Write, &["nas_share_create"][..]),
        (
            Risk::Destructive,
            &["nas_share_create", "nas_share_delete"][..],
        ),
        (
            Risk::Admin,
            &["nas_share_create", "nas_share_delete", "nas_share_seal"][..],
        ),
    ] {
        let mut c = start(Setup::ledger(max_risk)).await;
        let tools = c.list_tools().await;
        assert_eq!(names(&tools), expected, "--max-risk {max_risk}");
        c.close().await;
    }

    let mut c = start(Setup::ledger(Risk::Admin)).await;
    let tools = c.list_tools().await;
    for name in ["nas_share_delete", "nas_share_seal"] {
        let t = tool(&tools, name).expect(name);
        assert_eq!(t["annotations"]["destructiveHint"], json!(true), "{t}");
        assert_eq!(t["annotations"]["readOnlyHint"], json!(false), "{t}");
        let p = props(t);
        assert_eq!(p["dry_run"]["type"], json!("boolean"), "{t}");
        assert_eq!(p["confirm_token"]["type"], json!("string"), "{t}");
        let required = t["inputSchema"]["required"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(!required.contains(&json!("confirm_token")), "{t}");
        assert!(!required.contains(&json!("dry_run")), "{t}");
        assert!(t["outputSchema"].is_object(), "{t}");
    }
    let create = tool(&tools, "nas_share_create").expect("create");
    assert_eq!(create["annotations"]["destructiveHint"], json!(false));
    assert!(props(create).contains_key("dry_run"));
    assert!(!props(create).contains_key("confirm_token"));
    c.close().await;
}

#[tokio::test]
async fn secret_capability_is_never_listed_nor_offered_elsewhere() {
    let mut c = start(Setup::elicitation()).await;
    let list = c.request("tools/list", json!({})).await;
    let text = list.to_string();
    for needle in [
        "password",
        "user_password_set",
        "user.password.set",
        "x-nasone-secret",
    ] {
        assert!(!text.contains(needle), "tools/list leaks {needle}: {text}");
    }
    // No resources, no catalog over MCP.
    let init_caps = c.request("resources/list", json!({})).await;
    assert!(init_caps.get("error").is_some(), "{init_caps}");
    let tpl = c.request("resources/templates/list", json!({})).await;
    assert!(tpl.get("error").is_some(), "{tpl}");
    c.close().await;
}

// ---------------------------------------------------------------------------
// Direct calls
// ---------------------------------------------------------------------------

#[tokio::test]
async fn secret_capability_direct_call_is_refused_before_decoding() {
    const MARKER: &str = "MARKER-pw-9f3c";
    let mut c = start(Setup::elicitation()).await;
    let before = c.backend.files();
    for args in [
        json!({"name": "bob", "password": MARKER}),
        json!({"name": "bob", "password": MARKER, "dry_run": true}),
        json!({"name": "bob", "password": MARKER, "confirm_token": "nt1.x.y"}),
        // Malformed input is not looked at either.
        json!({"name": 5, "password": [MARKER], "dry_run": "yes", "extra": MARKER}),
        json!({}),
    ] {
        let id = c.start_call("nas_user_password_set", args.clone()).await;
        let resp = c.wait_id(&id).await;
        assert!(!resp.to_string().contains(MARKER), "{resp}");
        let env = support::envelope_of(&resp["result"]);
        refused(
            &env,
            "E_PERMISSION_DENIED",
            "secret_input_not_allowed_via_mcp",
        );
    }
    assert!(!c.saw("elicitation/create"));
    assert_eq!(c.backend.files(), before, "no byte may change");
    c.close().await;
}

#[tokio::test]
async fn hidden_high_risk_tool_is_still_refused_by_the_invoker() {
    let mut c = start(Setup::ledger(Risk::Write)).await;
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "dry_run": true}),
        )
        .await;
    assert_eq!(env["ok"], json!(false), "{env}");
    assert_eq!(env["error"]["code"], json!("E_PERMISSION_DENIED"), "{env}");
    assert!(c.media_exists());
    c.close().await;
}

// ---------------------------------------------------------------------------
// Ledger flow (H9 over MCP)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ledger_flow_token_missing_dry_run_and_approval_pending() {
    let mut c = start(Setup::ledger(Risk::Admin)).await;

    // No token at all.
    let before = c.backend.files();
    let env = c.call("nas_share_delete", json!({"name": "media"})).await;
    refused(&env, "E_CONFIRMATION_REQUIRED", "token_missing");
    assert!(!env.to_string().contains("nt1."), "{env}");
    assert_eq!(c.backend.files().0, before.0, "state unchanged");

    // Dry-run: plan + confirmation, nothing written.
    let before = c.backend.files();
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "dry_run": true}),
        )
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["dry_run"], json!(true));
    let conf = &env["plan"]["confirmation"];
    let tok = conf["token"].as_str().expect("token");
    assert!(tok.starts_with("nt1."), "{env}");
    assert!(conf["expires_at"].is_string(), "{env}");
    assert_eq!(conf["approve_command"], json!(format!("nas approve {tok}")));
    assert_eq!(env["plan"]["data_loss"], json!("certain"));
    assert_eq!(c.backend.files(), before, "a dry-run writes nothing");
    let tok = tok.to_owned();

    // Redeem without approval: approval_pending, one refusal line.
    let (state_before, _) = c.backend.files();
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert!(
        env["error"]["details"].get("elicitation").is_none(),
        "{env}"
    );
    assert_eq!(c.backend.files().0, state_before, "state unchanged");
    assert_eq!(c.audit_kinds().last().map(String::as_str), Some("refusal"));
    assert!(c.media_exists());
    assert!(!c.saw("elicitation/create"));

    // A ledger approval lets the same token through.
    approve_in_ledger(&c, &tok);
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert!(!c.media_exists());
    let commit = c.backend.audit_lines().pop().expect("commit line");
    assert_eq!(commit["kind"], json!("commit"));
    assert_eq!(commit["approval"]["source"], json!("ledger"));
    c.close().await;
}

/// Writes a ledger record for `tok` as `nas approve` would.
fn approve_in_ledger(c: &v2::Client, tok: &str) {
    let payload = token::verify(&initial_key(), tok).expect("token verifies");
    c.backend.edit(|s| {
        s.approvals.push(ApprovalRecord {
            token_digest: token::token_digest(tok),
            nonce: payload.nonce.clone(),
            kg: payload.kg,
            approved_by: "alice".into(),
            approved_at: T0,
            exp: payload.exp,
        });
    });
}

// ---------------------------------------------------------------------------
// Elicitation (H21)
// ---------------------------------------------------------------------------

async fn redeem_start(c: &mut v2::Client, tok: &str) -> Value {
    c.start_call(
        "nas_share_delete",
        json!({"name": "media", "confirm_token": tok}),
    )
    .await
}

#[tokio::test]
async fn elicitation_accept_executes_with_an_elicitation_approval() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    assert!(!c.saw("elicitation/create"), "a dry-run never asks");
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    let params = &req["params"];
    assert_eq!(params["mode"], json!("form"), "{req}");
    assert!(params["requestedSchema"].is_object(), "{req}");
    let msg = params["message"].as_str().expect("message");
    for needle in [
        "destructive",
        "share.delete",
        "profile `default`",
        "share media",
        "permission media/group:90",
        "permission media/user:70",
        "Data loss: certain",
        "OS user `alice`",
    ] {
        assert!(msg.contains(needle), "message lacks {needle:?}: {msg}");
    }
    assert!(!msg.contains(&tok), "the token is not shown");
    assert!(c.media_exists(), "nothing runs before the answer");
    c.reply(&req, json!({"action": "accept"})).await;
    let env = c.finish_call(&id).await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["data"]["deleted"], json!("media"));
    assert!(!c.media_exists());
    let commit = c.backend.audit_lines().pop().expect("commit line");
    assert_eq!(commit["kind"], json!("commit"));
    assert_eq!(
        commit["approval"],
        json!({"source": "elicitation", "by": CLIENT_NAME})
    );
    assert!(c.backend.state().approvals.is_empty(), "no ledger record");

    // The same token again: replayed, no prompt.
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    refused(&env, "E_PLAN_INVALID", "replayed");
    assert!(!c.saw("elicitation/create"));
    c.close().await;
}

/// Decline / cancel / unknown answers: not approved, nothing re-sent,
/// approval_pending with `details.elicitation`, one refusal line.
#[tokio::test]
async fn elicitation_decline_cancel_and_odd_answers_approve_nothing() {
    for (answer, outcome) in [
        (json!({"action": "decline"}), "declined"),
        (json!({"action": "cancel"}), "cancelled"),
    ] {
        let mut c = start(Setup::elicitation()).await;
        let tok = c.issue_delete().await;
        let (state_before, audit_before) = c.backend.files();
        let id = redeem_start(&mut c, &tok).await;
        let req = c.wait_server_request("elicitation/create").await;
        c.reply(&req, answer.clone()).await;
        let env = c.finish_call(&id).await;
        refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
        assert_eq!(
            env["error"]["details"]["elicitation"],
            json!(outcome),
            "{env}"
        );
        assert_eq!(env["capability"], json!("share.delete"));
        assert_eq!(env["meta"]["profile"], json!("default"));
        assert!(c.media_exists());
        assert_eq!(c.backend.files().0, state_before, "state unchanged");
        assert!(c.backend.state().approvals.is_empty(), "no ledger record");
        let (_, audit_after) = c.backend.files();
        assert!(audit_after.starts_with(&audit_before));
        let lines = c.backend.audit_lines();
        let last = lines.last().expect("refusal line");
        assert_eq!(last["kind"], json!("refusal"), "{last}");
        assert!(!String::from_utf8_lossy(&audit_after).contains(&tok));
        // Not re-sent.
        assert!(c.recv_within(Duration::from_millis(300)).await.is_none());
        c.close().await;
    }

    // A JSON-RPC error answer is not an approval either.
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    c.send(&json!({"jsonrpc":"2.0","id":req["id"],
        "error":{"code":-32601,"message":"no UI"}}))
        .await;
    let env = c.finish_call(&id).await;
    refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("failed"),
        "{env}"
    );
    assert!(c.media_exists());
    c.close().await;
}

#[tokio::test]
async fn elicitation_timeout_is_the_tokens_remaining_life_and_a_late_accept_is_dropped() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    // 1 s of validity left: the prompt waits at most that long.
    let exp = token::verify(&initial_key(), &tok).expect("verify").exp;
    c.clock.set(exp - 1);
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    let env = c.finish_call(&id).await;
    refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("timeout"),
        "{env}"
    );
    // rmcp tells the client to stop asking.
    assert!(
        c.backlog_or_next("notifications/cancelled").await,
        "expected notifications/cancelled"
    );
    // A late accept changes nothing.
    c.clock.set(T0);
    c.reply(&req, json!({"action": "accept"})).await;
    assert!(c.recv_within(Duration::from_millis(300)).await.is_none());
    assert!(c.media_exists());
    c.close().await;

    // The server-side cap applies too.
    let mut setup = Setup::elicitation();
    setup.max_wait = Some(Duration::from_millis(300));
    let mut c = start(setup).await;
    let tok = c.issue_delete().await;
    let id = redeem_start(&mut c, &tok).await;
    let _req = c.wait_server_request("elicitation/create").await;
    let env = c.finish_call(&id).await;
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("timeout"),
        "{env}"
    );
    assert!(c.media_exists());
    c.close().await;
}

#[tokio::test]
async fn elicitation_disconnect_executes_nothing() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let commits = c.backend.commits.load(std::sync::atomic::Ordering::SeqCst);
    let _id = redeem_start(&mut c, &tok).await;
    let _req = c.wait_server_request("elicitation/create").await;
    // The client goes away while the prompt is open.
    c.close().await;
    assert!(c.media_exists());
    assert_eq!(
        c.backend.commits.load(std::sync::atomic::Ordering::SeqCst),
        commits
    );
    assert!(c.backend.state().approvals.is_empty());
}

#[tokio::test]
async fn elicitation_policy_change_or_expiry_during_the_wait_is_refused_after_accept() {
    // Policy: the profile now denies share.delete.
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    c.config
        .write_config("[profiles.default]\nmax_risk = \"admin\"\ndeny = [\"share.delete\"]\n");
    c.reply(&req, json!({"action": "accept"})).await;
    let env = c.finish_call(&id).await;
    assert_eq!(env["ok"], json!(false), "{env}");
    assert_eq!(env["error"]["code"], json!("E_PERMISSION_DENIED"), "{env}");
    assert!(c.media_exists());
    c.close().await;

    // Policy: still allowed but different (policy hash changed).
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    c.config
        .write_config("[profiles.default]\nmax_risk = \"admin\"\ndeny = [\"share.seal\"]\n");
    c.reply(&req, json!({"action": "accept"})).await;
    let env = c.finish_call(&id).await;
    refused(&env, "E_PLAN_STALE", "policy_changed");
    assert!(c.media_exists());
    c.close().await;

    // Expiry.
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let exp = token::verify(&initial_key(), &tok).expect("verify").exp;
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    c.clock.set(exp);
    c.reply(&req, json!({"action": "accept"})).await;
    let env = c.finish_call(&id).await;
    refused(&env, "E_PLAN_STALE", "expired");
    assert!(c.media_exists());
    c.close().await;
}

#[tokio::test]
async fn elicitation_not_sent_without_client_capability() {
    let mut setup = Setup::elicitation();
    setup.client_caps = json!({});
    let mut c = start(setup).await;
    let tok = c.issue_delete().await;
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("no_capability"),
        "{env}"
    );
    assert!(!c.saw("elicitation/create"));
    assert!(c.media_exists());

    // URL-only elicitation is not form elicitation.
    c.close().await;
    let mut setup = Setup::elicitation();
    setup.client_caps = json!({"elicitation": {"url": {}}});
    let mut c = start(setup).await;
    let tok = c.issue_delete().await;
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("no_capability"),
        "{env}"
    );
    assert!(!c.saw("elicitation/create"));
    c.close().await;
}

#[tokio::test]
async fn elicitation_not_sent_on_protocol_2026_07_28() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let id = c
        .send_request(
            "tools/call",
            json!({"name": "nas_share_delete",
            "arguments": {"name": "media", "confirm_token": tok},
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": "2026-07-28",
                // Even a client declaring elicitation gets no request.
                "io.modelcontextprotocol/clientCapabilities": {"elicitation": {}},
                "io.modelcontextprotocol/clientInfo": {"name": CLIENT_NAME, "version": "0"}
            }}),
        )
        .await;
    let resp = c.wait_id(&id).await;
    assert!(!c.saw("elicitation/create"), "no server-to-client request");
    let result = resp
        .get("result")
        .unwrap_or_else(|| panic!("tool result expected: {resp}"));
    let env = support::envelope_of(result);
    refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(
        env["error"]["details"]["elicitation"],
        json!("protocol_forbids_requests"),
        "{env}"
    );
    assert!(c.media_exists());
    c.close().await;
}

#[tokio::test]
async fn elicitation_skipped_for_tokens_the_invoker_rejects_or_the_ledger_approved() {
    let mut c = start(Setup::elicitation()).await;
    // Malformed token.
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": "nt1.bad"}),
        )
        .await;
    refused(&env, "E_PLAN_INVALID", "malformed");
    // Token for another input.
    let tok = c.issue_delete().await;
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "other", "confirm_token": tok}),
        )
        .await;
    refused(&env, "E_PLAN_INVALID", "input");
    // Token of another tool.
    let env = c
        .call(
            "nas_share_seal",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    refused(&env, "E_PLAN_INVALID", "capability");
    // Expired.
    let exp = token::verify(&initial_key(), &tok).expect("verify").exp;
    c.clock.set(exp);
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    refused(&env, "E_PLAN_STALE", "expired");
    c.clock.set(T0);
    // A dry-run with a token field is still a dry-run: no prompt.
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "dry_run": true, "confirm_token": tok}),
        )
        .await;
    assert_eq!(env["dry_run"], json!(true), "{env}");
    assert!(!c.saw("elicitation/create"), "none of these asks a human");

    // Already approved in the ledger: runs without a prompt.
    approve_in_ledger(&c, &tok);
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert!(!c.saw("elicitation/create"));
    assert!(!c.media_exists());
    c.close().await;
}

#[tokio::test]
async fn tools_list_answers_while_an_elicitation_is_open() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    let tools = c.list_tools().await;
    assert!(tool(&tools, "nas_share_delete").is_some());
    c.reply(&req, json!({"action": "decline"})).await;
    let env = c.finish_call(&id).await;
    refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    c.close().await;
}

#[tokio::test]
async fn admin_tool_elicitation() {
    let mut c = start(Setup::elicitation()).await;
    let env = c
        .call("nas_share_seal", json!({"name": "media", "dry_run": true}))
        .await;
    let tok = env["plan"]["confirmation"]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let id = c
        .start_call(
            "nas_share_seal",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    let req = c.wait_server_request("elicitation/create").await;
    assert!(
        req["params"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("admin"),
        "{req}"
    );
    c.reply(&req, json!({"action": "accept"})).await;
    let env = c.finish_call(&id).await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["data"]["description"], json!("sealed"));
    c.close().await;
}

// ---------------------------------------------------------------------------
// Read-only verdict before the prompt (Astra A, ADR-002 §4.4 steps 0–7)
// ---------------------------------------------------------------------------

/// Redeems `tok` for `media` and asserts the refusal, that no
/// `elicitation/create` was sent, that the share still exists, and that the
/// core's read-only verdict reports the same error as the full path.
async fn refused_without_prompt(c: &mut v2::Client, tok: &str, code: &str, reason: &str) {
    let args = json!({"name": "media", "confirm_token": tok});
    let verdict = c
        .invoker()
        .approval_verdict(&nasone_mcp::raw_request(
            "share.delete",
            args.clone(),
            Actor::new(ActorKind::Agent, CLIENT_NAME, Via::Mcp),
        ))
        .expect_err("the verdict refuses");
    assert_eq!(verdict.code.as_str(), code, "{verdict:?}");
    assert_eq!(verdict.reason(), Some(reason), "{verdict:?}");
    // A prompt would block this call until the test client's timeout.
    let env = c.call("nas_share_delete", args).await;
    refused(&env, code, reason);
    assert!(
        !c.saw("elicitation/create"),
        "no prompt for {reason}: {env}"
    );
    assert!(c.media_exists());
    let full = &env["error"];
    assert_eq!(full["message"], json!(verdict.message), "same error: {env}");
    let mut details = serde_json::to_value(&verdict.details).expect("details");
    // `elicitation` is only set when a prompt ended without an accept.
    assert!(full["details"].get("elicitation").is_none(), "{env}");
    if let (Some(a), Some(b)) = (details.as_object_mut(), full["details"].as_object()) {
        a.retain(|k, _| b.contains_key(k));
    }
    assert_eq!(full["details"], details, "same details: {env}");
}

#[tokio::test]
async fn elicitation_policy_changed_after_issuance_is_refused_without_a_prompt() {
    // Still allowed, but the policy hash differs.
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    c.config
        .write_config("[profiles.default]\nmax_risk = \"admin\"\ndeny = [\"share.seal\"]\n");
    refused_without_prompt(&mut c, &tok, "E_PLAN_STALE", "policy_changed").await;
    c.close().await;

    // Now denied: the policy step (1) answers before the token.
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    c.config
        .write_config("[profiles.default]\nmax_risk = \"admin\"\ndeny = [\"share.delete\"]\n");
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    assert_eq!(env["error"]["code"], json!("E_PERMISSION_DENIED"), "{env}");
    assert_ne!(
        env["error"]["details"]["reason"],
        json!("approval_pending"),
        "{env}"
    );
    assert!(!c.saw("elicitation/create"));
    assert!(c.media_exists());
    // The refusal is audited as on the full path.
    assert_eq!(c.audit_kinds().last().map(String::as_str), Some("refusal"));
    c.close().await;
}

#[tokio::test]
async fn elicitation_target_changed_is_state_changed_without_a_prompt() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let uid = c.media.uid;
    // An out-of-band change to a dependent: one ACL entry fewer.
    c.backend.edit(|s| {
        for (u, acl) in &mut s.acl {
            if *u == uid {
                acl.pop();
            }
        }
    });
    refused_without_prompt(&mut c, &tok, "E_PLAN_STALE", "state_changed").await;
    c.close().await;
}

#[tokio::test]
async fn elicitation_token_expiring_while_queued_for_the_lock_is_expired_without_a_prompt() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let exp = token::verify(&initial_key(), &tok).expect("verify").exp;
    // Valid when the call arrives; expired once the shared lock is taken.
    assert!(T0 < exp);
    let clock = c.clock.clone();
    c.backend.set_on_shared_lock(move || clock.set(exp));
    refused_without_prompt(&mut c, &tok, "E_PLAN_STALE", "expired").await;
    c.close().await;
}

#[tokio::test]
async fn elicitation_broken_tail_is_audit_chain_broken_without_a_prompt() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    // Alter one byte of the anchored chain_start line.
    c.backend.edit_audit(|bytes, _| {
        let i = bytes.len() / 2;
        bytes[i] = if bytes[i] == b'x' { b'y' } else { b'x' };
    });
    refused_without_prompt(&mut c, &tok, "E_PRECONDITION", "audit_chain_broken").await;
    c.close().await;
}

#[tokio::test]
async fn elicitation_pending_tail_still_prompts_and_the_commit_completes_it() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    // The committed chain_start line is only partly on disk.
    c.backend.edit_audit(|bytes, _| {
        let keep = bytes.len() - 5;
        bytes.truncate(keep);
    });
    assert_eq!(c.backend.tail(), nasone_core::audit::TailStatus::Pending);
    let verdict = c
        .invoker()
        .approval_verdict(&nasone_mcp::raw_request(
            "share.delete",
            json!({"name": "media", "confirm_token": tok}),
            Actor::new(ActorKind::Agent, CLIENT_NAME, Via::Mcp),
        ))
        .expect("only the approval is missing");
    assert!(
        matches!(verdict, ApprovalVerdict::Missing(_)),
        "{verdict:?}"
    );
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    c.reply(&req, json!({"action": "accept"})).await;
    let env = c.finish_call(&id).await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert!(!c.media_exists());
    assert_eq!(c.backend.tail(), nasone_core::audit::TailStatus::Valid);
    assert_eq!(c.audit_kinds(), vec!["chain_start", "commit"]);
    c.close().await;
}

#[tokio::test]
async fn elicitation_only_approval_missing_prompts_with_the_verified_summary() {
    let mut c = start(Setup::elicitation()).await;
    let tok = c.issue_delete().await;
    let verdict = c
        .invoker()
        .approval_verdict(&nasone_mcp::raw_request(
            "share.delete",
            json!({"name": "media", "confirm_token": tok}),
            Actor::new(ActorKind::Agent, CLIENT_NAME, Via::Mcp),
        ))
        .expect("verdict");
    let ApprovalVerdict::Missing(pending) = verdict else {
        panic!("expected a missing approval: {verdict:?}");
    };
    let payload = token::verify(&initial_key(), &tok).expect("verify");
    assert_eq!(pending.summary, payload.summary);
    assert_eq!(pending.capability, "share.delete");
    assert_eq!((pending.exp, pending.now), (payload.exp, T0));
    // Declining still reports approval_pending, after exactly one prompt.
    let id = redeem_start(&mut c, &tok).await;
    let req = c.wait_server_request("elicitation/create").await;
    c.reply(&req, json!({"action": "decline"})).await;
    let env = c.finish_call(&id).await;
    refused(&env, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(env["error"]["details"]["elicitation"], json!("declined"));
    assert!(c.media_exists());

    // With a ledger approval the verdict is Approved: no prompt, it runs.
    approve_in_ledger(&c, &tok);
    let verdict = c
        .invoker()
        .approval_verdict(&nasone_mcp::raw_request(
            "share.delete",
            json!({"name": "media", "confirm_token": tok}),
            Actor::new(ActorKind::Agent, CLIENT_NAME, Via::Mcp),
        ))
        .expect("verdict");
    assert_eq!(verdict, ApprovalVerdict::Approved);
    let env = c
        .call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert!(!c.backlog_or_next("elicitation/create").await);
    c.close().await;
}
