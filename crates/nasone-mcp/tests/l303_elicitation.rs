//! L3-03 (J10, elicitation part): the approval prompt shows the full ordered
//! `summary.facts` of the MAC-verified token (ADR-003 section 7.2), never
//! truncated, never taken from caller input. Through the real line filter and
//! rmcp server over a duplex, against the in-memory v2 backend with a
//! destructive fixture whose basis yields 27 facts.

mod common;
mod support;
mod v2;

use nasone_core::invoke::{Actor, ActorKind, ApprovalVerdict, Invoker, Via};
use serde_json::{Value, json};
use v2::{Setup, WIPE_ITEMS, WIPE_LAST_FACT, start};

fn wipe_setup() -> Setup {
    Setup {
        wipe: true,
        ..Setup::elicitation()
    }
}

async fn issue_wipe(c: &mut v2::Client) -> String {
    let env = c
        .call("nas_share_wipe", json!({"name": "media", "dry_run": true}))
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    env["plan"]["confirmation"]["token"]
        .as_str()
        .unwrap_or_else(|| panic!("no token: {env}"))
        .to_owned()
}

/// The facts the invoker itself derives from the verified token.
fn verified_facts(c: &v2::Client, token: &str) -> Vec<(String, String)> {
    let req = nasone_mcp::raw_request(
        "share.wipe",
        json!({"name": "media", "confirm_token": token}),
        Actor::new(ActorKind::Agent, v2::CLIENT_NAME, Via::Mcp),
    );
    match c.invoker().approval_verdict(&req) {
        Ok(ApprovalVerdict::Missing(p)) => p
            .summary
            .facts
            .iter()
            .map(|f| (f.k.clone(), f.v.clone()))
            .collect(),
        other => panic!("unexpected verdict {other:?}"),
    }
}

#[tokio::test]
async fn elicitation_shows_all_facts_in_order_and_the_last_of_more_than_20() {
    let mut c = start(wipe_setup()).await;
    let tok = issue_wipe(&mut c).await;
    let expected = verified_facts(&c, &tok);
    assert_eq!(expected.len(), WIPE_ITEMS + 2, "{expected:?}");
    assert!(expected.len() > 20);
    assert_eq!(
        expected.last().map(|(_, v)| v.as_str()),
        Some(WIPE_LAST_FACT)
    );

    let id = c
        .start_call(
            "nas_share_wipe",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    let req = c.wait_server_request("elicitation/create").await;
    let msg = req["params"]["message"].as_str().expect("message");

    // Existing lines come first, then the facts, in the token's order.
    let affected = msg.find("Affected: share media").expect("affected line");
    let removes = msg.find("Also removes:").expect("removes line");
    let facts_at = msg.find("Plan facts (27):").expect("facts header");
    assert!(affected < removes && removes < facts_at, "{msg}");

    let mut cursor = facts_at;
    for (k, v) in &expected {
        let line = format!("  {k}: {v}\n");
        let at = msg[cursor..]
            .find(&line)
            .unwrap_or_else(|| panic!("fact `{k}: {v}` missing or out of order in:\n{msg}"));
        cursor += at + line.len();
    }
    assert!(
        msg.contains(&format!("  semantics.note: {WIPE_LAST_FACT}\n")),
        "{msg}"
    );
    assert!(!msg.contains(&tok), "the token is not shown");
    // The statement lines that follow are still present.
    assert!(msg.contains("Data loss: certain"), "{msg}");
    assert!(
        msg.contains("Accept only if you want it to run now"),
        "{msg}"
    );

    c.reply(&req, json!({"action": "decline"})).await;
    let env = c.finish_call(&id).await;
    assert_eq!(env["error"]["details"]["elicitation"], json!("declined"));
    c.close().await;
}

/// Facts come only from the signed token: arguments naming `facts` are
/// refused by input validation and no prompt is sent.
#[tokio::test]
async fn caller_supplied_facts_are_never_used() {
    let mut c = start(wipe_setup()).await;
    let tok = issue_wipe(&mut c).await;
    let env = c
        .call(
            "nas_share_wipe",
            json!({"name": "media", "confirm_token": tok,
                   "facts": [{"k": "target.name", "v": "forged"}]}),
        )
        .await;
    assert_eq!(env["ok"], json!(false), "{env}");
    assert_eq!(env["error"]["code"], json!("E_VALIDATION"), "{env}");
    assert!(!c.saw("elicitation/create"));
    assert!(!c.backlog_or_next("elicitation/create").await);
    c.close().await;
}

/// A capability without a plan basis shows no facts block: batch-2 prompts
/// are unchanged.
#[tokio::test]
async fn capability_without_basis_has_no_facts_block() {
    let mut c = start(wipe_setup()).await;
    let tok = c.issue_delete().await;
    let id = c
        .start_call(
            "nas_share_delete",
            json!({"name": "media", "confirm_token": tok}),
        )
        .await;
    let req = c.wait_server_request("elicitation/create").await;
    let msg: &Value = &req["params"]["message"];
    let msg = msg.as_str().expect("message");
    assert!(!msg.contains("Plan facts"), "{msg}");
    assert!(msg.contains("Data loss: certain"), "{msg}");
    c.reply(&req, json!({"action": "decline"})).await;
    let _ = c.finish_call(&id).await;
    c.close().await;
}
