//! A redeemed plan token is spent even when its plan changes nothing
//! (`affected = []`). ADR-002 §4.4 step 8 consumes the nonce in the
//! redeeming commit, with no exception for an empty plan, so a second redeem
//! of the same token is refused at step 5 (`E_PLAN_INVALID`/`replayed`).
//! Before the fix the no-change redeem skipped the commit: nothing recorded
//! the nonce and the token could be redeemed again until it expired.
//!
//! Real `nas`, `nas-mcp` and the test approver, on the real mock backend.

mod acc;

use acc::high::*;
use acc::{Root, mcp_call, mcp_finish, nas};
use serde_json::{Value, json};

const CAP: &str = "share.permission.set";

/// CLI arguments of `share.permission.set docs user admin <access>`.
fn set_args(access: &str) -> Vec<String> {
    [
        "share",
        "permission",
        "set",
        "docs",
        "--principal-kind",
        "user",
        "--principal",
        "admin",
        "--access",
        access,
        "--json",
    ]
    .map(str::to_owned)
    .to_vec()
}

fn cli(root: &Root, args: &[String], extra: &[&str]) -> acc::Run {
    let mut all: Vec<&str> = args.iter().map(String::as_str).collect();
    all.extend_from_slice(extra);
    nas(&root.state(), &all)
}

/// The same input as MCP arguments.
fn mcp_args(access: &str) -> Value {
    json!({"name": "docs", "principal_kind": "user", "principal": "admin", "access": access})
}

/// `docs` with user `admin` at `ro`, committed through dry-run, approve,
/// redeem: the starting point where `ro` again is a no-change plan.
fn world(tag: &str) -> Root {
    let root = Root::current(tag, &["docs"]);
    let dry = cli(&root, &set_args("ro"), &["--dry-run"]);
    assert_eq!(dry.code, 0, "{}", dry.env);
    let tok = token_of(&dry.env);
    approve_ok(&root.state(), &tok);
    let r = cli(&root, &set_args("ro"), &["--confirm-token", &tok]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["access"], json!("ro"), "{}", r.env);
    root
}

/// Checks the no-change commit: one `commit` line after the approval,
/// `revision + 1`, the approval recorded, the share's entries untouched.
fn assert_no_change_commit(root: &Root, rev_before: u64, entries_before: &Value, via: &str) {
    assert_eq!(root.revision(), rev_before + 1, "the redeem commits");
    let kinds = root.kinds();
    let n = kinds.len();
    assert_eq!(&kinds[n - 2..], ["approval", "commit"], "{kinds:?}");
    let line = root.audit_lines().pop().expect("commit line");
    assert_eq!(line["capability"], json!(CAP), "{line}");
    assert_eq!(line["revision"], json!(rev_before + 1), "{line}");
    assert_eq!(line["result"], json!({"ok": true}), "{line}");
    assert_eq!(line["approval"]["source"], json!("ledger"), "{line}");
    assert_eq!(line["caller"]["via"], json!(via), "{line}");
    assert_eq!(&permissions(root), entries_before, "no resource change");
}

fn permissions(root: &Root) -> Value {
    let r = nas(
        &root.state(),
        &["share", "permission", "get", "docs", "--json"],
    );
    assert_eq!(r.code, 0, "{}", r.env);
    r.env["data"].clone()
}

#[test]
fn cli_no_change_redeem_spends_the_token() {
    let root = world("nochg-cli");
    let entries = permissions(&root);
    let dry = cli(&root, &set_args("ro"), &["--dry-run"]);
    assert_eq!(dry.code, 0, "{}", dry.env);
    assert_eq!(dry.env["plan"]["affected"], json!([]), "{}", dry.env);
    let tok = token_of(&dry.env);
    approve_ok(&root.state(), &tok);
    let rev = root.revision();

    let r = cli(&root, &set_args("ro"), &["--confirm-token", &tok]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["ok"], json!(true));
    assert_eq!(r.env["meta"]["revision"], json!(rev + 1), "{}", r.env);
    assert_no_change_commit(&root, rev, &entries, "cli");

    // The same token again: replayed (step 5), recorded as a refusal.
    let before = root.files();
    let again = cli(&root, &set_args("ro"), &["--confirm-token", &tok]);
    again.assert_refused("E_PLAN_INVALID", "replayed");
    assert_eq!(root.revision(), rev + 1, "a replay commits nothing");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_INVALID",
        "replayed",
        &tok,
    );
}

#[test]
fn cli_no_change_remove_of_a_missing_entry_spends_the_token() {
    let root = Root::current("nochg-none", &["docs"]);
    let entries = permissions(&root);
    let dry = cli(&root, &set_args("none"), &["--dry-run"]);
    assert_eq!(dry.code, 0, "{}", dry.env);
    assert_eq!(dry.env["plan"]["affected"], json!([]), "{}", dry.env);
    let tok = token_of(&dry.env);
    approve_ok(&root.state(), &tok);
    let rev = root.revision();
    let r = cli(&root, &set_args("none"), &["--confirm-token", &tok]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_no_change_commit(&root, rev, &entries, "cli");
    cli(&root, &set_args("none"), &["--confirm-token", &tok])
        .assert_refused("E_PLAN_INVALID", "replayed");
}

#[test]
fn mcp_no_change_redeem_spends_the_token() {
    let root = world("nochg-mcp");
    let entries = permissions(&root);
    let mut p = root.mcp(&["--max-risk", "admin"]);
    let tool = "nas_share_permission_set";
    let mut args = mcp_args("ro");
    args["dry_run"] = json!(true);
    let dry = mcp_call(&mut p, tool, args);
    assert_eq!(dry["ok"], json!(true), "{dry}");
    assert_eq!(dry["plan"]["affected"], json!([]), "{dry}");
    let tok = token_of(&dry);
    approve_ok(&root.state(), &tok);
    let rev = root.revision();

    let mut args = mcp_args("ro");
    args["confirm_token"] = json!(tok);
    let r = mcp_call(&mut p, tool, args.clone());
    assert_eq!(r["ok"], json!(true), "{r}");
    assert_eq!(r["data"]["access"], json!("ro"), "{r}");
    assert_eq!(r["meta"]["revision"], json!(rev + 1), "{r}");

    let again = mcp_call(&mut p, tool, args);
    assert_refused(&again, "E_PLAN_INVALID", "replayed");
    mcp_finish(p);
    assert_eq!(root.revision(), rev + 1, "a replay commits nothing");
    let kinds = root.kinds();
    let n = kinds.len();
    assert_eq!(
        &kinds[n - 3..],
        ["approval", "commit", "refusal"],
        "{kinds:?}"
    );
    let lines = root.audit_lines();
    let commit = &lines[lines.len() - 2];
    assert_eq!(commit["caller"]["via"], json!("mcp"), "{commit}");
    assert_eq!(commit["revision"], json!(rev + 1), "{commit}");
    assert_eq!(permissions(&root), entries, "no resource change");
}
