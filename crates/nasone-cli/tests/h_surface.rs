//! X2-01b, ADR-002 section 10 gates H22 (MCP resources) and H24 for the M2-2
//! capabilities (CLI and MCP answer with the same envelope).
//!
//! H22 is conditional ("only when resources are delivered"). L2-07 (MCP
//! resources) is NOT delivered in this batch, so the gate is NOT APPLICABLE;
//! what is asserted instead is the negative: `initialize` advertises no
//! `resources` capability and the resource methods are not served.
//!
//! H24 (M2-2 part): "both entries compared, excluding only the volatile
//! fields listed: `request_id`, `duration_ms`, `token`, `expires_at`".
//! `plan.confirmation.approve_command` is `nas approve <token>`; it is
//! checked to be exactly that and then replaced by the fixed form
//! `nas approve <token>` (the token is the one volatile value inside it), so
//! the rest of `plan.confirmation` is still compared. Every successful
//! high-risk dry-run is also checked to carry the required confirmation
//! fields.

mod acc;

use acc::ident::*;
use acc::{McpProc, Root, mcp_finish};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// H22: not applicable
// ---------------------------------------------------------------------------

#[test]
fn h22_not_applicable_resources_are_not_delivered() {
    let root = Root::current("h22", &["media"]);
    for ceiling in [&[][..], &["--max-risk", "admin"][..]] {
        // Spawned by hand (not `Root::mcp`, which already initializes) so
        // the one and only handshake is the one inspected.
        let dir = root.state().display().to_string();
        let mut args = vec!["--profile", "default", "--state-dir", dir.as_str()];
        args.extend_from_slice(ceiling);
        let mut p = McpProc::spawn(acc::mcp_exe().to_str().expect("utf-8"), &args);
        let init = p.initialize();
        let caps = init["result"]["capabilities"]
            .as_object()
            .expect("capabilities");
        assert!(caps.contains_key("tools"), "{init}");
        assert!(
            !caps.contains_key("resources"),
            "initialize advertises resources although L2-07 is not delivered: {init}"
        );
        for (method, params) in [
            ("resources/list", json!({})),
            ("resources/templates/list", json!({})),
            ("resources/read", json!({"uri": "nas://catalog"})),
            ("resources/read", json!({"uri": "nas://system/info"})),
        ] {
            let r = p.request(method, params);
            assert_eq!(r["error"]["code"], json!(-32601), "{method}: {r}");
            assert!(r.get("result").is_none(), "{method}: {r}");
        }
        mcp_finish(p);
    }
}

// ---------------------------------------------------------------------------
// H24: the two entries agree on the M2-2 capabilities
// ---------------------------------------------------------------------------

/// The envelope with exactly the listed volatile fields removed.
fn normalize(env: &Value) -> Value {
    let mut v = env.clone();
    let o = v.as_object_mut().expect("envelope");
    assert_eq!(o.len(), 10, "ten envelope keys: {env}");
    o.remove("request_id");
    if let Some(m) = o.get_mut("meta").and_then(Value::as_object_mut) {
        m.remove("duration_ms");
    }
    if let Some(c) = o
        .get_mut("plan")
        .and_then(|p| p.get_mut("confirmation"))
        .and_then(Value::as_object_mut)
    {
        let tok = c.remove("token").expect("token");
        let tok = tok.as_str().expect("token string").to_owned();
        c.remove("expires_at").expect("expires_at");
        let cmd = c.get_mut("approve_command").expect("approve_command");
        assert_eq!(*cmd, json!(format!("nas approve {tok}")), "{env}");
        *cmd = json!("nas approve <token>");
    }
    v
}

const HIGH_RISK_TOOLS: &[&str] = &[
    "nas_user_delete",
    "nas_group_delete",
    "nas_group_member_add",
    "nas_group_member_remove",
    "nas_share_permission_set",
    "nas_share_delete",
];

/// A successful high-risk dry-run carries `plan.confirmation` with exactly
/// `token`, `expires_at` and `approve_command`.
fn assert_confirmation(env: &Value, what: &str) {
    assert_eq!(env["ok"], json!(true), "{what}: {env}");
    assert_eq!(env["dry_run"], json!(true), "{what}: {env}");
    let c = env["plan"]["confirmation"]
        .as_object()
        .unwrap_or_else(|| panic!("{what}: no plan.confirmation: {env}"));
    let mut keys: Vec<&str> = c.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["approve_command", "expires_at", "token"], "{what}");
    let tok = c["token"].as_str().expect("token");
    assert!(tok.starts_with("nt1."), "{what}: {tok}");
    assert!(
        c["expires_at"].as_str().is_some_and(|e| !e.is_empty()),
        "{what}"
    );
    assert_eq!(
        c["approve_command"],
        json!(format!("nas approve {tok}")),
        "{what}"
    );
}

fn world(tag: &str) -> Root {
    let r = Root::people(tag);
    let st = r.state();
    perm_set(&st, "media", "group", "staff", "ro");
    perm_set(&st, "media", "user", "alice", "rw");
    r
}

#[test]
fn h24_cli_and_mcp_answer_alike_for_the_m2_2_capabilities() {
    let root = world("h24a");
    let st = root.state();
    let mut p = root.mcp_admin();
    // (CLI argv, MCP tool, MCP arguments)
    let cases: Vec<(Vec<&str>, &str, Value)> = vec![
        (vec!["user", "list"], "nas_user_list", json!({})),
        (
            vec!["user", "get", "alice"],
            "nas_user_get",
            json!({"name": "alice"}),
        ),
        (
            vec!["user", "get", "nosuch"],
            "nas_user_get",
            json!({"name": "nosuch"}),
        ),
        (vec!["group", "list"], "nas_group_list", json!({})),
        (
            vec!["group", "get", "staff"],
            "nas_group_get",
            json!({"name": "staff"}),
        ),
        (
            vec!["share", "get", "media"],
            "nas_share_get",
            json!({"name": "media"}),
        ),
        (
            vec!["share", "permission", "get", "media"],
            "nas_share_permission_get",
            json!({"name": "media"}),
        ),
        (
            vec![
                "share",
                "permission",
                "effective",
                "media",
                "--user",
                "alice",
            ],
            "nas_share_permission_effective",
            json!({"name": "media", "user": "alice"}),
        ),
        (
            vec!["user", "create", "dave", "--dry-run"],
            "nas_user_create",
            json!({"name": "dave", "dry_run": true}),
        ),
        (
            vec!["user", "create", "CON"],
            "nas_user_create",
            json!({"name": "CON"}),
        ),
        (
            vec!["group", "create", "staff"],
            "nas_group_create",
            json!({"name": "staff"}),
        ),
        (
            vec!["user", "delete", "alice", "--dry-run"],
            "nas_user_delete",
            json!({"name": "alice", "dry_run": true}),
        ),
        (
            vec!["user", "delete", "admin", "--dry-run"],
            "nas_user_delete",
            json!({"name": "admin", "dry_run": true}),
        ),
        (
            vec!["group", "delete", "staff", "--dry-run"],
            "nas_group_delete",
            json!({"name": "staff", "dry_run": true}),
        ),
        (
            vec![
                "share",
                "permission",
                "set",
                "media",
                "--principal-kind",
                "group",
                "--principal",
                "blocked",
                "--access",
                "deny",
                "--dry-run",
            ],
            "nas_share_permission_set",
            json!({"name": "media", "principal_kind": "group", "principal": "blocked",
                   "access": "deny", "dry_run": true}),
        ),
        (
            vec![
                "share",
                "permission",
                "set",
                "media",
                "--principal-kind",
                "user",
                "--principal",
                "alice",
                "--access",
                "rw",
                "--dry-run",
            ],
            "nas_share_permission_set",
            json!({"name": "media", "principal_kind": "user", "principal": "alice",
                   "access": "rw", "dry_run": true}),
        ),
        (
            vec!["group", "member", "add", "staff", "alice", "--dry-run"],
            "nas_group_member_add",
            json!({"group": "staff", "user": "alice", "dry_run": true}),
        ),
        (
            vec!["group", "member", "remove", "staff", "alice", "--dry-run"],
            "nas_group_member_remove",
            json!({"group": "staff", "user": "alice", "dry_run": true}),
        ),
        (
            vec!["group", "member", "add", "staff", "ghost", "--dry-run"],
            "nas_group_member_add",
            json!({"group": "staff", "user": "ghost", "dry_run": true}),
        ),
        (
            vec!["share", "delete", "media", "--dry-run"],
            "nas_share_delete",
            json!({"name": "media", "dry_run": true}),
        ),
    ];
    for (argv, tool, args) in cases {
        let cli = acc::nas(&st, &argv);
        let mcp = acc::envelope(&p.call_tool(tool, args));
        assert_eq!(
            cli.code == 0,
            mcp["ok"] == json!(true),
            "{argv:?}: exit vs ok"
        );
        assert_eq!(normalize(&cli.env), normalize(&mcp), "{argv:?} vs {tool}");
        if HIGH_RISK_TOOLS.contains(&tool) && cli.code == 0 {
            assert_confirmation(&cli.env, &format!("{argv:?}"));
            assert_confirmation(&mcp, tool);
        }
    }
    mcp_finish(p);
}

#[test]
fn h24_committed_writes_answer_alike_on_two_identical_roots() {
    let a = world("h24b1");
    let b = world("h24b2");
    let mut p = b.mcp_admin();
    let as_ = a.state();
    let bs = b.state();
    // Write-level.
    for (argv, tool, args) in [
        (
            vec!["user", "create", "dave", "--description", "D"],
            "nas_user_create",
            json!({"name": "dave", "description": "D"}),
        ),
        (
            vec!["group", "create", "ops"],
            "nas_group_create",
            json!({"name": "ops"}),
        ),
    ] {
        let cli = acc::nas(&as_, &argv);
        let mcp = acc::envelope(&p.call_tool(tool, args));
        assert_eq!(normalize(&cli.env), normalize(&mcp), "{argv:?}");
        assert_eq!(cli.env["data"]["uid"], mcp["data"]["uid"]);
    }
    // Admin and destructive: full plan -> approval -> redeem on each side,
    // each side with its own entry's token.
    let cli = perm("media", "user", "bob", "ro").flow_ok(&as_);
    let mcp = mcp_flow_ok(
        &mut p,
        &bs,
        "nas_share_permission_set",
        &json!({"name": "media", "principal_kind": "user", "principal": "bob", "access": "ro"}),
    );
    assert_eq!(normalize(&cli.env), normalize(&mcp));
    for (verb, tool) in [
        ("add", "nas_group_member_add"),
        ("remove", "nas_group_member_remove"),
    ] {
        let c = cmd(&["group", "member", verb, "staff", "bob"]);
        let args = json!({"group": "staff", "user": "bob"});
        // The previews, then the redeems.
        let cli = c.dry(&as_);
        let mcp = mcp_dry(&mut p, tool, &args);
        assert_eq!(normalize(&cli.env), normalize(&mcp), "{verb} preview");
        assert_confirmation(&cli.env, verb);
        assert_confirmation(&mcp, tool);
        let cli = c.flow_ok(&as_);
        let mcp = mcp_flow_ok(&mut p, &bs, tool, &args);
        assert_eq!(normalize(&cli.env), normalize(&mcp), "{verb} redeem");
        assert_eq!(cli.env["data"]["present"], json!(verb == "add"));
    }
    let cli = cmd(&["user", "delete", "dave"]).flow_ok(&as_);
    let mcp = mcp_flow_ok(&mut p, &bs, "nas_user_delete", &json!({"name": "dave"}));
    assert_eq!(normalize(&cli.env), normalize(&mcp));
    // The two roots ended in the same state (revision by revision: the same
    // number of commits and approvals on both sides).
    assert_eq!(a.revision(), b.revision());
    assert_eq!(a.state_doc()["users"], b.state_doc()["users"]);
    assert_eq!(a.state_doc()["permissions"], b.state_doc()["permissions"]);
    assert_eq!(a.state_doc()["groups"], b.state_doc()["groups"]);
    mcp_finish(p);
}
