//! `nas group member add|remove <GROUP> <USER>` through the built `nas`
//! binary: two positionals used to be built with `ArgAction::Append`, so
//! clap's debug assertion (a multi-valued positional that is not last)
//! aborted every debug build with exit 101 before the command ran. Also
//! checks that the whole production tree passes `Command::debug_assert`.

mod acc;

use acc::high::*;
use acc::{Root, nas};
use serde_json::json;

/// Member UIDs of `group`, via `nas group get`.
fn members(root: &Root, group: &str) -> Vec<u64> {
    let r = nas(&root.state(), &["group", "get", group, "--json"]);
    assert_eq!(r.code, 0, "{}", r.env);
    r.env["data"]["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|m| m.as_u64().expect("member uid"))
        .collect()
}

/// Dry-run, approve (the test approver), redeem; returns the redeem run.
fn membership(root: &Root, verb: &str, group: &str, user: &str) -> acc::Run {
    let s = root.state();
    let dry = nas(
        &s,
        &["group", "member", verb, group, user, "--dry-run", "--json"],
    );
    assert_eq!(dry.code, 0, "{verb} dry-run: {}", dry.env);
    assert_eq!(dry.env["dry_run"], json!(true));
    assert_eq!(dry.env["capability"], json!(format!("group.member.{verb}")));
    let id = format!("{group}/{user}");
    assert_eq!(
        dry.env["plan"]["affected"],
        json!([{ "id": id, "kind": "membership" }]),
        "{}",
        dry.env
    );
    let tok = token_of(&dry.env);

    // High risk (admin): without a token, and before approval, it refuses.
    let r = nas(&s, &["group", "member", verb, group, user, "--json"]);
    assert_eq!(r.code, 6, "{}", r.env);
    assert_eq!(reason_of(&r.env), "token_missing");
    let r = nas(
        &s,
        &[
            "group",
            "member",
            verb,
            group,
            user,
            "--confirm-token",
            &tok,
            "--json",
        ],
    );
    assert_eq!(r.code, 6, "{}", r.env);
    assert_eq!(reason_of(&r.env), "approval_pending");

    approve_ok(&s, &tok);
    let r = nas(
        &s,
        &[
            "group",
            "member",
            verb,
            group,
            user,
            "--confirm-token",
            &tok,
            "--json",
        ],
    );
    assert_eq!(r.code, 0, "{verb} redeem: {}", r.env);
    assert_eq!(r.env["ok"], json!(true));
    r
}

#[test]
fn group_member_add_and_remove_run_through_the_binary() {
    let root = Root::current("gm-e2e", &[]);
    let s = root.state();
    let c = nas(&s, &["user", "create", "alice", "--json"]);
    assert_eq!(c.code, 0, "{}", c.env);
    let alice = c.env["data"]["uid"].as_u64().expect("alice uid");
    let c = nas(&s, &["group", "create", "editors", "--json"]);
    assert_eq!(c.code, 0, "{}", c.env);
    assert!(!members(&root, "editors").contains(&alice));

    let rev = root.revision();
    membership(&root, "add", "editors", "alice");
    assert_eq!(members(&root, "editors"), [alice]);
    assert!(root.revision() > rev);
    let kinds = root.kinds();
    assert_eq!(
        kinds.last().map(String::as_str),
        Some("commit"),
        "{kinds:?}"
    );

    membership(&root, "remove", "editors", "alice");
    assert!(!members(&root, "editors").contains(&alice));
    let last = root.audit_lines().pop().expect("audit line");
    assert_eq!(last["kind"], json!("commit"), "{last}");
    assert_eq!(last["capability"], json!("group.member.remove"), "{last}");
    assert_eq!(last["input"], json!({"group": "editors", "user": "alice"}));
}

#[test]
fn group_member_positionals_parse_and_reject_extras() {
    let root = Root::current("gm-args", &[]);
    let s = root.state();
    // Positionals and flags give the same input.
    let a = nas(
        &s,
        &[
            "group",
            "member",
            "add",
            "users",
            "admin",
            "--dry-run",
            "--json",
        ],
    );
    let b = nas(
        &s,
        &[
            "group",
            "member",
            "add",
            "--group",
            "users",
            "--user",
            "admin",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(a.code, 0, "{}", a.env);
    assert_eq!(b.code, 0, "{}", b.env);
    assert_eq!(a.env["plan"]["fingerprint"], b.env["plan"]["fingerprint"]);
    // A third positional is a usage error, not a crash.
    let r = nas(
        &s,
        &[
            "group", "member", "add", "users", "admin", "extra", "--json",
        ],
    );
    assert_eq!(r.code, 2, "{}", r.env);
    // The same field as a positional and a flag is a repeat.
    let r = nas(
        &s,
        &[
            "group",
            "member",
            "add",
            "users",
            "admin",
            "--user",
            "admin",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(r.env["error"]["code"], json!("E_VALIDATION"), "{}", r.env);
}

#[test]
fn the_production_command_tree_passes_clap_debug_assert() {
    let registry = nasone_cli::compose::build_registry(None).expect("registry");
    let cmd = nasone_cli::tree::build_command(&registry);
    // Panics on any clap invariant violation, in every build profile.
    cmd.clone().debug_assert();
    // And the tree really has the two-positional leaves.
    let add = cmd
        .find_subcommand("group")
        .and_then(|g| g.find_subcommand("member"))
        .and_then(|m| m.find_subcommand("add"))
        .expect("nas group member add");
    let ids: Vec<&str> = add.get_positionals().map(|a| a.get_id().as_str()).collect();
    assert_eq!(ids, ["pos:group", "pos:user"]);
}
