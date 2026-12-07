//! X2-01b, ADR-002 section 10 gates H19 (identity and permissions: users,
//! groups, membership, share permissions, deny wins, cascades, built-ins,
//! admin risk) and the rerun of H6 with REAL permission changes (the first
//! pass, X2-01a, could only use core fixtures for the permission rows).
//! Real `nas`, `nas-mcp` and test-approver processes throughout.
//!
//! H19: "a user with `rw` while a group of theirs has `deny`; after leaving
//! the `deny` group; the references after `user.delete`; re-creating the
//! name; built-in objects; running `group.delete` with only destructive
//! permission" -> "`none` then `rw`; no references left; the re-created user
//! has no permissions; `E_PRECONDITION`; `E_PERMISSION_DENIED`".
//!
//! Group membership is changed over MCP in most tests below (one long-lived
//! `nas-mcp` is cheaper than a process per step); `nas group member
//! add|remove` is covered over the CLI by `h19_cli_group_member_add_and_remove`.

mod acc;

use std::path::Path;
use std::sync::Once;

use acc::high::*;
use acc::ident::*;
use acc::{McpProc, Root, mcp_finish, nas, tool_names};
use serde_json::{Value, json};

fn s(root: &Root) -> std::path::PathBuf {
    root.state()
}

/// The first start of a freshly linked `nas-mcp.exe` can take seconds before
/// it is in `main` (see h_elicit.rs); run it once so that cost is not charged
/// to a protocol timeout.
fn warm_up() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let out = std::process::Command::new(acc::mcp_exe())
            .arg("--help")
            .output()
            .expect("spawn nas-mcp --help");
        assert!(out.status.success());
    });
}

fn mcp(root: &Root) -> McpProc {
    warm_up();
    root.mcp_admin()
}

fn add(p: &mut McpProc, root: &Root, group: &str, user: &str) {
    mcp_flow_ok(
        p,
        &s(root),
        "nas_group_member_add",
        &member_add(group, user),
    );
}

fn remove(p: &mut McpProc, root: &Root, group: &str, user: &str) {
    mcp_flow_ok(
        p,
        &s(root),
        "nas_group_member_remove",
        &member_add(group, user),
    );
}

fn uid_of(state: &Path, kind: &str, name: &str) -> u64 {
    get_data(state, &[kind, "get", name])["uid"]
        .as_u64()
        .expect("uid")
}

/// Every place the state refers to `uid` (group members, permission
/// entries), found by walking the state document, not by trusting the CLI.
/// A uid is unique across all resources, so any number equal to it inside
/// `permissions` or a group's `members` is a reference.
fn references(root: &Root, uid: u64) -> Vec<String> {
    fn walk(v: &Value, at: &str, uid: u64, out: &mut Vec<String>) {
        match v {
            Value::Number(n) if n.as_u64() == Some(uid) => out.push(at.to_owned()),
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(x, &format!("{at}[{i}]"), uid, out);
                }
            }
            Value::Object(m) => {
                for (k, x) in m {
                    walk(x, &format!("{at}.{k}"), uid, out);
                }
            }
            _ => {}
        }
    }
    let doc = root.state_doc();
    let mut out = Vec::new();
    walk(&doc["permissions"], "permissions", uid, &mut out);
    for (i, g) in doc["groups"].as_array().expect("groups").iter().enumerate() {
        walk(
            &g["members"],
            &format!("groups[{i}].members"),
            uid,
            &mut out,
        );
    }
    out
}

fn sorted(mut v: Vec<(String, String, String)>) -> Vec<(String, String, String)> {
    v.sort();
    v
}

fn ent(kind: &str, p: &str, a: &str) -> (String, String, String) {
    (kind.to_owned(), p.to_owned(), a.to_owned())
}

// ===========================================================================
// H19
// ===========================================================================

#[test]
fn h19_deny_wins_and_effective_access_says_why() {
    let root = Root::people("h19a");
    let st = s(&root);
    let mut p = mcp(&root);
    add(&mut p, &root, "blocked", "alice");
    add(&mut p, &root, "staff", "alice");
    perm_set(&st, "media", "user", "alice", "rw");
    perm_set(&st, "media", "group", "blocked", "deny");
    perm_set(&st, "media", "group", "staff", "ro");

    // The user's own rw loses to the deny of one of their groups.
    let e = effective(&st, "media", "alice");
    assert_eq!(e["access"], json!("none"), "{e}");
    assert_eq!(e["reason"], json!("matching_deny"), "{e}");
    let basis: Vec<_> = e["basis"]
        .as_array()
        .expect("basis")
        .iter()
        .map(|b| {
            (
                b["principal_kind"].as_str().unwrap().to_owned(),
                b["principal"].as_str().unwrap().to_owned(),
                b["access"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        sorted(basis),
        sorted(vec![
            ent("user", "alice", "rw"),
            ent("group", "blocked", "deny"),
            ent("group", "staff", "ro"),
        ]),
        "the basis names every matching entry: {e}"
    );
    assert_eq!(e["user"], json!("alice"));

    // A user nobody mentions has no access, and the reason says so.
    let b = effective(&st, "media", "bob");
    assert_eq!(b["access"], json!("none"), "{b}");
    assert_eq!(b["reason"], json!("no_matching_entry"), "{b}");
    assert_eq!(b["basis"], json!([]), "{b}");

    // Out of the deny group: rw (the user's own rw beats the group's ro).
    remove(&mut p, &root, "blocked", "alice");
    let e = effective(&st, "media", "alice");
    assert_eq!(e["access"], json!("rw"), "{e}");
    assert_eq!(e["reason"], json!("matching_rw"), "{e}");

    // Without the user's own entry only the group's ro is left.
    perm_set(&st, "media", "user", "alice", "none");
    let e = effective(&st, "media", "alice");
    assert_eq!(e["access"], json!("ro"), "{e}");
    assert_eq!(e["reason"], json!("matching_ro"), "{e}");

    // The deny can be on the user as well: it beats a group's rw.
    perm_set(&st, "media", "group", "staff", "rw");
    assert_eq!(effective(&st, "media", "alice")["access"], json!("rw"));
    perm_set(&st, "media", "user", "alice", "deny");
    let e = effective(&st, "media", "alice");
    assert_eq!(e["access"], json!("none"), "{e}");
    assert_eq!(e["reason"], json!("matching_deny"), "{e}");
    // Another member of the group is not affected by alice's own deny.
    add(&mut p, &root, "staff", "bob");
    assert_eq!(effective(&st, "media", "bob")["access"], json!("rw"));

    // The summary on share.get counts entries by access.
    let g = get_data(&st, &["share", "get", "media"]);
    assert_eq!(
        g["permissions"],
        json!({"deny": 2, "ro": 0, "rw": 1}),
        "{g}"
    );
    mcp_finish(p);
}

#[test]
fn h19_user_delete_leaves_no_reference_and_a_recreated_name_starts_empty() {
    let root = Root::people("h19b");
    let st = s(&root);
    let mut p = mcp(&root);
    add(&mut p, &root, "staff", "alice");
    add(&mut p, &root, "blocked", "alice");
    add(&mut p, &root, "staff", "bob");
    perm_set(&st, "media", "user", "alice", "rw");
    perm_set(&st, "media", "user", "bob", "ro");
    perm_set(&st, "media", "group", "staff", "ro");
    let old = uid_of(&st, "user", "alice");
    assert!(!references(&root, old).is_empty());

    // The plan names everything that goes with the user.
    let d = cmd(&["user", "delete", "alice"]).dry(&st);
    assert_eq!(d.code, 0, "{}", d.env);
    assert_eq!(d.env["plan"]["data_loss"], json!("certain"), "{}", d.env);
    // The target first, then everything that goes with it.
    assert_eq!(
        d.env["plan"]["affected"],
        json!([
            {"kind": "user", "id": "alice"},
            {"kind": "membership", "id": "staff/alice"},
            {"kind": "membership", "id": "blocked/alice"},
            {"kind": "permission", "id": "media/user/alice"},
        ])
    );
    let text = d.env["plan"].to_string();
    for needle in ["staff", "blocked", "media"] {
        assert!(
            text.contains(needle),
            "the plan does not mention {needle}: {text}"
        );
    }
    let removes = &payload_of(&d.token())["summary"]["removes"];
    assert_eq!(removes.as_array().map(Vec::len), Some(3), "{removes}");

    let r = cmd(&["user", "delete", "alice"]).flow_ok(&st);
    assert_eq!(r.env["data"]["name"], json!("alice"), "{}", r.env);
    assert_eq!(r.env["data"]["uid"], json!(old), "{}", r.env);

    // No reference is left anywhere, by name or by uid.
    assert_eq!(references(&root, old), Vec::<String>::new());
    assert_eq!(nas(&st, &["user", "get", "alice"]).code, 3);
    assert_eq!(
        nas(
            &st,
            &[
                "share",
                "permission",
                "effective",
                "media",
                "--user",
                "alice"
            ]
        )
        .code,
        3
    );
    assert_eq!(
        sorted(entries(&st, "media")),
        sorted(vec![ent("user", "bob", "ro"), ent("group", "staff", "ro")])
    );
    assert!(!group_members(&st, "staff").contains(&old));
    assert_eq!(group_members(&st, "blocked"), Vec::<u64>::new());
    assert_eq!(
        get_data(&st, &["share", "get", "media"])["permissions"],
        json!({"deny": 0, "ro": 2, "rw": 0})
    );

    // Same name again: a new uid and nothing of the old identity.
    let new = user_create(&st, "alice");
    let new_uid = new["uid"].as_u64().expect("uid");
    assert!(new_uid > old, "a uid is never reused: {old} -> {new_uid}");
    assert_eq!(new["password_set"], json!(false), "{new}");
    let e = effective(&st, "media", "alice");
    assert_eq!(e["access"], json!("none"), "{e}");
    assert_eq!(e["reason"], json!("no_matching_entry"), "{e}");
    assert_eq!(e["basis"], json!([]), "{e}");
    assert_eq!(e["user_uid"], json!(new_uid), "{e}");
    for g in ["staff", "blocked"] {
        assert!(!group_members(&st, g).contains(&new_uid), "{g}");
    }
    assert_eq!(references(&root, new_uid), Vec::<String>::new());
    assert_eq!(references(&root, old), Vec::<String>::new());
    mcp_finish(p);
}

#[test]
fn h19_group_delete_is_admin_removes_its_permissions_and_a_removed_deny_widens_access() {
    let root = Root::people("h19c");
    let st = s(&root);
    let mut p = mcp(&root);
    add(&mut p, &root, "staff", "bob");
    add(&mut p, &root, "blocked", "bob");
    perm_set(&st, "media", "group", "staff", "ro");
    perm_set(&st, "media", "group", "blocked", "deny");
    assert_eq!(effective(&st, "media", "bob")["access"], json!("none"));
    let old = uid_of(&st, "group", "blocked");

    let d = cmd(&["group", "delete", "blocked"]).dry(&st);
    assert_eq!(d.code, 0, "{}", d.env);
    let plan = &d.env["plan"];
    assert_eq!(plan["data_loss"], json!("certain"), "{plan}");
    // The warning that deleting a deny group widens access is in the plan.
    assert!(
        plan.to_string().contains("can grant access"),
        "no deletion warning in the plan: {plan}"
    );
    let payload = payload_of(&d.token());
    assert_eq!(payload["cap"], json!("group.delete"), "{payload}");
    let removes = payload["summary"]["removes"].as_array().expect("removes");
    assert!(
        removes.iter().any(|r| r["kind"] == json!("permission")),
        "the deny entry is listed among the removals: {removes:?}"
    );
    assert!(
        removes.iter().any(|r| r["kind"] == json!("membership")),
        "the membership is listed: {removes:?}"
    );

    cmd(&["group", "delete", "blocked"]).flow_ok(&st);
    assert_eq!(nas(&st, &["group", "get", "blocked"]).code, 3);
    assert_eq!(references(&root, old), Vec::<String>::new());
    assert_eq!(entries(&st, "media"), vec![ent("group", "staff", "ro")]);
    let e = effective(&st, "media", "bob");
    assert_eq!(e["access"], json!("ro"), "access widened: {e}");
    assert_eq!(e["reason"], json!("matching_ro"), "{e}");
    // The same name again starts with no members and no permissions.
    let new = group_create(&st, "blocked");
    assert!(new["uid"].as_u64().unwrap() > old, "{new}");
    assert_eq!(new["members"], json!([]), "{new}");
    assert_eq!(entries(&st, "media"), vec![ent("group", "staff", "ro")]);
    assert_eq!(effective(&st, "media", "bob")["access"], json!("ro"));
    mcp_finish(p);
}

#[test]
fn h19_built_in_objects_cannot_be_deleted() {
    let root = Root::people("h19d");
    let st = s(&root);
    let before = root.snapshot();
    for args in [
        &["user", "delete", "admin"][..],
        &["group", "delete", "administrators"],
        &["group", "delete", "users"],
    ] {
        let mut a = args.to_vec();
        a.push("--dry-run");
        let r = nas(&st, &a);
        assert_eq!(r.code, 7, "{args:?}: {}", r.env);
        assert_eq!(r.err_code(), "E_PRECONDITION", "{args:?}: {}", r.env);
        assert_eq!(r.env["plan"], Value::Null, "{}", r.env);
        // Names compare case-insensitively.
        let mut up = args.to_vec();
        up[2] = Box::leak(args[2].to_uppercase().into_boxed_str());
        up.push("--dry-run");
        assert_eq!(nas(&st, &up).code, 7, "{up:?}");
    }
    assert!(root.snapshot() == before, "a refused dry-run wrote");
    // Over MCP too (the same capabilities, the same refusal).
    let mut p = mcp(&root);
    for (tool, name) in [
        ("nas_user_delete", "admin"),
        ("nas_group_delete", "administrators"),
        ("nas_group_delete", "users"),
    ] {
        let e = acc::mcp_call(&mut p, tool, json!({"name": name, "dry_run": true}));
        assert_eq!(e["ok"], json!(false), "{e}");
        assert_eq!(e["error"]["code"], json!("E_PRECONDITION"), "{e}");
    }
    mcp_finish(p);
    assert!(root.snapshot() == before, "a refused dry-run wrote");
    // They are still there, and still hold what the seed gave them.
    let users = get_data(&st, &["user", "list"]);
    assert_eq!(users["users"][0]["name"], json!("admin"), "{users}");
    let groups: Vec<_> = get_data(&st, &["group", "list"])["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| g["name"].as_str().unwrap().to_owned())
        .collect();
    for g in ["administrators", "users"] {
        assert!(groups.contains(&g.to_owned()), "{groups:?}");
    }
}

#[test]
fn h19_group_delete_with_only_destructive_permission_is_denied() {
    let root = Root::people("h19e");
    let st = s(&root);
    root.config("[profiles.default]\nmax_risk = \"destructive\"\n");

    // Dry-run: refused by the policy, nothing written, no token.
    let before = root.snapshot();
    let r = cmd(&["group", "delete", "staff"]).dry(&st);
    assert_eq!(r.code, 5, "{}", r.env);
    assert_eq!(r.err_code(), "E_PERMISSION_DENIED", "{}", r.env);
    assert_eq!(r.env["error"]["details"]["rule"], json!("profile.max_risk"));
    assert_eq!(
        r.env["error"]["details"]["risk"],
        json!("admin"),
        "{}",
        r.env
    );
    assert_eq!(r.env["plan"], Value::Null, "no token for a denied request");
    assert!(root.snapshot() == before, "a denied dry-run wrote");

    // Live: the refusal is audited (K14), nothing else changes.
    let before = root.files();
    let r = cmd(&["group", "delete", "staff"]).go(&st);
    assert_eq!(r.code, 5, "{}", r.env);
    assert_eq!(r.err_code(), "E_PERMISSION_DENIED", "{}", r.env);
    assert_one_refusal(
        &before,
        &root.files(),
        "group.delete",
        "E_PERMISSION_DENIED",
        "profile.max_risk",
        "",
    );
    assert!(nas(&st, &["group", "get", "staff"]).code == 0);

    // The same profile does run the destructive capabilities...
    cmd(&["user", "delete", "bob"]).flow_ok(&st);
    assert_eq!(nas(&st, &["user", "get", "bob"]).code, 3);
    // ...and refuses every admin one.
    for c in [
        perm("media", "user", "alice", "rw"),
        cmd(&["user", "password", "set", "alice", "--password-stdin"]).stdin(b"pw"),
    ] {
        let r = c.dry(&st);
        assert_eq!(r.err_code(), "E_PERMISSION_DENIED", "{}", r.env);
    }

    // Over MCP: the process limit says the same, and the tool is not listed.
    warm_up();
    let mut p = root.mcp(&["--max-risk", "destructive"]);
    let names = tool_names(&mut p);
    assert!(names.contains(&"nas_user_delete".to_owned()), "{names:?}");
    for admin in [
        "nas_group_delete",
        "nas_group_member_add",
        "nas_group_member_remove",
        "nas_share_permission_set",
    ] {
        assert!(
            !names.contains(&admin.to_owned()),
            "{admin} is listed: {names:?}"
        );
    }
    let e = acc::mcp_call(
        &mut p,
        "nas_group_delete",
        json!({"name": "staff", "dry_run": true}),
    );
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    mcp_finish(p);
}

#[test]
fn h19_lifecycle_users_and_groups_start_empty_and_names_are_unique() {
    let root = Root::current("h19f", &["media"]);
    let st = s(&root);
    let rev0 = root.revision();

    // dry-run changes nothing.
    let before = root.snapshot();
    let d = cmd(&["user", "create", "alice", "--description", "Alice"]).dry(&st);
    assert_eq!(d.code, 0, "{}", d.env);
    assert_eq!(
        d.env["plan"]["confirmation"],
        Value::Null,
        "write-level: no token"
    );
    assert!(root.snapshot() == before);

    let a = cmd(&["user", "create", "alice", "--description", "Alice"]).ok(&st);
    assert_eq!(a.env["meta"]["revision"], json!(rev0 + 1), "{}", a.env);
    let u = &a.env["data"];
    assert_eq!(u["name"], json!("alice"));
    assert_eq!(u["description"], json!("Alice"));
    assert_eq!(u["password_set"], json!(false), "{u}");
    assert_eq!(u["password_changed_at"], Value::Null, "{u}");
    let g = group_create(&st, "staff");
    assert_eq!(g["members"], json!([]), "a new group has no members: {g}");
    assert!(g["uid"].as_u64() > u["uid"].as_u64(), "uids only grow");

    // Nothing was granted or joined automatically.
    for grp in ["administrators", "users", "staff"] {
        assert_eq!(group_members(&st, grp), Vec::<u64>::new(), "{grp}");
    }
    assert_eq!(entries(&st, "media"), vec![]);
    assert_eq!(
        effective(&st, "media", "alice")["access"],
        json!("none"),
        "a new user has no access"
    );
    let users: Vec<_> = get_data(&st, &["user", "list"])["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["name"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(users, ["admin", "alice"]);

    // Names are unique per kind, case-insensitively; bad names are refused.
    for (args, code, exit) in [
        (&["user", "create", "alice"][..], "E_ALREADY_EXISTS", 4),
        (&["user", "create", "ALICE"], "E_ALREADY_EXISTS", 4),
        (&["group", "create", "STAFF"], "E_ALREADY_EXISTS", 4),
        (&["user", "create", "CON"], "E_VALIDATION", 2),
        (&["group", "create", "bad/name"], "E_VALIDATION", 2),
        (&["user", "get", "nosuch"], "E_NOT_FOUND", 3),
        (&["group", "get", "nosuch"], "E_NOT_FOUND", 3),
        (&["user", "delete", "nosuch", "--dry-run"], "E_NOT_FOUND", 3),
    ] {
        let r = nas(&st, args);
        assert_eq!((r.code, r.err_code()), (exit, code), "{args:?}: {}", r.env);
    }
    assert_eq!(root.revision(), rev0 + 2, "refusals commit nothing");

    // The same name is allowed across the two kinds (they are different
    // resources with their own uids).
    let same = group_create(&st, "alice");
    assert_ne!(same["uid"], u["uid"], "{same}");
}

#[test]
fn h19_membership_add_remove_is_idempotent_and_checks_both_names() {
    let root = Root::people("h19g");
    let st = s(&root);
    let mut p = mcp(&root);
    let alice = uid_of(&st, "user", "alice");
    let bob = uid_of(&st, "user", "bob");

    add(&mut p, &root, "staff", "alice");
    assert_eq!(group_members(&st, "staff"), vec![alice]);
    let rev = root.revision();
    // Adding again plans nothing: the redeem changes no membership.
    let e = mcp_flow_ok(
        &mut p,
        &st,
        "nas_group_member_add",
        &member_add("staff", "alice"),
    );
    assert_eq!(e["ok"], json!(true));
    assert_eq!(group_members(&st, "staff"), vec![alice]);
    let _ = rev;
    add(&mut p, &root, "staff", "bob");
    let mut m = group_members(&st, "staff");
    m.sort_unstable();
    assert_eq!(m, vec![alice, bob]);
    remove(&mut p, &root, "staff", "alice");
    assert_eq!(group_members(&st, "staff"), vec![bob]);
    // Removing a non-member is not an error either.
    remove(&mut p, &root, "staff", "alice");
    assert_eq!(group_members(&st, "staff"), vec![bob]);

    // Unknown group or user: refused at planning, nothing written.
    let before = root.snapshot();
    for args in [
        json!({"group": "nosuch", "user": "bob", "dry_run": true}),
        json!({"group": "staff", "user": "nosuch", "dry_run": true}),
    ] {
        let e = acc::mcp_call(&mut p, "nas_group_member_add", args);
        assert_eq!(e["error"]["code"], json!("E_NOT_FOUND"), "{e}");
    }
    assert!(root.snapshot() == before);
    // The dry-run is an admin plan with a token.
    let e = mcp_dry(
        &mut p,
        "nas_group_member_add",
        &member_add("staff", "alice"),
    );
    assert_eq!(e["ok"], json!(true), "{e}");
    assert!(e["plan"]["confirmation"]["token"].is_string(), "{e}");
    mcp_finish(p);
}

#[test]
fn h19_permission_set_none_removes_and_setting_the_same_access_changes_nothing() {
    let root = Root::people("h19h");
    let st = s(&root);
    perm_set(&st, "media", "user", "alice", "rw");
    assert_eq!(entries(&st, "media"), vec![ent("user", "alice", "rw")]);
    // Same access again: an idempotent no-op (the plan has no steps).
    let d = perm("media", "user", "alice", "rw").dry(&st);
    assert_eq!(d.code, 0, "{}", d.env);
    assert_eq!(d.env["plan"]["steps"], json!([]), "{}", d.env);
    assert_eq!(d.env["plan"]["affected"], json!([]), "{}", d.env);
    // Changing the access replaces the entry (one entry per principal).
    perm_set(&st, "media", "user", "alice", "ro");
    assert_eq!(entries(&st, "media"), vec![ent("user", "alice", "ro")]);
    perm_set(&st, "media", "user", "alice", "none");
    assert_eq!(entries(&st, "media"), vec![]);
    // `none` on a missing entry is also a no-op.
    let d = perm("media", "user", "alice", "none").dry(&st);
    assert_eq!(d.env["plan"]["steps"], json!([]), "{}", d.env);
    // Unknown share, user or group are refused.
    for (args, code) in [
        (perm("nosuch", "user", "alice", "rw"), "E_NOT_FOUND"),
        (perm("media", "user", "nosuch", "rw"), "E_NOT_FOUND"),
        (perm("media", "group", "nosuch", "rw"), "E_NOT_FOUND"),
    ] {
        let r = args.dry(&st);
        assert_eq!(r.err_code(), code, "{:?}: {}", args.args, r.env);
    }
    // An access that is not rw/ro/deny/none is bad input.
    let r = perm("media", "user", "alice", "write").dry(&st);
    assert_eq!(r.code, 2, "{}", r.env);
    // A group principal is named with its own kind: `alice` is no group.
    assert_eq!(
        perm("media", "group", "alice", "rw").dry(&st).err_code(),
        "E_NOT_FOUND"
    );
}

// ---------------------------------------------------------------------------
// H19, admin risk: the approval paths
// ---------------------------------------------------------------------------

#[test]
fn h19_admin_requests_need_a_token_and_a_human_over_the_cli() {
    let root = Root::people("h19i");
    let st = s(&root);
    let c = perm("media", "user", "alice", "rw");

    // No token.
    let before = root.files();
    let r = c.go(&st);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    assert_eq!(
        r.env["plan"],
        Value::Null,
        "an error envelope carries no token"
    );
    assert_one_refusal(
        &before,
        &root.files(),
        "share.permission.set",
        "E_CONFIRMATION_REQUIRED",
        "token_missing",
        "",
    );

    // A token, but no human: --yes, NASONE_YES and an answer piped on stdin
    // approve nothing.
    let tok = c.issue(&st);
    assert_eq!(payload_of(&tok)["cap"], json!("share.permission.set"));
    for (what, extra, env, stdin) in [
        ("plain", vec![], vec![], None),
        ("--yes", vec!["--yes"], vec![], None),
        ("NASONE_YES", vec![], vec![("NASONE_YES", "1")], None),
        (
            "stdin answer",
            vec![],
            vec![],
            Some(&b"media/user/alice\nyes\n"[..]),
        ),
    ] {
        let mut a: Vec<&str> = c.args.iter().map(String::as_str).collect();
        a.extend(extra);
        a.extend(["--confirm-token", &tok]);
        let before = root.files();
        let r = nas_io(&st, &a, &env, stdin);
        r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
        assert_one_refusal(
            &before,
            &root.files(),
            "share.permission.set",
            "E_CONFIRMATION_REQUIRED",
            "approval_pending",
            &tok,
        );
        assert_eq!(entries(&st, "media"), vec![], "{what}: nothing changed");
    }
    // `approval` and `actor` in the input never approve either.
    for field in ["approval", "actor"] {
        let input = json!({"name": "media", "principal_kind": "user", "principal": "alice",
                           "access": "rw", field: "human", "confirm_token": tok});
        let r = nas_io(
            &st,
            &["share", "permission", "set", "--input", "-"],
            &[],
            Some(input.to_string().as_bytes()),
        );
        assert_eq!(r.err_code(), "E_VALIDATION", "{field}: {}", r.env);
    }
    // The human (here the test approver) approves; then it runs, once.
    approve_ok(&st, &tok);
    let r = c.redeem(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(entries(&st, "media"), vec![ent("user", "alice", "rw")]);
    let lines = root.audit_lines();
    let commit = lines.last().expect("commit");
    assert_eq!(commit["kind"], json!("commit"), "{commit}");
    assert_eq!(commit["approval"]["source"], json!("ledger"), "{commit}");
    assert_eq!(commit["risk"], json!("admin"), "{commit}");
    // Replay.
    c.redeem(&st, &tok)
        .assert_refused("E_PLAN_INVALID", "replayed");
}

#[test]
fn h19_admin_requests_need_a_token_and_a_human_over_mcp() {
    let root = Root::people("h19j");
    let st = s(&root);
    let mut p = mcp(&root);
    let tool = "nas_group_member_add";
    let args = member_add("staff", "alice");

    // No token over MCP.
    let before = root.files();
    let e = acc::mcp_call(&mut p, tool, args.clone());
    assert_refused(&e, "E_CONFIRMATION_REQUIRED", "token_missing");
    assert_one_refusal(
        &before,
        &root.files(),
        "group.member.add",
        "E_CONFIRMATION_REQUIRED",
        "token_missing",
        "",
    );
    // Token, no human: approval_pending, one refusal line.
    let tok = mcp_token(&mut p, tool, &args);
    let before = root.files();
    let e = mcp_redeem_with(&mut p, tool, &args, &tok);
    assert_refused(&e, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_one_refusal(
        &before,
        &root.files(),
        "group.member.add",
        "E_CONFIRMATION_REQUIRED",
        "approval_pending",
        &tok,
    );
    // `approval` / `actor` over MCP: rejected as reserved.
    for field in ["approval", "actor"] {
        let mut a = args.clone();
        a[field] = json!("human");
        a["confirm_token"] = json!(tok);
        let e = acc::envelope(&p.call_tool(tool, a));
        assert_eq!(e["error"]["code"], json!("E_VALIDATION"), "{field}: {e}");
    }
    assert_eq!(group_members(&st, "staff"), Vec::<u64>::new());
    approve_ok(&st, &tok);
    let e = mcp_redeem_with(&mut p, tool, &args, &tok);
    assert_eq!(e["ok"], json!(true), "{e}");
    assert_eq!(group_members(&st, "staff").len(), 1);
    // A CLI-issued token is not redeemable here (caller).
    let cli_perm = perm("media", "user", "alice", "rw").ready(&st);
    let e = mcp_redeem_with(
        &mut p,
        "nas_share_permission_set",
        &json!({"name": "media", "principal_kind": "user", "principal": "alice", "access": "rw"}),
        &cli_perm,
    );
    assert_refused(&e, "E_PLAN_INVALID", "caller");
    mcp_finish(p);
}

#[cfg(windows)]
mod console {
    use super::*;
    use acc::pty::{STDIN_PIPE, run_nas};

    #[test]
    fn h19_admin_capabilities_run_only_when_the_right_name_is_typed_at_the_console() {
        let root = Root::people("h19k");
        let st = s(&root);
        // share.permission.set: the name to type is the permission entry.
        let args = [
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
        ];
        let before = root.files();
        let c = run_nas(&st, &args, STDIN_PIPE, b"", Some("media"), &[]);
        assert!(c.prompted(), "{:?}", c.screen);
        assert!(c.screen.contains("media/user/alice"), "{:?}", c.screen);
        assert_eq!(c.code, Some(6), "{:?}", c.screen);
        assert_eq!(entries(&st, "media"), vec![]);
        let after = root.files();
        assert_eq!(after.state, before.state);
        assert_eq!(json_lines(&after.appended_since(&before)).len(), 1);

        let c = run_nas(&st, &args, STDIN_PIPE, b"", Some("media/user/alice"), &[]);
        assert_eq!(c.code, Some(0), "{:?}", c.screen);
        assert_eq!(entries(&st, "media"), vec![ent("user", "alice", "rw")]);
        let last = root.audit_lines().pop().expect("line");
        assert_eq!(last["kind"], json!("commit"), "{last}");
        assert_eq!(last["risk"], json!("admin"), "{last}");
        assert_eq!(last["approval"]["source"], json!("terminal"), "{last}");

        // group.delete (admin): type the group name.
        let c = run_nas(
            &st,
            &["group", "delete", "staff"],
            STDIN_PIPE,
            b"",
            Some("staff"),
            &[],
        );
        assert_eq!(c.code, Some(0), "{:?}", c.screen);
        assert_eq!(nas(&st, &["group", "get", "staff"]).code, 3);
        // user.delete (destructive): type the user name.
        let c = run_nas(
            &st,
            &["user", "delete", "bob"],
            STDIN_PIPE,
            b"",
            Some("bob"),
            &[],
        );
        assert_eq!(c.code, Some(0), "{:?}", c.screen);
        assert_eq!(nas(&st, &["user", "get", "bob"]).code, 3);
    }
}

// ---------------------------------------------------------------------------
// H19 over the CLI: membership.
// ---------------------------------------------------------------------------

#[test]
fn h19_cli_group_member_add_and_remove() {
    let root = Root::people("h19l");
    let st = s(&root);
    let alice = uid_of(&st, "user", "alice");
    cmd(&["group", "member", "add", "staff", "alice"]).flow_ok(&st);
    assert_eq!(group_members(&st, "staff"), vec![alice]);
    cmd(&["group", "member", "remove", "staff", "alice"]).flow_ok(&st);
    assert_eq!(group_members(&st, "staff"), Vec::<u64>::new());
}

// ===========================================================================
// H6 rerun: real permission changes against the fingerprint rules (4.3)
// ===========================================================================

/// Redeem with an approved token and expect `E_PLAN_STALE`/`state_changed`,
/// one refusal line, no change of the state file.
fn assert_stale(root: &Root, c: &Cmd, cap: &str, tok: &str) {
    let before = root.files();
    let r = c.redeem(&s(root), tok);
    r.assert_refused("E_PLAN_STALE", "state_changed");
    assert_one_refusal(
        &before,
        &root.files(),
        cap,
        "E_PLAN_STALE",
        "state_changed",
        tok,
    );
}

fn assert_redeems(root: &Root, c: &Cmd, tok: &str, why: &str) {
    let r = c.redeem(&s(root), tok);
    assert_eq!(r.code, 0, "{why}: {}", r.env);
}

fn delete_media() -> Cmd {
    cmd(&["share", "delete", "media"])
}

#[test]
fn h6_a_permission_change_on_the_target_share_stales_a_share_delete_token() {
    let root = Root::people("h6p1");
    let st = s(&root);
    perm_set(&st, "media", "user", "alice", "ro");
    let tok = delete_media().ready(&st);

    // Each real change of the share's permission entries stales the token.
    for (what, change) in [
        ("a new entry", perm("media", "user", "bob", "rw")),
        ("a changed entry", perm("media", "user", "alice", "rw")),
        ("a removed entry", perm("media", "user", "alice", "none")),
        ("a group deny", perm("media", "group", "blocked", "deny")),
    ] {
        let t = delete_media().ready(&st);
        change.flow_ok(&st);
        assert_stale(&root, &delete_media(), "share.delete", &t);
        eprintln!("stale after {what}: ok");
    }
    assert_stale(&root, &delete_media(), "share.delete", &tok);

    // The fresh plan lists the entries it will remove, and it runs.
    let d = delete_media().dry(&st);
    let removes = payload_of(&d.token())["summary"]["removes"].clone();
    assert_eq!(removes.as_array().map(Vec::len), Some(2), "{removes}");
    let fresh = delete_media().ready(&st);
    assert_redeems(&root, &delete_media(), &fresh, "fresh plan");
    assert_eq!(root.share_names(), Vec::<String>::new());
    // A removed share took its entries with it (nothing refers to it).
    assert_eq!(nas(&st, &["share", "permission", "get", "media"]).code, 3);
}

#[test]
fn h6_unrelated_permission_and_identity_changes_keep_a_share_delete_token_valid() {
    let root = Root::people("h6p2");
    let st = s(&root);
    share_create(&st, "other");
    perm_set(&st, "media", "group", "staff", "ro");
    let tok = delete_media().ready(&st);
    let mut p = mcp(&root);

    // A permission entry on ANOTHER share; new users and groups; a user
    // joining a group that has an entry on this share (members are not
    // dependents of share.delete); another token approved and consumed.
    perm_set(&st, "other", "user", "alice", "rw");
    perm_set(&st, "other", "group", "staff", "deny");
    user_create(&st, "carol");
    group_create(&st, "extra");
    add(&mut p, &root, "staff", "bob");
    remove(&mut p, &root, "staff", "bob");
    let other = cmd(&["share", "update", "other", "--description", "x"]);
    other.ok(&st);
    let side = cmd(&["user", "delete", "carol"]).ready(&st);
    assert_redeems(
        &root,
        &cmd(&["user", "delete", "carol"]),
        &side,
        "side token",
    );
    mcp_finish(p);

    assert_redeems(&root, &delete_media(), &tok, "unrelated changes");
    assert_eq!(root.share_names(), vec!["other".to_owned()]);
}

#[test]
fn h6_a_permission_set_and_unset_leaves_the_same_content_so_the_token_stays_valid() {
    // ADR 4.3 / K10: the fingerprint is a hash of CONTENT (target and
    // dependents by uid), not of revision or history. A change that is
    // undone before redemption therefore leaves the token valid, while a
    // delete + re-create (new uid) does not (next test). The ADR does not
    // spell this case out; it follows from "the fingerprint is a content
    // hash, without `revision`".
    let root = Root::people("h6p3");
    let st = s(&root);
    perm_set(&st, "media", "user", "alice", "ro");
    let tok = delete_media().ready(&st);
    perm_set(&st, "media", "user", "bob", "rw");
    perm_set(&st, "media", "user", "bob", "none");
    assert_redeems(&root, &delete_media(), &tok, "set then unset");
}

#[test]
fn h6_deleting_and_recreating_a_user_or_group_with_the_same_name_stales_old_tokens() {
    let root = Root::people("h6p4");
    let st = s(&root);
    perm_set(&st, "media", "user", "alice", "rw");
    perm_set(&st, "media", "group", "staff", "ro");
    for (kind, name, cap) in [
        ("user", "alice", "user.delete"),
        ("group", "staff", "group.delete"),
    ] {
        let c = cmd(&[kind, "delete", name]);
        let old = c.ready(&st);
        let again = c.ready(&st);
        c.redeem(&st, &again);
        // Same name, same (empty) content, new uid.
        cmd(&[kind, "create", name]).ok(&st);
        assert_stale(&root, &c, cap, &old);
        // The old permission entries did not come back with the name.
        assert_eq!(effective(&st, "media", "alice")["access"], json!("none"));
        assert_eq!(
            entries(&st, "media").iter().filter(|e| e.1 == name).count(),
            0
        );
    }
}

#[test]
fn h6_permission_set_tokens_follow_the_entry_the_other_entries_and_group_members() {
    let root = Root::people("h6p5");
    let st = s(&root);
    share_create(&st, "other");
    let mut p = mcp(&root);
    let grant_staff = perm("media", "group", "staff", "ro");
    let grant_alice = perm("media", "user", "alice", "rw");
    let cap = "share.permission.set";

    // Stale: a member joins the group the entry is for (members are
    // dependents of a group principal).
    let t = grant_staff.ready(&st);
    add(&mut p, &root, "staff", "bob");
    assert_stale(&root, &grant_staff, cap, &t);
    // Stale: a member leaves.
    let t = grant_staff.ready(&st);
    remove(&mut p, &root, "staff", "bob");
    assert_stale(&root, &grant_staff, cap, &t);
    // Stale: another principal's entry on the same share changes.
    let t = grant_staff.ready(&st);
    perm_set(&st, "media", "user", "bob", "deny");
    assert_stale(&root, &grant_staff, cap, &t);
    // Stale: the entry of the very principal changes.
    let t = grant_alice.ready(&st);
    perm_set(&st, "media", "user", "alice", "ro");
    assert_stale(&root, &grant_alice, cap, &t);

    // Valid: an entry on ANOTHER share; membership of ANOTHER group; a group
    // change for a USER principal (members are no dependents of a user
    // entry); a new user; another token consumed (nonce + approval commits).
    let t = grant_staff.ready(&st);
    perm_set(&st, "other", "group", "staff", "rw");
    add(&mut p, &root, "blocked", "alice");
    user_create(&st, "carol");
    let side = cmd(&["user", "delete", "carol"]).ready(&st);
    assert_redeems(&root, &cmd(&["user", "delete", "carol"]), &side, "side");
    assert_redeems(&root, &grant_staff, &t, "unrelated changes (group entry)");
    let t = perm("media", "user", "bob", "ro").ready(&st);
    add(&mut p, &root, "staff", "alice");
    add(&mut p, &root, "staff", "bob");
    assert_redeems(
        &root,
        &perm("media", "user", "bob", "ro"),
        &t,
        "membership (user entry)",
    );
    assert_eq!(effective(&st, "media", "bob")["access"], json!("ro"));
    mcp_finish(p);
}

#[test]
fn h6_user_delete_tokens_follow_memberships_and_the_users_own_entries() {
    let root = Root::people("h6p6");
    let st = s(&root);
    let mut p = mcp(&root);
    let del = cmd(&["user", "delete", "alice"]);
    let cap = "user.delete";

    // Stale: joins a group; leaves it; gets an entry; the entry changes.
    let t = del.ready(&st);
    add(&mut p, &root, "staff", "alice");
    assert_stale(&root, &del, cap, &t);
    let t = del.ready(&st);
    remove(&mut p, &root, "staff", "alice");
    assert_stale(&root, &del, cap, &t);
    let t = del.ready(&st);
    perm_set(&st, "media", "user", "alice", "ro");
    assert_stale(&root, &del, cap, &t);
    let t = del.ready(&st);
    perm_set(&st, "media", "user", "alice", "deny");
    assert_stale(&root, &del, cap, &t);

    // Valid: bob's entries and memberships, a group entry, a new user, an
    // unrelated share; the same content in another order.
    let t = del.ready(&st);
    perm_set(&st, "media", "user", "bob", "rw");
    add(&mut p, &root, "staff", "bob");
    perm_set(&st, "media", "group", "staff", "ro");
    user_create(&st, "carol");
    share_create(&st, "other");
    assert_redeems(&root, &del, &t, "changes that do not name alice");
    assert_eq!(nas(&st, &["user", "get", "alice"]).code, 3);
    // Her entry went with her; bob's is still there.
    assert!(entries(&st, "media").iter().all(|e| e.1 != "alice"));
    assert_eq!(effective(&st, "media", "bob")["access"], json!("rw"));
    mcp_finish(p);
}

#[test]
fn h6_group_delete_tokens_follow_members_and_the_groups_entries_deny_included() {
    let root = Root::people("h6p7");
    let st = s(&root);
    share_create(&st, "other");
    let mut p = mcp(&root);
    let del = cmd(&["group", "delete", "blocked"]);
    let cap = "group.delete";

    let t = del.ready(&st);
    add(&mut p, &root, "blocked", "alice");
    assert_stale(&root, &del, cap, &t);
    let t = del.ready(&st);
    add(&mut p, &root, "blocked", "bob");
    assert_stale(&root, &del, cap, &t);
    let t = del.ready(&st);
    remove(&mut p, &root, "blocked", "bob");
    assert_stale(&root, &del, cap, &t);
    // A deny entry for the group appears, changes access, goes away.
    let t = del.ready(&st);
    perm_set(&st, "media", "group", "blocked", "deny");
    assert_stale(&root, &del, cap, &t);
    let t = del.ready(&st);
    perm_set(&st, "media", "group", "blocked", "ro");
    assert_stale(&root, &del, cap, &t);
    let t = del.ready(&st);
    perm_set(&st, "other", "group", "blocked", "deny");
    assert_stale(&root, &del, cap, &t);

    // Valid: other principals' entries, other groups' members, new objects.
    let t = del.ready(&st);
    perm_set(&st, "media", "group", "staff", "rw");
    perm_set(&st, "media", "user", "alice", "deny");
    add(&mut p, &root, "staff", "bob");
    group_create(&st, "extra");
    user_create(&st, "carol");
    assert_redeems(&root, &del, &t, "changes that do not name the group");
    // alice stays in no group, the entries of the other principals remain.
    assert_eq!(nas(&st, &["group", "get", "blocked"]).code, 3);
    assert!(entries(&st, "media").contains(&ent("group", "staff", "rw")));
    mcp_finish(p);
}

#[test]
fn h6_membership_tokens_follow_the_members_and_the_groups_entries() {
    let root = Root::people("h6p8");
    let st = s(&root);
    share_create(&st, "other");
    let mut p = mcp(&root);
    let tool = "nas_group_member_add";
    let args = member_add("blocked", "alice");
    let cap = "group.member.add";
    let stale = |root: &Root, p: &mut McpProc, tok: &str, what: &str| {
        let before = root.files();
        let e = mcp_redeem_with(p, tool, &args, tok);
        assert_refused(&e, "E_PLAN_STALE", "state_changed");
        assert_one_refusal(
            &before,
            &root.files(),
            cap,
            "E_PLAN_STALE",
            "state_changed",
            tok,
        );
        eprintln!("stale after {what}: ok");
    };

    // Stale: the member list of the group changes; one of the group's
    // entries on any share changes.
    let t = mcp_token(&mut p, tool, &args);
    approve_ok(&st, &t);
    add(&mut p, &root, "blocked", "bob");
    stale(&root, &mut p, &t, "member list");
    let t = mcp_token(&mut p, tool, &args);
    approve_ok(&st, &t);
    perm_set(&st, "other", "group", "blocked", "deny");
    stale(&root, &mut p, &t, "entry on another share");
    let t = mcp_token(&mut p, tool, &args);
    approve_ok(&st, &t);
    perm_set(&st, "media", "group", "blocked", "ro");
    stale(&root, &mut p, &t, "entry");

    // Valid: another group's entries and members, new users, shares.
    let t = mcp_token(&mut p, tool, &args);
    approve_ok(&st, &t);
    perm_set(&st, "media", "group", "staff", "rw");
    add(&mut p, &root, "staff", "bob");
    user_create(&st, "carol");
    share_create(&st, "third");
    let e = mcp_redeem_with(&mut p, tool, &args, &t);
    assert_eq!(e["ok"], json!(true), "{e}");
    assert!(group_members(&st, "blocked").len() == 2);
    mcp_finish(p);
}

#[test]
fn h6_password_tokens_follow_the_users_password_metadata_only() {
    let root = Root::people("h6p9");
    let st = s(&root);
    let pw =
        |name: &str| cmd(&["user", "password", "set", name, "--password-stdin"]).stdin(b"pw-one");
    let alice = pw("alice");

    // Valid: another user's password, groups, entries, shares.
    let t = alice.ready(&st);
    pw("bob").flow_ok(&st);
    perm_set(&st, "media", "user", "alice", "rw");
    group_create(&st, "extra");
    assert_redeems(&root, &alice, &t, "changes that are not alice's password");
    assert_eq!(
        get_data(&st, &["user", "get", "alice"])["password_set"],
        json!(true)
    );

    // Stale: alice's password metadata changed by another redeemed plan
    // (password_changed_at moves; the timestamp has second resolution, so
    // wait for the next second to be sure the metadata really differs).
    let t = alice.ready(&st);
    sleep_until_unix_ms(now_unix_ms() / 1000 * 1000 + 1100);
    alice.flow_ok(&st);
    assert_stale(&root, &alice, "user.password.set", &t);
}

#[test]
fn h6_the_fingerprint_does_not_depend_on_the_order_entries_or_members_were_added() {
    // ADR 4.3: "unordered sets are sorted by uid first". Two roots get the
    // same objects (so the same uids) in a different order; a plan over the
    // same content has the same fingerprint.
    fn fingerprints(order: &[&str]) -> (String, String, String) {
        let root = Root::people("h6ord");
        let st = s(&root);
        user_create(&st, "carol");
        let mut p = mcp(&root);
        for who in order {
            add(&mut p, &root, "staff", who);
        }
        for (who, access) in order.iter().map(|w| (*w, "rw")) {
            perm_set(&st, "media", "user", who, access);
        }
        perm_set(&st, "media", "group", "staff", "ro");
        let fp = |c: Cmd| -> String {
            c.dry(&st).env["plan"]["fingerprint"]
                .as_str()
                .expect("fingerprint")
                .to_owned()
        };
        let r = (
            fp(delete_media()),
            fp(cmd(&["group", "delete", "staff"])),
            fp(perm("media", "group", "staff", "rw")),
        );
        mcp_finish(p);
        r
    }
    let a = fingerprints(&["alice", "bob", "carol"]);
    let b = fingerprints(&["carol", "alice", "bob"]);
    assert_eq!(a, b, "the fingerprint depends on insertion order");
    assert_ne!(a.0, a.1, "different capabilities, different fingerprints");
}

#[test]
fn h19_a_no_change_redeem_still_consumes_the_token() {
    // ADR 4.4 step 8: the redeeming commit records the nonce as consumed,
    // with no exception for an empty plan. A no-change redeem therefore
    // commits (revision + 1, one `commit` audit line) and a second redeem
    // of the same token is refused at step 5 (4.2): E_PLAN_INVALID/replayed.
    let root = Root::people("h19m");
    let st = s(&root);
    perm_set(&st, "media", "user", "alice", "rw");
    let entries = get_data(&st, &["share", "permission", "get", "media"]);
    let c = perm("media", "user", "alice", "rw");
    let dry = c.dry(&st);
    assert_eq!(dry.code, 0, "{}", dry.env);
    assert_eq!(dry.env["plan"]["affected"], json!([]), "{}", dry.env);
    let tok = c.ready(&st);
    let rev = root.revision();
    let lines_before = root.audit_lines().len();

    let first = c.redeem(&st, &tok);
    assert_eq!(first.code, 0, "{}", first.env);
    assert_eq!(
        first.env["meta"]["revision"],
        json!(rev + 1),
        "{}",
        first.env
    );
    assert_eq!(root.revision(), rev + 1, "a no-change redeem commits");
    let lines = root.audit_lines();
    assert_eq!(lines.len(), lines_before + 1, "one audit line: {lines:?}");
    let line = &lines[lines.len() - 1];
    assert_eq!(line["kind"], json!("commit"), "{line}");
    assert_eq!(line["capability"], json!("share.permission.set"), "{line}");
    assert_eq!(line["revision"], json!(rev + 1), "{line}");
    assert_eq!(line["result"], json!({"ok": true}), "{line}");
    assert_eq!(
        get_data(&st, &["share", "permission", "get", "media"]),
        entries,
        "no resource change"
    );

    let before = root.files();
    let again = c.redeem(&st, &tok);
    again.assert_refused("E_PLAN_INVALID", "replayed");
    assert_eq!(root.revision(), rev + 1, "a replay commits nothing");
    assert_one_refusal(
        &before,
        &root.files(),
        "share.permission.set",
        "E_PLAN_INVALID",
        "replayed",
        &tok,
    );
}
