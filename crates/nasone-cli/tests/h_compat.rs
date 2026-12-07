//! X2-01a, ADR-002 section 10 gates H18 (an un-migrated v1 profile), H20
//! (the MCP projection of high-risk and secret capabilities) and H24 (the
//! first batch still holds: G1-G11, goldens, v1 fixtures).
//!
//! H24 provenance: the goldens under `tests/golden/b1` and the v1 profiles
//! under `tests/golden/b1/v1` were produced by the BATCH-1 `nas` (main
//! `c653f3e`) with `tests/golden/gen_b1.py`, never by this build. The only
//! differences the comparison tolerates are the ones ADR-002 section 9
//! lists: the `api_version` string, the always-present `plan.confirmation`
//! (null for write-level plans) and the new `uid` in outputs; plus the
//! volatile `request_id` and `meta.duration_ms` (section 10, H24). G1-G11
//! live in `acceptance.rs` (G10: the skill examples, run by Codex and by
//! `cargo xtask gen --check`); `cargo xtask accept` runs them with the other
//! suites, and the last test here pins that wiring.

mod acc;

use std::path::{Path, PathBuf};

use acc::high::*;
use acc::{Root, mcp_call, mcp_create, mcp_finish, nas, tool_names};
use serde_json::{Value, json};

// ===========================================================================
// H24: goldens
// ===========================================================================

fn golden(name: &str) -> (i32, String) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join("b1")
        .join(format!("{name}.json"));
    let v: Value = serde_json::from_slice(
        &std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
    )
    .expect("golden JSON");
    (
        v["exit"].as_i64().expect("exit") as i32,
        v["stdout"].as_str().expect("stdout").to_owned(),
    )
}

/// The ONLY places a v2 envelope may carry a `uid` (ADR-002 section 9: "Share
/// and other outputs gain `uid`"): the created share and the listed shares.
/// Each must be present (a v2 resource without a uid is a defect); it is
/// removed here so the v1 projection compares unchanged. A `uid` anywhere
/// else is left in place and fails the comparison.
fn take_listed_uids(v: &mut Value) {
    let cap = v["capability"].as_str().unwrap_or("").to_owned();
    let uid_of = |share: &mut Value, what: &str| {
        let m = share
            .as_object_mut()
            .unwrap_or_else(|| panic!("{what}: not an object"));
        let uid = m.remove("uid");
        assert!(
            uid.as_ref()
                .is_some_and(|u| u.as_u64().is_some_and(|n| n > 0)),
            "{what}: a v2 share carries a positive integer uid, got {uid:?}"
        );
    };
    match cap.as_str() {
        "share.create" if v["ok"] == json!(true) && v["dry_run"] == json!(false) => {
            uid_of(&mut v["data"], "share.create data");
        }
        "share.list" if v["ok"] == json!(true) => {
            let shares = v["data"]["shares"].as_array_mut().expect("shares");
            for (i, s) in shares.iter_mut().enumerate() {
                uid_of(s, &format!("share.list shares[{i}]"));
            }
        }
        _ => {}
    }
}

/// An envelope reduced to what H24 compares. `current` marks the batch-2
/// side, which must carry the new `api_version` and `plan.confirmation`.
fn reduce(text: &str, state: &Path, current: bool) -> Value {
    reduce_with(text, state, current, true)
}

/// `uids`: the answer comes from a v2 profile, so listed shares carry a
/// uid. A not-yet-migrated v1 profile answers with the v1 projection.
fn reduce_with(text: &str, state: &Path, current: bool, uids: bool) -> Value {
    let escaped = serde_json::to_string(&state.display().to_string()).expect("path");
    let text = text.replace(&escaped[1..escaped.len() - 1], "<STATE>");
    let mut v: Value = serde_json::from_str(&text).expect("envelope");
    // The ten envelope keys and a boolean `dry_run` do not change.
    acc::assert_shape(&v);
    assert_eq!(v.as_object().expect("object").len(), 10, "{v}");
    assert!(v["dry_run"].is_boolean(), "{v}");
    let o = v.as_object_mut().expect("object");
    // Volatile fields (section 10, H24).
    o.remove("request_id");
    if let Some(m) = o.get_mut("meta").and_then(Value::as_object_mut) {
        m.remove("duration_ms");
    }
    // Section 9: the version string, `plan.confirmation`, `uid`.
    let api = o.remove("api_version");
    let want = if current {
        "nasone/v2-draft"
    } else {
        "nasone/v1-draft"
    };
    assert_eq!(api, Some(json!(want)));
    if let Some(plan) = o.get_mut("plan").and_then(Value::as_object_mut) {
        let c = plan.remove("confirmation");
        if current {
            assert_eq!(
                c,
                Some(Value::Null),
                "write-level plans carry confirmation: null"
            );
        } else {
            assert_eq!(c, None, "batch 1 plans have no confirmation");
        }
    }
    if current && uids {
        take_listed_uids(&mut v);
    }
    // ADR-002 section 9 (ruling of 0bdacdd): `share.create`'s plan
    // fingerprint is the one sanctioned difference in a plan: batch 1 wrote
    // `share.create:v1:<rev>:<name>:..`, v2 writes a lowercase 64-hex content
    // hash. Every other capability's fingerprint is compared as is.
    if v["capability"] == json!("share.create")
        && let Some(fp) = v["plan"].get_mut("fingerprint")
    {
        let text = fp.as_str().unwrap_or("").to_owned();
        let ok = if current {
            text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        } else {
            text.starts_with("share.create:v1:")
        };
        assert!(ok, "fingerprint {text}");
        *fp = json!("<fingerprint>");
    }
    v
}

fn same_as_golden(name: &str, run: &acc::Run, state: &Path) {
    same_as_golden_with(name, run, state, true);
}

fn same_as_golden_with(name: &str, run: &acc::Run, state: &Path, uids: bool) {
    let (code, text) = golden(name);
    assert_eq!(run.code, code, "{name}: exit code");
    assert_eq!(
        reduce_with(&run.stdout, state, true, uids),
        reduce(&text, Path::new("<unused>"), false),
        "{name}"
    );
}

#[test]
fn h24_batch_one_goldens_still_hold() {
    let root = Root::new("h24g");
    let s = root.state();
    same_as_golden("list_uninitialised", &nas(&s, &["share", "list"]), &s);
    same_as_golden("init", &nas(&s, &["init", "--seed", "home-4bay"]), &s);
    same_as_golden("system_info", &nas(&s, &["system", "info"]), &s);
    same_as_golden("list_seed", &nas(&s, &["share", "list"]), &s);
    same_as_golden(
        "create_dry_run",
        &nas(
            &s,
            &[
                "share",
                "create",
                "media",
                "--volume",
                "volume1",
                "--dry-run",
            ],
        ),
        &s,
    );
    // The profile is v1 until `nas init` creates v2 (C2-02); a migrated
    // profile must give the same answers to the same commands.
    if root.schema() == 1 {
        // (batch 1 semantics: a write on v1 is allowed)
    }
    same_as_golden(
        "create_ok",
        &nas(
            &s,
            &[
                "share",
                "create",
                "media",
                "--volume",
                "volume1",
                "--description",
                "Family photos",
            ],
        ),
        &s,
    );
    same_as_golden(
        "create_duplicate",
        &nas(&s, &["share", "create", "media", "--volume", "volume1"]),
        &s,
    );
    same_as_golden(
        "create_bad_name",
        &nas(&s, &["share", "create", "CON", "--volume", "volume1"]),
        &s,
    );
    same_as_golden(
        "create_no_volume",
        &nas(&s, &["share", "create", "x", "--volume", "nope"]),
        &s,
    );
    same_as_golden("list_after", &nas(&s, &["share", "list"]), &s);

    // Read-only profile.
    let ro = Root::new("h24ro");
    ro.init();
    ro.config("[profiles.default]\nmax_risk = \"read\"\n");
    let rs = ro.state();
    same_as_golden(
        "create_read_only",
        &nas(&rs, &["share", "create", "x", "--volume", "volume1"]),
        &rs,
    );
}

#[test]
fn h24_the_mcp_entry_answers_like_the_goldens_too() {
    let root = Root::new("h24m");
    root.init();
    let s = root.state();
    // The v2 previews of both entries carry the same fingerprint, compared
    // directly (not through the exception above).
    let cli_preview = nas(
        &s,
        &[
            "share",
            "create",
            "media",
            "--volume",
            "volume1",
            "--dry-run",
        ],
    );
    let mut p = root.mcp(&[]);
    let mcp_preview = acc::envelope(&p.call_tool(
        "nas_share_create",
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
    ));
    let fp = cli_preview.env["plan"]["fingerprint"].as_str().expect("fp");
    assert_eq!(mcp_preview["plan"]["fingerprint"], json!(fp));
    assert!(fp.len() == 64 && fp.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let mut check = |name: &str, tool: &str, args: Value| {
        let env = acc::envelope(&p.call_tool(tool, args));
        let (_, text) = golden(name);
        let want = reduce(&text, Path::new("<unused>"), false);
        let got = reduce(&env.to_string(), &s, true);
        // The CLI prints the exit code and MCP uses isError; the envelope
        // itself is compared. `reduce` drops only the outermost `request_id`
        // and `meta.duration_ms` (section 9); the whole of `meta` otherwise
        // stays in the comparison.
        assert_eq!(got, want, "{name} over MCP");
    };
    check("system_info", "nas_system_info", json!({}));
    check("list_seed", "nas_share_list", json!({}));
    check(
        "create_dry_run",
        "nas_share_create",
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
    );
    check(
        "create_ok",
        "nas_share_create",
        json!({"name": "media", "volume": "volume1", "description": "Family photos"}),
    );
    check(
        "create_duplicate",
        "nas_share_create",
        json!({"name": "media", "volume": "volume1"}),
    );
    check(
        "create_bad_name",
        "nas_share_create",
        json!({"name": "CON", "volume": "volume1"}),
    );
    check(
        "create_no_volume",
        "nas_share_create",
        json!({"name": "x", "volume": "nope"}),
    );
    check("list_after", "nas_share_list", json!({}));
    mcp_finish(p);
}

#[test]
fn h24_first_batch_v1_profiles_are_read_as_batch_one_wrote_them() {
    // The profile of the golden sequence, byte for byte as batch 1 left it.
    let root = Root::from_fixture("h24v1", "media");
    let before = root.snapshot();
    let r = nas(&root.state(), &["share", "list"]);
    same_as_golden_with("list_after", &r, &root.state(), false);
    assert!(root.snapshot() == before, "reading a v1 profile wrote");

    // A profile that only ran `init` (no audit file at all).
    let root = Root::from_fixture("h24v1i", "init_only");
    let before = root.snapshot();
    let r = nas(&root.state(), &["share", "list"]);
    same_as_golden_with("list_seed", &r, &root.state(), false);
    assert!(root.snapshot() == before);
    assert!(!root.audit().exists(), "no audit file is created by a read");
}

/// ADR-002 section 9: `nas init` now creates a chain-start audit file (the
/// first batch created none); everything else about init is unchanged.
/// ADR-003 §4.4: the state it creates is v3 (§8 allows `schema_version = 3`
/// and the `home-4bay` seed content as differences); revision 0, only
/// `chain_start`, then the key, as in batch 2.
#[test]
fn h24_init_creates_only_the_documented_new_file_content() {
    let root = Root::new("h24i");
    root.init();
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert_eq!(root.revision(), 0);
    assert_eq!(root.kinds(), ["chain_start"]);
    assert!(root.key_path().is_file());
}

#[test]
fn h24_xtask_accept_runs_the_gate_suites() {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("xtask")
            .join("src")
            .join("accept.rs"),
    )
    .expect("xtask/src/accept.rs");
    for t in [
        "acceptance",
        "h_tokens",
        "h_state",
        "h_audit",
        "h_compat",
        "h_terminal",
        "h_elicit",
        // M2-2 (X2-01b)
        "h_access",
        "h_secret",
        "h_surface",
        "h_skills",
    ] {
        assert!(
            text.contains(&format!("\"{t}\"")),
            "`cargo xtask accept` does not run the `{t}` test target"
        );
    }
    assert!(
        text.contains("NASONE_ACC_APPROVER"),
        "accept must hand over the approver"
    );
}

// ===========================================================================
// H18: an un-migrated v1 profile
// ===========================================================================

fn v1_root(tag: &str) -> Root {
    Root::from_fixture(tag, "media")
}

fn assert_older(r: &acc::Run, what: &str) {
    assert_eq!(r.err_code(), "E_STATE_VERSION", "{what}: {}", r.env);
    assert_eq!(r.code, 8, "{what}");
    assert_eq!(
        r.env["error"]["details"]["direction"],
        json!("older"),
        "{what}: {}",
        r.env
    );
    assert_eq!(r.env["error"]["details"]["found"], json!(1), "{what}");
    assert!(
        r.env["error"]["hint"]
            .as_str()
            .unwrap_or("")
            .contains("nas migrate"),
        "{what}: {}",
        r.env
    );
    assert_eq!(r.env["data"], Value::Null, "{what}: no invented empty data");
}

#[test]
fn h18_a_v1_profile_reads_works_v2_queries_are_older_and_nothing_is_created() {
    let root = v1_root("h18");
    let snap = root.snapshot();
    let s = root.state();

    // Reads succeed.
    let r = nas(&s, &["system", "info"]);
    assert_eq!(r.code, 0, "{}", r.env);
    let r = nas(&s, &["share", "list"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert!(acc::shares_of(&r.env).contains(&"media".to_owned()));
    // A v2-only query is `older`.
    assert_older(&nas(&s, &["audit", "verify"]), "audit verify");

    // doctor: `state.file` warns and says what to do; exit 20.
    let d = nas(&s, &["doctor", "run"]);
    assert_eq!(d.code, 20, "{}", d.env);
    let checks = d.env["data"]["checks"].as_array().expect("checks");
    let state_file = checks
        .iter()
        .find(|c| c["id"] == "state.file")
        .expect("state.file");
    assert_eq!(state_file["status"], json!("warn"), "{state_file}");
    assert!(
        state_file.to_string().contains("nas migrate"),
        "{state_file}"
    );

    // The same over MCP.
    let mut p = root.mcp(&[]);
    let l = mcp_call(&mut p, "nas_share_list", json!({}));
    assert_eq!(l["ok"], json!(true), "{l}");
    let v = mcp_call(&mut p, "nas_audit_verify", json!({}));
    assert_eq!(v["error"]["code"], json!("E_STATE_VERSION"), "{v}");
    assert_eq!(v["error"]["details"]["direction"], json!("older"), "{v}");
    mcp_finish(p);

    assert!(
        root.snapshot() == snap,
        "reads and refused queries created or changed files"
    );
    assert!(!root.key_path().exists());
}

#[test]
fn h18_a_v1_profile_refuses_writes_as_older_and_changes_no_byte() {
    let root = v1_root("h18w");
    let snap = root.snapshot();
    let s = root.state();
    assert_older(
        &nas(&s, &["share", "create", "x", "--volume", "volume1"]),
        "share create",
    );
    let mut p = root.mcp(&[]);
    let e = mcp_create(&mut p, "x");
    mcp_finish(p);
    assert_eq!(e["error"]["code"], json!("E_STATE_VERSION"), "{e}");
    assert_eq!(e["error"]["details"]["direction"], json!("older"), "{e}");
    assert!(root.snapshot() == snap);
}

#[test]
fn h18_share_get_succeeds_and_the_other_v2_queries_are_older() {
    let root = v1_root("h18q");
    let snap = root.snapshot();
    let s = root.state();
    let g = nas(&s, &["share", "get", "media"]);
    assert_eq!(g.code, 0, "share.get reads v1: {}", g.env);
    for args in [
        &["user", "list"][..],
        &["user", "get", "admin"],
        &["group", "list"],
        &["group", "get", "users"],
        &["share", "permission", "get", "media"],
        &[
            "share",
            "permission",
            "effective",
            "media",
            "--user",
            "admin",
        ],
    ] {
        assert_older(&nas(&s, args), &args.join(" "));
    }
    assert!(root.snapshot() == snap);
}

// ===========================================================================
// H20: the MCP projection
// ===========================================================================

fn tools_list(p: &mut acc::McpProc) -> Vec<Value> {
    let l = p.request("tools/list", json!({}));
    l["result"]["tools"].as_array().expect("tools").clone()
}

#[test]
fn h20_default_start_lists_no_high_risk_tool_and_no_secret_capability() {
    let root = Root::new("h20d");
    root.init();
    root.config(ADMIN);
    let mut p = root.mcp(&[]);
    let tools = tools_list(&mut p);
    let text = serde_json::to_string(&tools).unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    for hidden in [
        "nas_share_delete",
        "nas_user_delete",
        "nas_group_delete",
        "nas_user_password_set",
    ] {
        assert!(
            !names.contains(&hidden),
            "{hidden} is listed by default: {names:?}"
        );
    }
    for t in &tools {
        let props = t["inputSchema"]["properties"]
            .as_object()
            .cloned()
            .unwrap_or_default();
        assert!(
            !props.contains_key("confirm_token"),
            "{}: only high-risk tools take a token",
            t["name"]
        );
    }
    // Prose may say "password"; no secret tool, marker or input field may appear.
    assert!(
        !text.contains("x-nasone-secret"),
        "tools/list: secret marker"
    );
    acc::assert_no_secret_surface(&tools);
    assert!(names.contains(&"nas_share_create"));
    mcp_finish(p);
}

#[test]
fn h20_elicitation_needs_a_high_risk_process_limit() {
    let root = Root::new("h20e");
    root.init();
    let out = std::process::Command::new(acc::mcp_exe())
        .args(["--profile", "default", "--state-dir"])
        .arg(root.state())
        .args(["--approval", "elicitation"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn nas-mcp");
    assert!(
        !out.status.success(),
        "elicitation with the default --max-risk must not start"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("max-risk"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn h20_max_risk_destructive_lists_the_tool_with_dry_run_and_confirm_token() {
    let root = Root::current("h20x", &["media"]);
    let mut p = root.mcp(&["--max-risk", "destructive"]);
    let tools = tools_list(&mut p);
    let t = tools
        .iter()
        .find(|t| t["name"] == json!("nas_share_delete"))
        .expect("nas_share_delete is listed");
    assert_eq!(t["annotations"]["destructiveHint"], json!(true), "{t}");
    assert_eq!(t["annotations"]["readOnlyHint"], json!(false), "{t}");
    let props = &t["inputSchema"]["properties"];
    assert_eq!(props["dry_run"]["type"], json!("boolean"), "{t}");
    assert_eq!(props["confirm_token"]["type"], json!("string"), "{t}");
    let required = t["inputSchema"]["required"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !required.contains(&json!("confirm_token")) && !required.contains(&json!("dry_run")),
        "{t}"
    );
    // The same set under `write` does not list it.
    mcp_finish(p);
    let mut w = root.mcp(&[]);
    assert!(!tool_names(&mut w).contains(&"nas_share_delete".to_owned()));
    mcp_finish(w);
}

#[test]
fn h20_unlisted_unallowed_and_denied_tools_are_refused_when_named_directly() {
    let root = Root::current("h20r", &["media"]);
    // Default process limit: not listed, refused by `process.max_risk`.
    let mut p = root.mcp(&[]);
    let before = root.files();
    let dry = mcp_call(
        &mut p,
        "nas_share_delete",
        json!({"name": "media", "dry_run": true}),
    );
    assert_eq!(dry["error"]["code"], json!("E_PERMISSION_DENIED"), "{dry}");
    assert_eq!(
        dry["error"]["details"]["rule"],
        json!("process.max_risk"),
        "{dry}"
    );
    assert_eq!(root.files(), before, "a refused dry-run writes nothing");
    let live = mcp_call(&mut p, "nas_share_delete", json!({"name": "media"}));
    assert_eq!(
        live["error"]["code"],
        json!("E_PERMISSION_DENIED"),
        "{live}"
    );
    assert_one_refusal(
        &before,
        &root.files(),
        "share.delete",
        "E_PERMISSION_DENIED",
        "process.max_risk",
        "",
    );
    mcp_finish(p);

    // Listed (process limit allows it) but the profile does not.
    root.config("[profiles.default]\nmax_risk = \"write\"\n");
    let mut p = root.mcp(&["--max-risk", "destructive"]);
    assert!(
        tool_names(&mut p).contains(&"nas_share_delete".to_owned()),
        "listing follows --max-risk only"
    );
    let e = mcp_call(
        &mut p,
        "nas_share_delete",
        json!({"name": "media", "dry_run": true}),
    );
    assert_eq!(
        e["error"]["details"]["rule"],
        json!("profile.max_risk"),
        "{e}"
    );
    mcp_finish(p);

    // Profile deny, with the risk level otherwise allowed.
    root.config(&format!("{ADMIN}deny = [\"share.delete\"]\n"));
    let mut p = root.mcp(&["--max-risk", "destructive"]);
    let e = mcp_call(
        &mut p,
        "nas_share_delete",
        json!({"name": "media", "dry_run": true}),
    );
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    assert_eq!(e["error"]["details"]["rule"], json!("profile.deny"), "{e}");
    mcp_finish(p);
}

#[test]
fn h20_a_secret_capability_named_directly_is_refused_before_decoding() {
    const MARKER: &str = "MARKER-pw-41aa";
    let root = Root::current("h20s", &[]);
    root.config(ADMIN);
    let before = root.snapshot();
    let mut p = root.mcp(&["--max-risk", "admin"]);
    for args in [
        json!({"name": "admin", "password": MARKER}),
        json!({"name": 7, "password": [MARKER], "dry_run": "x"}),
        json!({}),
    ] {
        let resp = p.call_tool("nas_user_password_set", args);
        assert!(!resp.to_string().contains(MARKER), "{resp}");
        let e = acc::envelope(&resp);
        assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
        assert_eq!(
            e["error"]["details"]["reason"],
            json!("secret_input_not_allowed_via_mcp"),
            "{e}"
        );
    }
    mcp_finish(p);
    assert!(root.snapshot() == before, "a refused secret call wrote");
}

// Keep the helper import used even when every test above is ignored.
#[allow(dead_code)]
fn _unused(_: PathBuf) {}
