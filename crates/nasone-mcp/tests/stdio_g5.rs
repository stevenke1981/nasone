//! G5 and G9 against the real `nas-mcp` binary over stdio (ADR-001 §4.2,
//! §5.1, §7), composed with the mock backend and `nasone_ops`.
//!
//! State is initialised with `MockBackend::init("home-4bay")` in a fresh
//! temp dir (the `nas` CLI does not implement `init` on this branch yet).

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use common::McpProc;
use nasone_backend_mock::MockBackend;
use nasone_core::backend::Backend;
use serde_json::{Value, json};

const CARGO_EXE: &str = env!("CARGO_BIN_EXE_nas-mcp");

/// `cargo xtask accept` passes the binary under test in `NASONE_ACC_NAS_MCP`.
fn exe() -> String {
    match std::env::var("NASONE_ACC_NAS_MCP") {
        Ok(p) => {
            assert!(
                Path::new(&p).is_file(),
                "NASONE_ACC_NAS_MCP={p} is not a file"
            );
            p
        }
        Err(_) => CARGO_EXE.to_owned(),
    }
}

/// A temp state root, removed on drop. Not created by `new`.
struct TempState(PathBuf);

impl TempState {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        Self(std::env::temp_dir().join(format!("nasone-mcp-{tag}-{}-{nanos}", std::process::id())))
    }

    /// Creates state for profile `default` with the `home-4bay` seed.
    fn initialised(tag: &str) -> Self {
        let s = Self::new(tag);
        let backend = MockBackend::new(&s.0, "default").expect("mock backend");
        // What `nas init` creates: a v2 profile (ADR-002 §7).
        assert_eq!(backend.init_v2("home-4bay").expect("init_v2"), 0);
        s
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn spawn(state: &TempState, extra: &[&str]) -> McpProc {
    let dir = state.path().to_str().expect("utf-8 temp path");
    let mut args = vec!["--profile", "default", "--state-dir", dir];
    args.extend_from_slice(extra);
    McpProc::spawn(&exe(), &args)
}

/// Checks the tool-result contract and returns the envelope.
fn envelope(resp: &Value) -> Value {
    assert!(resp.get("error").is_none(), "tool result expected: {resp}");
    let r = &resp["result"];
    let env = r["structuredContent"].clone();
    let text = r["content"][0]["text"].as_str().expect("content text");
    let parsed: Value = serde_json::from_str(text).expect("content text is JSON");
    assert_eq!(parsed, env, "content text must equal structuredContent");
    let ok = env["ok"].as_bool().expect("ok");
    assert_eq!(r["isError"], json!(!ok), "{resp}");
    for key in [
        "ok",
        "api_version",
        "capability",
        "request_id",
        "dry_run",
        "data",
        "plan",
        "error",
        "warnings",
        "meta",
    ] {
        assert!(env.get(key).is_some(), "envelope lacks {key}: {env}");
    }
    env
}

fn tool_names(p: &mut McpProc) -> Vec<String> {
    let list = p.request("tools/list", json!({}));
    list["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list: {list}"))
        .iter()
        .map(|t| t["name"].as_str().expect("name").to_owned())
        .collect()
}

/// Closes stdin, requires exit 0 within 5 s and validates every stdout line.
fn finish(mut p: McpProc) {
    let status = p.close_and_wait_exit();
    assert!(status.success(), "exit status {status:?}");
    for raw in &p.seen {
        common::check_line(raw);
    }
}

#[test]
fn g5_protocol_and_tool_calls_over_stdio() {
    let state = TempState::initialised("g5");
    let mut p = spawn(&state, &[]);

    let init = p.initialize();
    let result = &init["result"];
    assert!(result["capabilities"]["tools"].is_object(), "{init}");
    assert_eq!(result["serverInfo"]["name"], json!("nas-mcp"));

    let list = p.request("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools").clone();
    let mut names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "nas_audit_verify",
            "nas_doctor_run",
            "nas_group_create",
            "nas_group_get",
            "nas_group_list",
            "nas_share_create",
            "nas_share_get",
            "nas_share_list",
            "nas_share_permission_effective",
            "nas_share_permission_get",
            "nas_share_update",
            "nas_system_info",
            "nas_user_create",
            "nas_user_get",
            "nas_user_list"
        ]
    );
    for t in &tools {
        assert!(t["outputSchema"].is_object(), "{t}");
        assert_eq!(t["annotations"]["openWorldHint"], json!(false), "{t}");
    }
    // Default max-risk is write: no destructive/admin tool, no secret capability.
    common::assert_risk_projection(&tools, false);
    common::assert_no_secret_surface(&tools);
    for hidden in [
        "nas_share_delete",
        "nas_user_delete",
        "nas_group_delete",
        "nas_share_permission_set",
        "nas_user_password_set",
    ] {
        assert!(!names.contains(&hidden), "{hidden} listed by default");
    }

    let env = envelope(&p.call_tool("nas_system_info", json!({})));
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["data"]["state"]["status"], json!("healthy"), "{env}");
    assert_eq!(env["meta"]["simulated"], json!(true));

    let env = envelope(&p.call_tool("nas_share_list", json!({})));
    assert_eq!(env["data"]["shares"], json!([]), "{env}");

    // doctor.run is read-only and reports the simulated backend as a warning.
    let env = envelope(&p.call_tool("nas_doctor_run", json!({})));
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["capability"], json!("doctor.run"), "{env}");
    assert_eq!(env["data"]["summary"]["fail"], json!(0), "{env}");
    assert!(
        env["data"]["checks"]
            .as_array()
            .expect("checks")
            .iter()
            .any(|c| c["id"] == json!("backend.mode") && c["status"] == json!("warn")),
        "{env}"
    );

    let env = envelope(&p.call_tool(
        "nas_share_create",
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
    ));
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["dry_run"], json!(true));
    assert!(env["plan"].is_object(), "{env}");
    assert_eq!(env["data"], Value::Null);

    let env = envelope(&p.call_tool(
        "nas_share_create",
        json!({"name": "media", "volume": "volume1", "description": "films"}),
    ));
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["data"]["name"], json!("media"));
    assert_eq!(env["meta"]["revision"], json!(1));

    // Domain error: a tool result with isError, not a JSON-RPC error.
    let env = envelope(&p.call_tool(
        "nas_share_create",
        json!({"name": "Media", "volume": "volume1"}),
    ));
    assert_eq!(env["error"]["code"], json!("E_ALREADY_EXISTS"), "{env}");

    // Bad arguments: E_VALIDATION envelope.
    let env = envelope(&p.call_tool(
        "nas_share_create",
        json!({"name": "x", "volume": "volume1", "bogus": true}),
    ));
    assert_eq!(env["error"]["code"], json!("E_VALIDATION"), "{env}");

    let env = envelope(&p.call_tool("nas_share_list", json!({})));
    assert_eq!(env["data"]["shares"][0]["name"], json!("media"), "{env}");

    // Unknown tool (and the never-exposed `init`) → JSON-RPC error.
    for name in ["nas_no_such_tool", "nas_init"] {
        let resp = p.call_tool(name, json!({}));
        assert!(resp.get("result").is_none(), "{resp}");
        assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    }
    let resp = p.request(
        "tools/call",
        json!({"name": "nas_share_list", "arguments": 3}),
    );
    assert!(resp["error"]["code"].is_i64(), "{resp}");
    let resp = p.request("nas/bogus", json!({}));
    assert_eq!(resp["error"]["code"], json!(-32601), "{resp}");

    finish(p);

    // The committed write left exactly one audit line after `chain_start`.
    let audit = std::fs::read_to_string(state.path().join("profiles/default/audit.jsonl"))
        .expect("audit file");
    let kinds: Vec<Value> = audit
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("audit line")["kind"].clone())
        .collect();
    assert_eq!(kinds, [json!("chain_start"), json!("commit")], "{audit}");
}

/// Sends `line`, expects one JSON-RPC error `code` with `id: null`, then a
/// successful tools/call, then EOF.
fn bad_line_then_serve(tag: &str, line: &[u8], code: i64) {
    let state = TempState::initialised(tag);
    let mut p = spawn(&state, &[]);
    p.initialize();
    p.send_raw(std::str::from_utf8(line).unwrap_or("\u{fffd}"));
    let resp = p.wait_id(Value::Null);
    assert_eq!(resp["jsonrpc"], json!("2.0"), "{resp}");
    assert_eq!(resp["error"]["code"], json!(code), "{resp}");
    assert!(resp["error"]["message"].is_string(), "{resp}");
    assert!(resp.get("result").is_none());

    let env = envelope(&p.call_tool("nas_share_list", json!({})));
    assert_eq!(env["ok"], json!(true), "{env}");
    finish(p);
}

#[test]
fn unparseable_line_gets_parse_error_with_null_id() {
    bad_line_then_serve("parse", b"{\"jsonrpc\":\"2.0\",\"id\":1,", -32700);
    bad_line_then_serve("parse2", b"not json at all", -32700);
}

#[test]
fn unidentifiable_invalid_request_gets_minus_32600_with_null_id() {
    bad_line_then_serve("invalid", br#"{"foo":1}"#, -32600);
    bad_line_then_serve(
        "invalid2",
        br#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
        -32600,
    );
    bad_line_then_serve("invalid3", b"[]", -32600);
}

#[test]
fn g9_max_risk_read_refuses_direct_write_calls() {
    let state = TempState::initialised("g9");
    let audit_path = state.path().join("profiles/default/audit.jsonl");
    let audit_before = std::fs::read(&audit_path).expect("audit");
    let mut p = spawn(&state, &["--max-risk", "read"]);
    p.initialize();
    let names = tool_names(&mut p);
    assert!(!names.iter().any(|n| n == "nas_share_create"), "{names:?}");
    assert!(names.iter().any(|n| n == "nas_share_list"), "{names:?}");
    // Native verification of c50526d (BOARD 0277362): 11 tools at --max-risk read.
    assert_eq!(names.len(), 11, "{names:?}");

    for args in [
        json!({"name": "media", "volume": "volume1"}),
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
    ] {
        let env = envelope(&p.call_tool("nas_share_create", args));
        assert_eq!(env["ok"], json!(false));
        assert_eq!(env["error"]["code"], json!("E_PERMISSION_DENIED"), "{env}");
    }
    let env = envelope(&p.call_tool("nas_share_list", json!({})));
    assert_eq!(
        env["data"]["shares"],
        json!([]),
        "nothing was created: {env}"
    );
    finish(p);
    assert_eq!(
        std::fs::read(&audit_path).expect("audit"),
        audit_before,
        "refused calls write nothing"
    );
}

#[test]
fn uninitialised_state_dir_is_never_created() {
    let state = TempState::new("fresh");
    let mut p = spawn(&state, &[]);
    p.initialize();
    let env = envelope(&p.call_tool("nas_system_info", json!({})));
    assert_eq!(env["data"]["state"]["status"], json!("missing"), "{env}");
    let env = envelope(&p.call_tool("nas_share_list", json!({})));
    assert_eq!(env["error"]["code"], json!("E_NOT_INITIALIZED"), "{env}");
    let env = envelope(&p.call_tool(
        "nas_share_create",
        json!({"name": "media", "volume": "volume1"}),
    ));
    assert_eq!(env["error"]["code"], json!("E_NOT_INITIALIZED"), "{env}");
    finish(p);
    assert!(
        !state.path().exists(),
        "nas-mcp must not create the state dir"
    );
}

#[test]
fn eof_before_initialize_exits_cleanly() {
    let state = TempState::new("eof");
    let mut p = spawn(&state, &[]);
    let status = p.close_and_wait_exit();
    assert!(status.success(), "exit status {status:?}");
    assert!(p.seen.is_empty(), "nothing may be written to stdout");
}

#[test]
fn bad_startup_flags_exit_2_without_stdout() {
    let state = TempState::new("bad");
    let dir = state.path().to_str().expect("utf-8");
    for args in [
        vec!["--max-risk", "all", "--state-dir", dir],
        vec!["--max-risk", "Admin", "--state-dir", dir],
        vec!["--approval", "terminal", "--state-dir", dir],
        vec!["--approval", "--state-dir", dir],
        // Elicitation approves high-risk tokens only (ADR-002 §4.5).
        vec!["--approval", "elicitation", "--state-dir", dir],
        vec![
            "--approval",
            "elicitation",
            "--max-risk",
            "write",
            "--state-dir",
            dir,
        ],
        vec!["--bogus", "--state-dir", dir],
        vec!["--profile", "nosuchprofile", "--state-dir", dir],
        vec!["--profile", "../x", "--state-dir", dir],
    ] {
        let out = Command::new(exe()).args(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}: stdout must stay empty");
        assert!(!out.stderr.is_empty(), "{args:?}");
    }
    assert!(!state.path().exists());
}

// ---------------------------------------------------------------------------
// L2-04: --max-risk levels, --approval, secret exclusion on the real binary
// ---------------------------------------------------------------------------

#[test]
fn help_documents_max_risk_levels_and_approval_modes() {
    let out = Command::new(exe()).arg("--help").output().expect("run");
    assert!(out.status.success());
    assert!(out.stdout.is_empty(), "help goes to stderr");
    let help = String::from_utf8(out.stderr).expect("utf-8");
    for needle in [
        "--max-risk <level>",
        "read | write | destructive | admin",
        "--approval <mode>",
        "ledger",
        "elicitation",
        "nas approve <token>",
        "approval_pending",
    ] {
        assert!(
            help.contains(needle),
            "help lacks {needle:?}:
{help}"
        );
    }
}

#[test]
fn elicitation_error_message_names_the_fix() {
    let out = Command::new(exe())
        .args(["--approval", "elicitation"])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--max-risk destructive"), "{err}");
}

/// Every flag combination starts; the projection of the real registry
/// carries no secret field, write tools take `dry_run`, only high-risk tools
/// take `confirm_token` and carry `destructiveHint`.
#[test]
fn high_risk_and_approval_startup_and_projection() {
    let state = TempState::initialised("l204");
    for (extra, elicitation) in [
        (&["--max-risk", "destructive"][..], false),
        (&["--max-risk", "admin", "--approval", "ledger"][..], false),
        (
            &["--max-risk", "admin", "--approval", "elicitation"][..],
            true,
        ),
        (
            &["--approval=elicitation", "--max-risk=destructive"][..],
            true,
        ),
    ] {
        let mut p = spawn(&state, extra);
        let init = p.initialize();
        let instructions = init["result"]["instructions"].as_str().unwrap_or("");
        assert!(instructions.contains("confirm_token"), "{init}");
        assert_eq!(
            instructions.contains("elicitation"),
            elicitation,
            "{extra:?}: {instructions}"
        );
        assert!(
            init["result"]["capabilities"].get("resources").is_none(),
            "{init}"
        );
        let list = p.request("tools/list", json!({}));
        let text = list.to_string();
        assert!(!text.contains("x-nasone-secret"), "{text}");
        let tools = list["result"]["tools"].as_array().expect("tools");
        common::assert_no_secret_surface(tools);
        // destructive and admin tools alike carry `destructiveHint` and take
        // `confirm_token` (ADR-002 §3); write tools never do.
        common::assert_risk_projection(tools, true);
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        // --max-risk destructive lists destructive tools only; admin lists both.
        let admin = extra.contains(&"admin");
        // Native verification of c50526d (BOARD 0277362): 17 / 21 tools.
        assert_eq!(names.len(), if admin { 21 } else { 17 }, "{extra:?}");
        for (tool, is_admin) in [
            ("nas_share_delete", false),
            ("nas_user_delete", false),
            ("nas_group_delete", true),
            ("nas_share_permission_set", true),
        ] {
            assert_eq!(
                names.contains(&tool),
                admin || !is_admin,
                "{extra:?}: {tool}"
            );
        }
        assert!(!names.contains(&"nas_user_password_set"), "{extra:?}");
        finish(p);
    }
    let mut p = spawn(
        &state,
        &["--max-risk", "admin", "--approval", "elicitation"],
    );
    p.initialize();
    let status = p.close_and_wait_exit();
    assert!(status.success());
    let err = p.stderr_text();
    assert!(err.contains("approval elicitation"), "{err}");
    assert!(err.contains("max-risk admin"), "{err}");
}
