//! G5 against the real `nas-mcp` binary over stdio (ADR-001 §4.2, §7).
//!
//! With the composition still stubbed (C-01/C-02 pending) the binary serves
//! an empty registry; tool calls with a real registry are covered in-process
//! by `serve_inprocess.rs`. Once tools are listed here, the first read tool is
//! also called and its envelope checked.

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use common::McpProc;
use rmcp::serde_json::{Value, json};

const EXE: &str = env!("CARGO_BIN_EXE_nas-mcp");

/// A state dir that does not exist; the server must not create it.
fn fresh_state_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    std::env::temp_dir().join(format!("nasone-mcp-{tag}-{}-{nanos}", std::process::id()))
}

fn spawn(state_dir: &std::path::Path, extra: &[&str]) -> McpProc {
    let dir = state_dir.to_str().expect("utf-8 temp path");
    let mut args = vec!["--profile", "default", "--state-dir", dir];
    args.extend_from_slice(extra);
    McpProc::spawn(EXE, &args)
}

#[test]
fn g5_protocol_over_stdio() {
    let state_dir = fresh_state_dir("g5");
    let mut p = spawn(&state_dir, &[]);

    let init = p.initialize();
    let result = &init["result"];
    assert!(result["capabilities"]["tools"].is_object(), "{init}");
    assert_eq!(result["serverInfo"]["name"], json!("nas-mcp"));
    assert!(result["protocolVersion"].is_string());

    let list = p.request("tools/list", json!({}));
    let tools = list["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list: {list}"))
        .clone();
    for t in &tools {
        let name = t["name"].as_str().expect("name");
        assert!(name.starts_with("nas_") && name != "nas_init", "{name}");
        assert!(t["outputSchema"].is_object(), "{name}");
        assert_eq!(t["annotations"]["openWorldHint"], json!(false), "{name}");
    }

    // tools/call success when a read tool exists (after C-02 wiring).
    if let Some(read) = tools
        .iter()
        .find(|t| t["annotations"]["readOnlyHint"] == json!(true))
    {
        let name = read["name"].as_str().expect("name");
        let resp = p.call_tool(name, json!({}));
        let r = &resp["result"];
        assert_eq!(
            r["isError"],
            json!(!r["structuredContent"]["ok"].as_bool().unwrap_or(false))
        );
        let text = r["content"][0]["text"].as_str().expect("text");
        let parsed: Value = rmcp::serde_json::from_str(text).expect("json text");
        assert_eq!(parsed, r["structuredContent"]);
    }

    // Unknown tool (and the never-exposed `init`) → JSON-RPC error.
    for name in ["nas_no_such_tool", "nas_init"] {
        let resp = p.call_tool(name, json!({}));
        assert!(resp.get("result").is_none(), "{resp}");
        assert_eq!(resp["error"]["code"], json!(-32602), "{resp}");
    }
    // Malformed request (arguments not an object) → JSON-RPC error.
    let resp = p.request("tools/call", json!({"name": "nas_x", "arguments": 3}));
    assert!(resp["error"]["code"].is_i64(), "{resp}");
    // Unknown method → -32601.
    let resp = p.request("nas/bogus", json!({}));
    assert_eq!(resp["error"]["code"], json!(-32601), "{resp}");
    // Unparsable / invalid lines do not end the process.
    p.send_raw("not json at all");
    p.send_raw(r#"{"foo":1}"#);
    let resp = p.request("ping", json!({}));
    assert!(resp.get("result").is_some(), "{resp}");

    // stdin EOF → exit within 5 s, successfully; every line was valid.
    let status = p.close_and_wait_exit();
    assert!(status.success(), "exit status {status:?}");
    assert!(!p.seen.is_empty());
    for raw in &p.seen {
        common::check_line(raw);
    }
    assert!(!state_dir.exists(), "nas-mcp must not create the state dir");
}

#[test]
fn eof_before_initialize_exits_cleanly() {
    let state_dir = fresh_state_dir("eof");
    let mut p = spawn(&state_dir, &[]);
    let status = p.close_and_wait_exit();
    assert!(status.success(), "exit status {status:?}");
    assert!(p.seen.is_empty(), "nothing may be written to stdout");
}

#[test]
fn max_risk_read_is_accepted() {
    let state_dir = fresh_state_dir("ro");
    let mut p = spawn(&state_dir, &["--max-risk", "read"]);
    p.initialize();
    let list = p.request("tools/list", json!({}));
    for t in list["result"]["tools"].as_array().expect("tools") {
        assert_eq!(t["annotations"]["readOnlyHint"], json!(true), "{t}");
    }
    assert!(p.close_and_wait_exit().success());
}

#[test]
fn bad_startup_flags_exit_2_without_stdout() {
    let state_dir = fresh_state_dir("bad");
    let dir = state_dir.to_str().expect("utf-8");
    for args in [
        vec!["--max-risk", "destructive", "--state-dir", dir],
        vec!["--max-risk", "admin", "--state-dir", dir],
        vec!["--bogus", "--state-dir", dir],
        vec!["--profile", "nosuchprofile", "--state-dir", dir],
        vec!["--profile", "../x", "--state-dir", dir],
    ] {
        let out = Command::new(EXE).args(&args).output().expect("run");
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}: stdout must stay empty");
        assert!(!out.stderr.is_empty(), "{args:?}");
    }
    assert!(!state_dir.exists());
}
