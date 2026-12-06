//! G5 acceptance for the spike server (real subprocess over stdio).
mod common;
use common::McpProc;
use serde_json::{json, Value};
use std::time::Duration;

const EXE: &str = env!("CARGO_BIN_EXE_rmcp-spike");

fn assert_envelope_shape(e: &Value) {
    for k in [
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
        assert!(e.get(k).is_some(), "envelope missing key {k}: {e}");
    }
    assert_eq!(e["api_version"], "nasone/v1-draft");
    assert_eq!(e["ok"].as_bool().unwrap(), e["error"].is_null());
    for k in ["profile", "backend", "simulated", "revision", "duration_ms"] {
        assert!(e["meta"].get(k).is_some(), "meta missing {k}");
    }
}

#[test]
fn g5_protocol() {
    let mut p = McpProc::spawn(EXE, &[]);

    // initialize
    let init = p.initialize();
    assert!(init.get("error").is_none(), "{init}");
    let res = &init["result"];
    assert!(res["capabilities"]["tools"].is_object(), "{res}");
    assert!(res["serverInfo"]["name"].is_string());

    // tools/list
    let list = p.request("tools/list", json!({}));
    let tools = list["result"]["tools"].as_array().expect("tools array");
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"nas_system_info") && names.contains(&"nas_share_create"));
    for t in tools {
        assert!(t["inputSchema"].is_object(), "inputSchema {t}");
        assert!(t["outputSchema"].is_object(), "outputSchema {t}");
        assert_eq!(t["annotations"]["openWorldHint"], false);
        let props = &t["outputSchema"]["properties"];
        for k in [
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
            assert!(
                props.get(k).is_some(),
                "outputSchema lacks {k} in {}",
                t["name"]
            );
        }
    }
    let by = |n: &str| tools.iter().find(|t| t["name"] == n).unwrap().clone();
    let info = by("nas_system_info");
    assert_eq!(info["annotations"]["readOnlyHint"], true);
    let create = by("nas_share_create");
    assert_eq!(create["annotations"]["readOnlyHint"], false);
    assert_eq!(create["annotations"]["destructiveHint"], false);
    assert_eq!(create["annotations"]["idempotentHint"], false);
    let ip = &create["inputSchema"]["properties"];
    for k in ["name", "volume", "description", "dry_run"] {
        assert!(ip.get(k).is_some(), "inputSchema lacks {k}");
    }

    // success: read
    let r = p.call_tool("nas_system_info", json!({}));
    let res = &r["result"];
    assert_eq!(res["isError"], false);
    assert_envelope_shape(&res["structuredContent"]);
    assert_eq!(res["structuredContent"]["ok"], true);
    // content text is the same JSON
    let txt: Value = serde_json::from_str(res["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(txt, res["structuredContent"]);

    // success: write, then dry-run
    let r = p.call_tool("nas_share_create", json!({"name":"media","volume":"vol1"}));
    let e = &r["result"]["structuredContent"];
    assert_envelope_shape(e);
    assert_eq!(e["ok"], true);
    assert_eq!(e["data"]["name"], "media");
    assert!(e["plan"].is_null() && e["error"].is_null());
    let r = p.call_tool(
        "nas_share_create",
        json!({"name":"x","volume":"vol1","dry_run":true}),
    );
    let e = &r["result"]["structuredContent"];
    assert_envelope_shape(e);
    assert_eq!(e["dry_run"], true);
    assert!(e["data"].is_null() && e["plan"].is_object());

    // domain error -> tool result with isError=true, NOT a JSON-RPC error
    let r = p.call_tool("nas_share_create", json!({"name":"dup","volume":"vol1"}));
    assert!(
        r.get("error").is_none(),
        "domain error must not be JSON-RPC error: {r}"
    );
    assert_eq!(r["result"]["isError"], true);
    let e = &r["result"]["structuredContent"];
    assert_envelope_shape(e);
    assert_eq!(e["error"]["code"], "E_ALREADY_EXISTS");
    assert!(e["data"].is_null());

    // unknown tool -> JSON-RPC error
    let r = p.call_tool("nas_nope", json!({}));
    assert!(
        r.get("result").is_none(),
        "unknown tool must be JSON-RPC error: {r}"
    );
    assert!(r["error"]["code"].is_i64(), "{r}");

    // unknown method with an id -> JSON-RPC error -32601
    let r = p.request("no/such/method", json!({}));
    assert_eq!(r["error"]["code"], -32601, "{r}");

    // malformed JSON line: server must survive and keep serving (see known_deviations
    // for the fact that rmcp sends no -32700 reply).
    p.send_raw("{this is not json");
    let r = p.request("tools/list", json!({}));
    assert!(
        r["result"]["tools"].is_array(),
        "server must survive malformed input: {r}"
    );

    // EOF -> exit within 5 s
    let st = p.close_and_wait_exit();
    assert!(st.success(), "exit status {st:?}");

    // every stdout line was validated by check_line; ensure we saw plenty
    assert!(p.seen.len() >= 9);
    // logs on stderr only
    assert!(
        p.stderr_text().contains("rmcp-spike"),
        "expected log on stderr"
    );
}

/// Behaviour of rmcp 3.12.1 that deviates from a strict reading of ADR-001 4.2 / JSON-RPC.
/// Asserted so that an rmcp upgrade that changes it is noticed (then update the ADR/notes).
#[test]
fn known_deviations() {
    let mut p = McpProc::spawn(EXE, &[]);
    p.initialize();

    // D1: invalid JSON gets NO reply (JSON-RPC says -32700 with id null).
    p.send_raw("{this is not json");
    assert!(
        p.recv(Duration::from_secs(2)).is_none(),
        "rmcp now replies to invalid JSON; update notes"
    );

    // D2: tools/call with bad arguments is a tool result (isError=true, plain text),
    // not a JSON-RPC -32602 and not an envelope. nas-mcp must validate itself
    // (take raw Value params) to return an E_VALIDATION envelope (gate G7).
    let r = p.call_tool("nas_share_create", json!({"volume":"vol1"}));
    assert!(r.get("error").is_none(), "{r}");
    assert_eq!(r["result"]["isError"], true);
    assert!(r["result"]["structuredContent"].is_null());

    // D3: valid JSON that is not a JSON-RPC message: record behaviour (server must survive).
    p.send_raw(r#"{"foo":1}"#);
    let r = p.recv(Duration::from_secs(2));
    eprintln!("non-jsonrpc object response: {r:?}");
    let r = p.request("tools/list", json!({}));
    assert!(r["result"]["tools"].is_array());
    p.close_and_wait_exit();
}
