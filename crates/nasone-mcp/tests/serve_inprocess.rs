//! L-04: `serve_transport` over an in-memory duplex with a test registry
//! (ADR-001 §4.2, §5.1, G5, G9). Every server line is checked with the G5
//! line rule (single-line UTF-8 JSON).

mod common;
mod support;

use std::collections::BTreeSet;
use std::time::Duration;

use nasone_core::registry::Risk;
use serde_json::{Value, json};
use support::{CLIENT_NAME, error_code, start};

fn names(tools: &[Value]) -> BTreeSet<String> {
    tools
        .iter()
        .map(|t| t["name"].as_str().expect("name").to_owned())
        .collect()
}

fn tool<'a>(tools: &'a [Value], name: &str) -> &'a Value {
    tools
        .iter()
        .find(|t| t["name"] == json!(name))
        .unwrap_or_else(|| panic!("tool {name} not listed"))
}

#[tokio::test]
async fn ping_after_initialize() {
    let mut c = support::start(Risk::Write).await;
    // `start` already ran initialize + notifications/initialized.
    let r = c.request("ping", json!({})).await;
    assert!(r.get("result").is_some(), "{r}");
    c.close().await;
}

#[tokio::test]
async fn lists_registry_tools_with_schemas_and_annotations() {
    let mut c = start(Risk::Write).await;
    let tools = c.list_tools().await;
    assert_eq!(
        names(&tools),
        BTreeSet::from(
            [
                "nas_share_create",
                "nas_share_list",
                "nas_system_info",
                "nas_test_slow"
            ]
            .map(String::from)
        ),
        "destructive tools are never listed; init is not a tool"
    );

    for t in &tools {
        let name = t["name"].as_str().expect("name");
        assert!(name.len() <= 64 && name.starts_with("nas_"));
        assert!(
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        );
        assert!(t["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(t["inputSchema"]["type"], json!("object"), "{name}");
        let out = &t["outputSchema"];
        assert_eq!(out["type"], json!("object"), "{name}");
        let required: BTreeSet<&str> = out["required"]
            .as_array()
            .expect("required")
            .iter()
            .filter_map(Value::as_str)
            .collect();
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
            assert!(required.contains(key), "{name}: outputSchema lacks {key}");
            assert!(out["properties"].get(key).is_some(), "{name}: {key}");
        }
        assert_eq!(t["annotations"]["openWorldHint"], json!(false), "{name}");
    }

    // Read/Probe annotations.
    for name in ["nas_system_info", "nas_share_list", "nas_test_slow"] {
        let t = tool(&tools, name);
        assert_eq!(t["annotations"]["readOnlyHint"], json!(true), "{name}");
        assert!(
            t["inputSchema"]["properties"].get("dry_run").is_none(),
            "{name}: read tools take no dry_run"
        );
    }
    // Write annotations and dry_run.
    let create = tool(&tools, "nas_share_create");
    assert_eq!(
        create["annotations"],
        json!({"readOnlyHint": false, "destructiveHint": false,
               "idempotentHint": false, "openWorldHint": false})
    );
    assert_eq!(
        create["inputSchema"]["properties"]["dry_run"]["type"],
        json!("boolean")
    );
    for f in ["name", "volume", "description"] {
        assert!(create["inputSchema"]["properties"].get(f).is_some(), "{f}");
    }

    // data is the typed capability output (or null).
    let list = tool(&tools, "nas_share_list");
    let data = &list["outputSchema"]["properties"]["data"]["anyOf"];
    assert_eq!(data[1], json!({"type": "null"}));
    assert!(
        data[0]["properties"].get("shares").is_some(),
        "data is the share.list output: {data}"
    );
    assert_eq!(
        list["outputSchema"]["properties"]["api_version"]["const"],
        json!("nasone/v2-draft")
    );
    c.close().await;
}

#[tokio::test]
async fn call_success_and_domain_error() {
    let mut c = start(Risk::Write).await;

    let env = c.call_envelope("nas_system_info", json!({})).await;
    assert_eq!(env["ok"], json!(true));
    assert_eq!(env["capability"], json!("system.info"));
    assert_eq!(env["data"]["backend"], json!("memory"));
    assert_eq!(env["meta"]["backend"], json!("memory"));
    assert_eq!(env["meta"]["simulated"], json!(true));

    let env = c
        .call_envelope(
            "nas_share_create",
            json!({"name": "media", "volume": "volume1", "description": "films"}),
        )
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["dry_run"], json!(false));
    assert_eq!(env["data"]["name"], json!("media"));
    assert_eq!(env["meta"]["revision"], json!(1));

    // Same name, other case: domain error as a tool result, not JSON-RPC.
    let resp = c
        .call(
            "nas_share_create",
            json!({"name": "MEDIA", "volume": "volume1"}),
        )
        .await;
    assert!(resp.get("error").is_none(), "{resp}");
    assert_eq!(resp["result"]["isError"], json!(true));
    let env = support::envelope_of(&resp["result"]);
    assert_eq!(error_code(&env), "E_ALREADY_EXISTS");

    let env = c.call_envelope("nas_share_list", json!({})).await;
    assert_eq!(env["data"]["shares"].as_array().map(Vec::len), Some(1));

    // The audit line names the MCP client as an agent actor.
    let audit = support::lock(&c.backend.audit).clone();
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0]["actor"],
        json!({"kind": "agent", "name": CLIENT_NAME, "via": "mcp"})
    );
    c.close().await;
}

#[tokio::test]
async fn unknown_tool_and_malformed_requests_are_jsonrpc_errors() {
    let mut c = start(Risk::Write).await;
    for name in ["nas_nope", "nas_init", "share.list", ""] {
        let resp = c.call(name, json!({})).await;
        assert!(resp.get("result").is_none(), "{name}: {resp}");
        assert_eq!(resp["error"]["code"], json!(-32602), "{name}: {resp}");
    }
    // Arguments that are not an object: malformed request.
    let resp = c
        .request(
            "tools/call",
            json!({"name": "nas_share_list", "arguments": "x"}),
        )
        .await;
    assert!(resp.get("result").is_none(), "{resp}");
    assert!(resp["error"]["code"].is_i64(), "{resp}");
    // Missing name.
    let resp = c.request("tools/call", json!({})).await;
    assert!(resp["error"]["code"].is_i64(), "{resp}");
    // Unknown method.
    let resp = c.request("nas/bogus", json!({})).await;
    assert_eq!(resp["error"]["code"], json!(-32601), "{resp}");
    // Garbage lines get -32700 / -32600 with id null and do not kill the server.
    c.send_raw("this is not json").await;
    let r = c.wait_id(&Value::Null).await;
    assert_eq!(r["error"]["code"], json!(-32700), "{r}");
    c.send_raw(r#"{"foo":1}"#).await;
    let r = c.wait_id(&Value::Null).await;
    assert_eq!(r["error"]["code"], json!(-32600), "{r}");
    let env = c.call_envelope("nas_share_list", json!({})).await;
    assert_eq!(env["ok"], json!(true));
    c.close().await;
}

#[tokio::test]
async fn invalid_arguments_are_validation_envelopes() {
    let mut c = start(Risk::Write).await;
    for args in [
        json!({"name": "media", "volume": "volume1", "bogus": 1}),
        json!({"name": 5, "volume": "volume1"}),
        json!({"volume": "volume1"}),
        json!({"name": "../etc", "volume": "volume1"}),
        json!({"name": "CON", "volume": "volume1"}),
    ] {
        let env = c.call_envelope("nas_share_create", args.clone()).await;
        assert_eq!(env["ok"], json!(false), "{args}");
        assert_eq!(error_code(&env), "E_VALIDATION", "{args}: {env}");
    }
    let env = c.call_envelope("nas_share_list", json!({"x": 1})).await;
    assert_eq!(error_code(&env), "E_VALIDATION");
    // Missing `arguments` is the empty object.
    let resp = c
        .request("tools/call", json!({"name": "nas_share_list"}))
        .await;
    let env = support::envelope_of(&resp["result"]);
    assert_eq!(env["ok"], json!(true));
    assert!(c.backend.snapshot().shares.is_empty());
    c.close().await;
}

#[tokio::test]
async fn dry_run_and_transport_fields() {
    let mut c = start(Risk::Write).await;
    let args = |extra: Value| {
        let mut a = json!({"name": "media", "volume": "volume1"});
        if let (Some(a), Value::Object(e)) = (a.as_object_mut(), extra) {
            a.extend(e);
        }
        a
    };

    // dry_run: true → plan, no data, nothing changes.
    let env = c
        .call_envelope("nas_share_create", args(json!({"dry_run": true})))
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["dry_run"], json!(true));
    assert_eq!(env["data"], Value::Null);
    assert_eq!(env["plan"]["steps"][0]["action"], json!("create"));
    assert_eq!(c.backend.snapshot().revision, 0);
    assert!(support::lock(&c.backend.audit).is_empty());

    // null, wrong types → E_VALIDATION type_mismatch, nothing changes.
    for bad in [json!(null), json!("true"), json!(1)] {
        let env = c
            .call_envelope("nas_share_create", args(json!({"dry_run": bad})))
            .await;
        assert_eq!(error_code(&env), "E_VALIDATION", "{bad}: {env}");
        assert_eq!(env["error"]["details"]["reason"], json!("type_mismatch"));
        assert_eq!(c.backend.snapshot().revision, 0);
    }

    // confirm_token is not accepted in this release.
    let env = c
        .call_envelope("nas_share_create", args(json!({"confirm_token": "t"})))
        .await;
    assert_eq!(error_code(&env), "E_VALIDATION");
    assert_eq!(
        env["error"]["details"]["reason"],
        json!("transport_field_not_supported")
    );

    // dry_run on a read tool, even false, is refused.
    for v in [json!(true), json!(false)] {
        let env = c
            .call_envelope("nas_share_list", json!({"dry_run": v}))
            .await;
        assert_eq!(error_code(&env), "E_VALIDATION", "{v}");
        assert_eq!(
            env["error"]["details"]["reason"],
            json!("transport_field_not_supported")
        );
    }

    // dry_run: false → applied.
    let env = c
        .call_envelope("nas_share_create", args(json!({"dry_run": false})))
        .await;
    assert_eq!(env["ok"], json!(true), "{env}");
    assert_eq!(env["dry_run"], json!(false));
    assert_eq!(env["data"]["name"], json!("media"));
    assert_eq!(c.backend.snapshot().revision, 1);
    c.close().await;
}

#[tokio::test]
async fn max_risk_read_hides_write_tools_and_invoker_refuses_them() {
    let mut c = start(Risk::Read).await;
    let listed = names(&c.list_tools().await);
    assert!(!listed.contains("nas_share_create"), "{listed:?}");
    assert!(listed.contains("nas_share_list"));

    // G9: a direct call to the unlisted tool is still refused by the invoker.
    for args in [
        json!({"name": "media", "volume": "volume1"}),
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
    ] {
        let resp = c.call("nas_share_create", args.clone()).await;
        assert!(
            resp.get("error").is_none(),
            "tool error, not JSON-RPC: {resp}"
        );
        let env = support::envelope_of(&resp["result"]);
        assert_eq!(error_code(&env), "E_PERMISSION_DENIED", "{args}: {env}");
    }
    let env = c.call_envelope("nas_share_wipe", json!({})).await;
    assert_eq!(error_code(&env), "E_PERMISSION_DENIED");
    assert_eq!(c.backend.snapshot().revision, 0);

    let env = c.call_envelope("nas_share_list", json!({})).await;
    assert_eq!(env["ok"], json!(true));
    c.close().await;
}

#[tokio::test]
async fn destructive_tool_is_refused_even_at_max_risk_write() {
    let mut c = start(Risk::Write).await;
    let env = c.call_envelope("nas_share_wipe", json!({})).await;
    assert_eq!(error_code(&env), "E_PERMISSION_DENIED", "{env}");
    c.close().await;
}

#[tokio::test]
async fn tool_execution_does_not_block_the_read_loop() {
    let mut c = start(Risk::Write).await;
    let slow_id = c
        .send_request(
            "tools/call",
            json!({"name": "nas_test_slow", "arguments": {}}),
        )
        .await;
    let gate = std::sync::Arc::clone(&c.gate);
    let entered = tokio::task::spawn_blocking(move || gate.wait_entered(Duration::from_secs(10)))
        .await
        .expect("join");
    assert!(entered, "slow tool never started");

    // While the tool blocks its thread, the server still answers.
    let resp = c.request("tools/list", json!({})).await;
    assert!(resp["result"]["tools"].is_array(), "{resp}");
    let env = c.call_envelope("nas_share_list", json!({})).await;
    assert_eq!(env["ok"], json!(true));

    c.gate.release();
    let resp = c.wait_id(&slow_id).await;
    let env = support::envelope_of(&resp["result"]);
    assert_eq!(env["ok"], json!(true));
    c.close().await;
}

#[tokio::test]
async fn eof_ends_the_server() {
    let mut c = start(Risk::Write).await;
    c.close().await;
}
