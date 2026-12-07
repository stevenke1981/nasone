//! L2-00 spike tests: real subprocesses only (server, rmcp client, raw JSON-RPC peer).
mod common;

use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::McpProc;
use rmcp::serde_json::{json, Value};

const SERVER: &str = env!("CARGO_BIN_EXE_elic-server");
const CLIENT: &str = env!("CARGO_BIN_EXE_elic-client");

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("elic-spike-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Run {
    out: Output,
    dir: PathBuf,
}

impl Run {
    fn result(&self) -> Value {
        let s = String::from_utf8_lossy(&self.out.stdout).into_owned();
        assert_eq!(s.trim().lines().count(), 1, "client stdout: {s:?}");
        rmcp::serde_json::from_str(s.trim()).unwrap()
    }
    fn stderr(&self) -> String {
        String::from_utf8_lossy(&self.out.stderr).into_owned()
    }
    /// Wait (up to 5 s) until the server logged `server_exit`, then return the log.
    fn log(&self) -> String {
        let p = self.dir.join("log");
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            let s = std::fs::read_to_string(&p).unwrap_or_default();
            if s.contains("server_exit") || Instant::now() > end {
                return s;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn run(tag: &str, mode: &str, timeout_ms: u64, flag: Option<&str>) -> Run {
    let dir = scratch(tag);
    let mut c = Command::new(CLIENT);
    c.arg(SERVER).arg(mode);
    if flag.is_some() {
        c.arg(dir.join("flag"));
    }
    c.env("ELIC_LOG", dir.join("log"))
        .env("ELIC_TIMEOUT_MS", timeout_ms.to_string())
        .env("ELIC_FLAG_FILE", dir.join("flag"));
    if let Some(r) = flag {
        c.env("ELIC_FLAG_REASON", r);
    }
    let out = c.output().expect("run client");
    Run { out, dir }
}

fn structured(v: &Value) -> &Value {
    &v["structuredContent"]
}

#[test]
fn accept_proceeds() {
    let r = run("accept", "accept", 5000, None);
    let v = r.result();
    assert_ne!(v["isError"], json!(true), "{v}");
    assert_eq!(structured(&v)["deleted"], "media");
    let log = r.log();
    assert!(
        log.contains("elicit_sent") && log.contains("deleted:media"),
        "{log}"
    );
    assert!(r
        .stderr()
        .contains("ELICIT message=Plan: delete share 'media'"));
}

#[test]
fn decline_cancel_are_not_approval() {
    for (mode, reason) in [("decline", "declined"), ("cancel", "cancelled")] {
        let r = run(mode, mode, 5000, None);
        let v = r.result();
        assert_eq!(v["isError"], json!(true), "{v}");
        assert_eq!(structured(&v)["error"]["code"], "approval_pending");
        assert_eq!(structured(&v)["error"]["reason"], reason);
        assert!(!r.log().contains("deleted:"));
    }
}

#[test]
fn server_side_timeout_is_pending_and_cancels_request() {
    let t = Instant::now();
    let r = run("timeout", "hang", 600, None);
    let v = r.result();
    assert!(t.elapsed() < Duration::from_secs(8));
    assert_eq!(structured(&v)["error"]["reason"], "timeout", "{v}");
    assert!(!r.log().contains("deleted:"));
    // rmcp sends notifications/cancelled to the client when the wait deadline expires
    assert!(r.stderr().contains("CANCELLED"), "{}", r.stderr());
}

#[test]
fn client_disconnect_mid_wait_never_approves() {
    let r = run("exit", "exit", 5000, None);
    assert_eq!(r.out.status.code(), Some(3));
    let log = r.log();
    assert!(log.contains("elicit_sent"), "{log}");
    assert!(!log.contains("deleted:"), "{log}");
    assert!(
        log.contains("server_exit"),
        "server must exit on EOF: {log}"
    );
    eprintln!("disconnect log: {log:?}");
}

#[test]
fn undeclared_capability_sends_nothing_and_is_pending() {
    let r = run("nocap", "nocap", 5000, None);
    let v = r.result();
    assert_eq!(structured(&v)["error"]["code"], "approval_pending");
    assert_eq!(structured(&v)["error"]["reason"], "no_capability");
    let log = r.log();
    assert!(
        !log.contains("elicit_sent") && !log.contains("deleted:"),
        "{log}"
    );
    assert!(!r.stderr().contains("ELICIT"));
}

#[test]
fn change_during_wait_voids_accept() {
    for reason in ["policy_changed", "token_expired"] {
        let r = run(reason, "accept", 5000, Some(reason));
        let v = r.result();
        assert_eq!(structured(&v)["error"]["code"], "approval_pending", "{v}");
        assert_eq!(structured(&v)["error"]["reason"], reason);
        assert!(!r.log().contains("deleted:"));
    }
}

/// Raw JSON-RPC peer: wire shape, responsiveness while pending, single-line stdout.
#[test]
fn raw_wire_and_responsiveness() {
    let mut p = McpProc::spawn(SERVER, &[]);
    let init = p.request(
        "initialize",
        json!({"protocolVersion":"2025-11-25","capabilities":{"elicitation":{}},
               "clientInfo":{"name":"raw","version":"0"}}),
    );
    eprintln!("INIT RESULT: {init}");
    p.notify("notifications/initialized", json!({}));
    p.send_raw(
        &json!({"jsonrpc":"2.0","id":100,"method":"tools/call","params":{
            "name":"nas_share_delete","arguments":{"name":"media","confirm_token":"t"}}})
        .to_string(),
    );
    // wait for the server -> client request
    let end = Instant::now() + Duration::from_secs(5);
    let elicit = loop {
        let v = p.recv(Duration::from_millis(200));
        if let Some(v) = v {
            if v["method"] == "elicitation/create" {
                break v;
            }
        }
        assert!(Instant::now() < end, "no elicitation/create");
    };
    eprintln!("WIRE elicitation/create: {elicit}");
    assert!(elicit["params"]["message"]
        .as_str()
        .unwrap()
        .contains("media"));
    assert!(elicit["params"]["requestedSchema"].is_object());
    // read loop still alive: tools/list answered while elicitation pending
    p.send_raw(&json!({"jsonrpc":"2.0","id":101,"method":"tools/list"}).to_string());
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(v) = p.recv(Duration::from_millis(200)) {
            if v["id"] == 101 && v.get("method").is_none() {
                assert_eq!(v["result"]["tools"][0]["name"], "nas_share_delete");
                break;
            }
        }
        assert!(
            Instant::now() < end,
            "tools/list not answered while pending"
        );
    }
    // now answer
    p.send_raw(
        &json!({"jsonrpc":"2.0","id":elicit["id"],"result":{"action":"accept","content":{}}})
            .to_string(),
    );
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(v) = p.recv(Duration::from_millis(200)) {
            if v["id"] == 100 && v.get("method").is_none() {
                assert_ne!(v["result"]["isError"], json!(true), "{v}");
                break;
            }
        }
        assert!(Instant::now() < end, "tools/call never completed");
    }
    p.close_and_wait_exit();
    assert!(!p.seen.is_empty()); // every line passed check_line (single-line JSON)
}

/// Raw peer that declared no capability: the server must not emit elicitation/create.
#[test]
fn raw_no_capability_emits_no_request() {
    let mut p = McpProc::spawn(SERVER, &[]);
    p.initialize();
    let r = p.call_tool("nas_share_delete", json!({"name":"m","confirm_token":"t"}));
    assert_eq!(
        r["result"]["structuredContent"]["error"]["reason"],
        "no_capability"
    );
    p.close_and_wait_exit();
    for raw in &p.seen {
        assert!(!String::from_utf8_lossy(raw).contains("elicitation/create"));
    }
}
