//! L3-03 (J15) against the real `nas-mcp` binary: `storage.smart.test`
//! starts a Job and answers at once, and the same connection keeps serving
//! `storage.disk.list`, `job.get`, `job.list` and `tools/list`. There is no
//! wait tool. Ignored until C3-03/C3-04 register the storage and Job
//! capabilities and the mock backend migrates to state v3.

mod common;

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::McpProc;
use nasone_backend_mock::MockBackend;
use nasone_core::backend::Backend;
use serde_json::{Value, json};

const EXE: &str = env!("CARGO_BIN_EXE_nas-mcp");

struct TempState(PathBuf);
impl Drop for TempState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn envelope(resp: &Value) -> Value {
    assert!(resp.get("error").is_none(), "tool result expected: {resp}");
    resp["result"]["structuredContent"].clone()
}

#[test]
fn job_start_over_stdio_returns_at_once_and_the_connection_keeps_working() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let state =
        TempState(std::env::temp_dir().join(format!("nasone-l303-{}-{nanos}", std::process::id())));
    let backend = MockBackend::new(&state.0, "default").expect("mock backend");
    // What `nas init` creates since ADR-003 §4.4: v3.
    backend.init_v3("home-4bay").expect("init_v3");

    let dir = state.0.to_str().expect("utf-8 path");
    let mut p = McpProc::spawn(
        EXE,
        &[
            "--profile",
            "default",
            "--state-dir",
            dir,
            "--max-risk",
            "write",
        ],
    );
    let init = p.initialize();
    assert!(init["result"]["capabilities"].get("resources").is_none());

    let tools = p.request("tools/list", json!({}));
    let names: Vec<String> = tools["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().unwrap_or_default().to_owned())
        .collect();
    // M3-1's 27 at `--max-risk write` plus `storage.volume.create` (ADR-003 §8).
    assert_eq!(names.len(), 28, "{names:?}");
    assert!(names.iter().any(|n| n == "nas_storage_volume_create"));
    assert!(!names.iter().any(|n| n == "nas_storage_pool_repair"));
    assert!(names.iter().any(|n| n == "nas_storage_smart_test"));
    assert!(!names.iter().any(|n| n.contains("wait")), "{names:?}");

    let started = Instant::now();
    let resp = p.call_tool(
        "nas_storage_smart_test",
        json!({"disk": "disk1", "kind": "short"}),
    );
    let env = envelope(&resp);
    assert_eq!(env["ok"], json!(true), "{env}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the start must not wait"
    );
    let id = env["data"]["job"]["id"].clone();
    assert!(id.is_u64(), "{env}");
    assert_eq!(env["data"]["job"]["phase"], json!("running"), "{env}");

    // The same connection keeps answering.
    let disks = envelope(&p.call_tool("nas_storage_disk_list", json!({})));
    assert_eq!(disks["ok"], json!(true), "{disks}");
    let job = envelope(&p.call_tool("nas_job_get", json!({"id": id})));
    assert_eq!(job["ok"], json!(true), "{job}");
    let jobs = envelope(&p.call_tool("nas_job_list", json!({})));
    assert_eq!(jobs["ok"], json!(true), "{jobs}");
    let again = p.request("tools/list", json!({}));
    assert!(again.get("result").is_some(), "{again}");

    let status = p.close_and_wait_exit();
    assert!(status.success(), "{status:?}");
}
