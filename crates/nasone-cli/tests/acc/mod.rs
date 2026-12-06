//! Shared helpers for the cross-process acceptance tests (X-01).
//!
//! Everything here spawns the real `nas` / `nas-mcp` binaries against a fresh
//! temp root. The MCP stdio harness is reused from `nasone-mcp`'s tests.
#![allow(dead_code)]

#[path = "../../../nasone-mcp/tests/common/mod.rs"]
pub mod mcp_common;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub use mcp_common::McpProc;
use serde_json::{Value, json};

const NAS: &str = env!("CARGO_BIN_EXE_nas");

// ---------------------------------------------------------------------------
// Temp root
// ---------------------------------------------------------------------------

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A fresh temp root. The state dir is `<root>/state` and is NOT created.
pub struct Root(PathBuf);

impl Root {
    pub fn new(tag: &str) -> Self {
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nasone-acc-{tag}-{}-{n}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir root");
        Root(dir)
    }

    pub fn state(&self) -> PathBuf {
        self.0.join("state")
    }

    pub fn profile_dir(&self) -> PathBuf {
        self.state().join("profiles").join("default")
    }

    pub fn state_json(&self) -> PathBuf {
        self.profile_dir().join("state.json")
    }

    pub fn audit(&self) -> PathBuf {
        self.profile_dir().join("audit.jsonl")
    }

    /// Whole-tree listing with file bytes, to prove "nothing changed".
    pub fn snapshot(&self) -> Vec<(PathBuf, Option<Vec<u8>>)> {
        fn walk(dir: &Path, acc: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    acc.push((p.clone(), None));
                    walk(&p, acc);
                } else {
                    acc.push((p.clone(), std::fs::read(&p).ok()));
                }
            }
        }
        let mut acc = Vec::new();
        walk(&self.0, &mut acc);
        acc.sort();
        acc
    }

    pub fn audit_lines(&self) -> Vec<Value> {
        let text = std::fs::read_to_string(self.audit()).unwrap_or_default();
        text.lines()
            .map(|l| serde_json::from_str(l).expect("audit line is JSON"))
            .collect()
    }

    /// `nas init --seed home-4bay --state-dir <state>`.
    pub fn init(&self) {
        let r = nas(&self.state(), &["init", "--seed", "home-4bay"]);
        assert_eq!(r.code, 0, "init failed: {}", r.env);
    }

    /// Initialised root with a revision-n state (n shares `s1..sn`).
    pub fn with_shares(tag: &str, n: usize) -> Self {
        let r = Root::new(tag);
        r.init();
        for i in 1..=n {
            let name = format!("s{i}");
            let c = nas(
                &r.state(),
                &["share", "create", &name, "--volume", "volume1"],
            );
            assert_eq!(c.code, 0, "{}", c.env);
        }
        r
    }

    pub fn mcp(&self, extra: &[&str]) -> McpProc {
        spawn_mcp(&self.state(), extra)
    }
}

impl Drop for Root {
    fn drop(&mut self) {
        // Windows may briefly keep handles of just-exited children.
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.0).is_ok() || !self.0.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

pub struct Run {
    pub code: i32,
    pub env: Value,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    pub fn err_code(&self) -> &str {
        self.env["error"]["code"].as_str().unwrap_or("")
    }
}

fn command(state: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(NAS);
    c.arg("--state-dir")
        .arg(state)
        .args(args)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_STATE_DIR")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn collect(out: std::process::Output) -> Run {
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert_eq!(stdout.lines().count(), 1, "one envelope: {stdout:?}");
    Run {
        code: out.status.code().expect("exit code"),
        env: serde_json::from_str(&stdout).expect("stdout is a JSON envelope"),
        stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Run `nas --state-dir <state> <args>` to completion.
pub fn nas(state: &Path, args: &[&str]) -> Run {
    collect(command(state, args).output().expect("spawn nas"))
}

/// Start `nas` without waiting (for concurrency tests).
pub fn nas_spawn(state: &Path, args: &[&str]) -> Child {
    command(state, args).spawn().expect("spawn nas")
}

pub fn nas_wait(child: Child) -> Run {
    collect(child.wait_with_output().expect("wait nas"))
}

pub fn create_args(name: &str) -> Vec<String> {
    ["share", "create", name, "--volume", "volume1"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

pub fn nas_create(state: &Path, name: &str) -> Run {
    let a = create_args(name);
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    nas(state, &a)
}

pub fn nas_create_spawn(state: &Path, name: &str) -> Child {
    let a = create_args(name);
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    nas_spawn(state, &a)
}

// ---------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------

/// `nas-mcp` lives next to `nas` (same target dir). It belongs to another
/// package, so under `cargo test -p nasone-cli` it may not be built yet; build
/// it once on demand (`cargo test --workspace` always has it).
pub fn mcp_exe() -> &'static Path {
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        let nas = Path::new(NAS);
        let dir = nas.parent().expect("nas dir");
        let exe = dir.join(format!("nas-mcp{}", std::env::consts::EXE_SUFFIX));
        if exe.is_file() {
            return exe;
        }
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
        let mut cmd = Command::new(cargo);
        cmd.args(["build", "-p", "nasone-mcp", "--bin", "nas-mcp"]);
        if dir.file_name().is_some_and(|n| n == "release") {
            cmd.arg("--release");
        }
        if let Some(target) = dir.parent() {
            cmd.arg("--target-dir").arg(target);
        }
        let status = cmd.status().expect("run cargo build -p nasone-mcp");
        assert!(
            status.success() && exe.is_file(),
            "nas-mcp is missing at {} and `cargo build -p nasone-mcp` failed; \
             run `cargo build --workspace` first",
            exe.display()
        );
        exe
    })
}

pub fn spawn_mcp(state: &Path, extra: &[&str]) -> McpProc {
    let dir = state.to_str().expect("utf-8 temp path");
    let mut args = vec!["--profile", "default", "--state-dir", dir];
    args.extend_from_slice(extra);
    let mut p = McpProc::spawn(mcp_exe().to_str().expect("utf-8 exe"), &args);
    p.initialize();
    p
}

/// Checks the tool-result contract and returns the envelope.
pub fn envelope(resp: &Value) -> Value {
    assert!(resp.get("error").is_none(), "tool result expected: {resp}");
    let r = &resp["result"];
    let env = r["structuredContent"].clone();
    let text = r["content"][0]["text"].as_str().expect("content text");
    let parsed: Value = serde_json::from_str(text).expect("content text is JSON");
    assert_eq!(parsed, env, "content text must equal structuredContent");
    let ok = env["ok"].as_bool().expect("ok");
    assert_eq!(r["isError"], json!(!ok), "{resp}");
    env
}

pub fn mcp_call(p: &mut McpProc, tool: &str, args: Value) -> Value {
    envelope(&p.call_tool(tool, args))
}

pub fn mcp_create(p: &mut McpProc, name: &str) -> Value {
    mcp_call(
        p,
        "nas_share_create",
        json!({"name": name, "volume": "volume1"}),
    )
}

pub fn tool_names(p: &mut McpProc) -> Vec<String> {
    let list = p.request("tools/list", json!({}));
    list["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("tools/list: {list}"))
        .iter()
        .map(|t| t["name"].as_str().expect("name").to_owned())
        .collect()
}

/// Closes stdin and requires a clean exit.
pub fn mcp_finish(mut p: McpProc) {
    let status = p.close_and_wait_exit();
    assert!(status.success(), "nas-mcp exit status {status:?}");
}

// ---------------------------------------------------------------------------
// Envelope helpers
// ---------------------------------------------------------------------------

/// ADR §3.2: envelopes from both entries are equal except `request_id` and
/// `meta.duration_ms`.
pub fn normalize(env: &Value) -> Value {
    let mut v = env.clone();
    let o = v.as_object_mut().expect("envelope object");
    o.remove("request_id");
    if let Some(m) = o.get_mut("meta").and_then(Value::as_object_mut) {
        m.remove("duration_ms");
    }
    v
}

pub fn shares_of(env: &Value) -> Vec<String> {
    env["data"]["shares"]
        .as_array()
        .unwrap_or_else(|| panic!("no data.shares: {env}"))
        .iter()
        .map(|s| s["name"].as_str().expect("share name").to_owned())
        .collect()
}

/// Asserts the standard envelope keys exist.
pub fn assert_shape(env: &Value) {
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
}
