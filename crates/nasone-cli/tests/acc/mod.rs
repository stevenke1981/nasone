//! Shared helpers for the cross-process acceptance tests (X-01).
//!
//! Everything here spawns the real `nas` / `nas-mcp` binaries against a fresh
//! temp root. The MCP stdio harness is reused from `nasone-mcp`'s tests.
#![allow(dead_code)]

#[path = "../../../nasone-mcp/tests/common/mod.rs"]
pub mod mcp_common;

pub mod high;
pub mod ident;
#[cfg(windows)]
pub mod pty;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

#[allow(unused_imports)]
pub use mcp_common::{McpProc, assert_no_secret_surface, assert_risk_projection};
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

    /// The `commit` lines of the audit log, after checking that it is a v2
    /// chain: the first line is the `chain_start` written by `nas init`.
    pub fn commit_lines(&self) -> Vec<Value> {
        let lines = self.audit_lines();
        assert_eq!(
            lines.first().map(|l| l["kind"].clone()),
            Some(Value::from("chain_start")),
            "v2 chain starts with chain_start"
        );
        lines
            .into_iter()
            .filter(|l| l["kind"] == "commit")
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

/// The real `state.lock` of the default profile, held exclusively by the test
/// (ADR-002 §9: G3/G4 use it as the synchronisation point). Released on drop.
pub struct HeldLock(std::fs::File);

impl Root {
    /// Takes the exclusive lock on `<profile>/state.lock` (the file `init`
    /// created), waiting up to 5 s for another holder.
    pub fn hold_state_lock(&self) -> HeldLock {
        let path = self.profile_dir().join("state.lock");
        let file = std::fs::File::options()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap_or_else(|e| panic!("open {}: {e}", path.display()));
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            match file.try_lock() {
                Ok(()) => return HeldLock(file),
                Err(std::fs::TryLockError::WouldBlock) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("lock {}: {e}", path.display()),
            }
        }
    }
}

impl HeldLock {
    /// While the lock is held, none of `children` may succeed (each needs the
    /// lock): they are given
    /// `settle` to start and queue on the lock, then the lock is released.
    pub fn release_after_children_queue(self, children: &mut [Child], settle: Duration) {
        let end = std::time::Instant::now() + settle;
        while std::time::Instant::now() < end {
            for (i, c) in children.iter_mut().enumerate() {
                let st = c.try_wait().expect("try_wait");
                // A child may only fail while we hold the lock (E_BUSY after
                // its 1 s wait, on a starved machine); it can never succeed.
                assert!(
                    !st.is_some_and(|s| s.success()),
                    "child {i} succeeded although the test holds state.lock"
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(self.0);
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

    /// The retryable lock-wait refusal: exit 9, `E_BUSY`, `ok: false`. Such a
    /// process changed nothing and a caller may simply run it again.
    pub fn is_busy(&self) -> bool {
        self.code == 9 && self.err_code() == "E_BUSY" && self.env["ok"] == json!(false)
    }
}

/// The mock's simulation controls (ADR-003 K28, §6.8). A child never
/// inherits them from the test process (or from whoever ran
/// `cargo xtask accept`): a test that wants one passes it to that one child
/// ([`nas_env`], `nas_io`, [`spawn_mcp_env`], `pty::run_nas`).
pub const MOCK_ENV: [&str; 2] = ["NASONE_MOCK_JOB_SECS", "NASONE_MOCK_FAULT"];

/// Removes [`MOCK_ENV`] from `c`.
pub fn without_mock_env(c: &mut Command) -> &mut Command {
    for k in MOCK_ENV {
        c.env_remove(k);
    }
    c
}

fn command(state: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(nas_exe());
    c.arg("--state-dir")
        .arg(state)
        .args(args)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_STATE_DIR");
    without_mock_env(&mut c)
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

/// [`nas_spawn`] with `env` set for this child only.
pub fn nas_spawn_env(state: &Path, args: &[&str], env: &[(&str, &str)]) -> Child {
    command(state, args)
        .envs(env.iter().copied())
        .spawn()
        .expect("spawn nas")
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

/// Env vars `cargo xtask accept` uses to hand the built binaries to the
/// acceptance tests (ADR-002 §9).
pub const ENV_NAS: &str = "NASONE_ACC_NAS";
pub const ENV_NAS_MCP: &str = "NASONE_ACC_NAS_MCP";

fn env_exe(var: &str) -> Option<PathBuf> {
    let v = std::env::var_os(var)?;
    let p = PathBuf::from(v);
    assert!(
        p.is_file(),
        "{var} names {} which is not a file; run `cargo xtask accept`",
        p.display()
    );
    Some(p)
}

/// The `nas` under test: `NASONE_ACC_NAS` when `cargo xtask accept` set it,
/// else the binary cargo built for this test target.
pub fn nas_exe() -> &'static Path {
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| env_exe(ENV_NAS).unwrap_or_else(|| PathBuf::from(NAS)))
}

/// The `nas-mcp` under test. It belongs to another package, so a lone
/// `cargo test -p nasone-cli` has no path for it: that FAILS (never a nested
/// build). `cargo xtask accept` sets `NASONE_ACC_NAS_MCP`; under
/// `cargo test --workspace` the sibling binary of `nas` is used.
pub fn mcp_exe() -> &'static Path {
    static EXE: OnceLock<PathBuf> = OnceLock::new();
    EXE.get_or_init(|| {
        let from_env = env_exe(ENV_NAS_MCP);
        assert_eq!(
            from_env.is_some(),
            std::env::var_os(ENV_NAS).is_some(),
            "{ENV_NAS} and {ENV_NAS_MCP} must be set together (use `cargo xtask accept`)"
        );
        if let Some(p) = from_env {
            return p;
        }
        let dir = Path::new(NAS).parent().expect("nas dir");
        let exe = dir.join(format!("nas-mcp{}", std::env::consts::EXE_SUFFIX));
        assert!(
            exe.is_file(),
            "no path to nas-mcp: {} does not exist and {ENV_NAS_MCP} is unset;              run `cargo xtask accept` (or `cargo test --workspace`)",
            exe.display()
        );
        exe
    })
}

/// `nas` with variables set for this child only (`NASONE_MOCK_FAULT`,
/// `NASONE_MOCK_JOB_SECS`).
pub fn nas_env(state: &Path, args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut c = command(state, args);
    c.envs(env.iter().copied());
    collect(c.output().expect("spawn nas"))
}

/// `nas-mcp` with variables set for this child only (fault injection).
pub fn spawn_mcp_env(state: &Path, extra: &[&str], env: &[(&str, &str)]) -> McpProc {
    let dir = state.to_str().expect("utf-8 temp path");
    let mut args = vec!["--profile", "default", "--state-dir", dir];
    args.extend_from_slice(extra);
    let mut p = McpProc::spawn_env(mcp_exe().to_str().expect("utf-8 exe"), &args, env);
    p.initialize();
    p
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
