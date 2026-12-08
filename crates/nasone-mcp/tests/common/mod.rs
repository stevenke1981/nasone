//! MCP stdio protocol harness, ported from the L-00 spike
//! (`spikes/rmcp-spike/tests/common/mod.rs`) for the real `nas-mcp` binary
//! (ADR-001 gate G5).
//!
//! It speaks raw newline-delimited JSON-RPC over std::process pipes (no rmcp client)
//! and enforces: every stdout line is single-line, valid UTF-8, valid JSON.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

pub struct McpProc {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Chunk>,
    stderr: Receiver<Chunk>,
    /// The stdout reader reported end of stream.
    stdout_eof: bool,
    /// Every raw stdout line seen so far (for G5 "each line is valid JSON" checks).
    pub seen: Vec<Vec<u8>>,
    next_id: u64,
}

/// What a reader thread reports. End of stream and an I/O error are different
/// outcomes (G5): only `Eof` proves the child closed the pipe cleanly.
enum Chunk {
    Line(Vec<u8>),
    Eof,
    IoError(String),
}

fn pump(r: impl std::io::Read + Send + 'static) -> Receiver<Chunk> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut br = BufReader::new(r);
        loop {
            let mut buf = Vec::new();
            match br.read_until(b'\n', &mut buf) {
                Ok(0) => {
                    let _ = tx.send(Chunk::Eof);
                    break;
                }
                Ok(_) => {
                    if tx.send(Chunk::Line(buf)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Chunk::IoError(e.to_string()));
                    break;
                }
            }
        }
    });
    rx
}

impl McpProc {
    pub fn spawn(exe: &str, args: &[&str]) -> Self {
        Self::spawn_env(exe, args, &[])
    }

    /// Like [`spawn`](Self::spawn) with extra environment variables for this
    /// child only (e.g. `NASONE_MOCK_FAULT`). The mock's simulation controls
    /// are never inherited from the test process: only `env` sets them.
    pub fn spawn_env(exe: &str, args: &[&str], env: &[(&str, &str)]) -> Self {
        let mut child = Command::new(exe)
            .args(args)
            .env_remove("NASONE_MOCK_JOB_SECS")
            .env_remove("NASONE_MOCK_FAULT")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn mcp server");
        let lines = pump(child.stdout.take().unwrap());
        let stderr = pump(child.stderr.take().unwrap());
        let stdin = child.stdin.take();
        McpProc {
            child,
            stdin,
            lines,
            stderr,
            stdout_eof: false,
            seen: vec![],
            next_id: 1,
        }
    }

    /// Send raw bytes as one line (appends `\n`).
    pub fn send_raw(&mut self, line: &str) {
        let w = self.stdin.as_mut().expect("stdin open");
        w.write_all(line.as_bytes()).unwrap();
        w.write_all(b"\n").unwrap();
        w.flush().unwrap();
    }

    pub fn notify(&mut self, method: &str, params: Value) {
        self.send_raw(&json!({"jsonrpc":"2.0","method":method,"params":params}).to_string());
    }

    /// Read next stdout message; validates the line-level G5 rules. `None` on
    /// timeout or after a clean end of stream; an I/O error on the pipe fails
    /// the test (it is not a clean EOF).
    pub fn recv(&mut self, timeout: Duration) -> Option<Value> {
        if self.stdout_eof {
            return None;
        }
        match self.lines.recv_timeout(timeout) {
            Ok(Chunk::Line(raw)) => {
                self.seen.push(raw.clone());
                Some(check_line(&raw))
            }
            Ok(Chunk::Eof) | Err(RecvTimeoutError::Disconnected) => {
                self.stdout_eof = true;
                None
            }
            Ok(Chunk::IoError(e)) => panic!("stdout read failed with an I/O error: {e}"),
            Err(RecvTimeoutError::Timeout) => None,
        }
    }

    /// Send a request and wait for the response with the same id.
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_raw(
            &json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}).to_string(),
        );
        self.wait_id(json!(id))
    }

    pub fn wait_id(&mut self, id: Value) -> Value {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Some(v) = self.recv(Duration::from_millis(200))
                && v.get("id") == Some(&id)
            {
                return v;
            }
            assert!(
                !self.stdout_eof,
                "stdout closed before the response to id {id}"
            );
        }
        panic!("timeout waiting for response id {id}");
    }

    pub fn initialize(&mut self) -> Value {
        let r = self.request(
            "initialize",
            json!({"protocolVersion":"2025-06-18","capabilities":{},
                   "clientInfo":{"name":"nas-acceptance","version":"0"}}),
        );
        self.notify("notifications/initialized", json!({}));
        r
    }

    pub fn call_tool(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name":name,"arguments":args}))
    }

    /// Closes stdin and, within ONE 5 s deadline, reads stdout until EOF
    /// (validating every line, including the last: it must end with LF, so a
    /// truncated final line fails) and waits for the process to exit. Fails on
    /// a stdout I/O error, on no EOF, or on no exit before the deadline.
    pub fn close_and_wait_exit(&mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        while !self.stdout_eof {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.lines.recv_timeout(left) {
                Ok(Chunk::Line(raw)) => {
                    self.seen.push(raw.clone());
                    check_line(&raw);
                }
                Ok(Chunk::Eof) | Err(RecvTimeoutError::Disconnected) => self.stdout_eof = true,
                Ok(Chunk::IoError(e)) => panic!("stdout read failed with an I/O error: {e}"),
                Err(RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    panic!("stdout did not reach EOF within 5s of stdin EOF");
                }
            }
        }
        if let Some(last) = self.seen.last() {
            assert_eq!(last.last(), Some(&b'\n'), "last stdout line lacks LF");
        }
        loop {
            if let Some(st) = self.child.try_wait().unwrap() {
                return st;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("process did not exit within 5s of stdin EOF");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn stderr_text(&self) -> String {
        let mut s = Vec::new();
        while let Ok(c) = self.stderr.try_recv() {
            if let Chunk::Line(b) = c {
                s.extend(b);
            }
        }
        String::from_utf8_lossy(&s).into_owned()
    }
}

impl Drop for McpProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

/// G5 line rule: UTF-8, exactly one trailing `\n`, no embedded newline, valid JSON object.
pub fn check_line(raw: &[u8]) -> Value {
    let s = std::str::from_utf8(raw).expect("stdout line is not UTF-8");
    let body = s.strip_suffix('\n').expect("line lacks trailing newline");
    assert!(
        !body.contains('\n') && !body.contains('\r'),
        "multi-line message: {body:?}"
    );
    let v: Value =
        serde_json::from_str(body).unwrap_or_else(|e| panic!("invalid JSON {body:?}: {e}"));
    assert!(v.is_object(), "not a JSON object: {body}");
    v
}

/// Input fields marked `x-nasone-secret` in the registry (ADR-002 §8).
pub const SECRET_FIELDS: &[&str] = &["password"];

/// ADR-002 §8: tools/list names no secret capability, carries no secret
/// marker and no secret input property at any depth. Prose that merely uses
/// the word "password" is allowed.
pub fn assert_no_secret_surface(tools: &[Value]) {
    fn walk(v: &Value, at: &str) {
        match v {
            Value::Object(m) => {
                for (k, child) in m {
                    assert!(k != "x-nasone-secret", "secret marker at {at}/{k}");
                    assert!(
                        !SECRET_FIELDS.contains(&k.as_str()),
                        "secret field `{k}` at {at}"
                    );
                    walk(child, &format!("{at}/{k}"));
                }
            }
            Value::Array(a) => a.iter().for_each(|c| walk(c, at)),
            _ => {}
        }
    }
    for t in tools {
        let name = t["name"].as_str().expect("name");
        assert!(!name.contains("user_password_set"), "secret tool {name}");
        assert!(!name.contains("password_set"), "secret-looking tool {name}");
        walk(t, name);
    }
    let text = serde_json::to_string(tools).expect("json");
    for needle in ["user.password.set", "user_password_set", "x-nasone-secret"] {
        assert!(!text.contains(needle), "tools/list mentions {needle}");
    }
}

/// Risk rule for the projection (ADR-002 §3/§4): read-only tools take neither
/// `dry_run` nor `confirm_token`; write tools take `dry_run` only; destructive
/// and admin tools (both `destructiveHint`) take `dry_run` and `confirm_token`.
pub fn assert_risk_projection(tools: &[Value], allow_high_risk: bool) {
    for t in tools {
        let props = &t["inputSchema"]["properties"];
        let read_only = t["annotations"]["readOnlyHint"] == json!(true);
        let high = t["annotations"]["destructiveHint"] == json!(true);
        assert_eq!(props.get("dry_run").is_some(), !read_only, "{t}");
        assert_eq!(props.get("confirm_token").is_some(), high, "{t}");
        assert!(!(read_only && high), "{t}");
        assert!(allow_high_risk || !high, "high-risk tool listed: {t}");
    }
}

// ---------------------------------------------------------------------------
// Staged tools/list (ADR-003 section 8)
// ---------------------------------------------------------------------------

/// The tools `nas-mcp` listed at M3-1 (the M3-2 five are in [`M32_NEW`]) with the lowest `--max-risk` that lists
/// it (0 read, 1 write, 2 destructive, 3 admin): the batch-2 base (11 / 15 /
/// 17 / 21) plus the twelve M3-1 capabilities. ADR-003 §8 lists the tool
/// counts as an allowed difference of the G and H gates.
pub const M31_TOOLS: &[(&str, u8)] = &[
    ("nas_audit_verify", 0),
    ("nas_doctor_run", 0),
    ("nas_group_get", 0),
    ("nas_group_list", 0),
    ("nas_job_get", 0),
    ("nas_job_list", 0),
    ("nas_share_get", 0),
    ("nas_share_list", 0),
    ("nas_share_permission_effective", 0),
    ("nas_share_permission_get", 0),
    ("nas_storage_disk_get", 0),
    ("nas_storage_disk_list", 0),
    ("nas_storage_pool_get", 0),
    ("nas_storage_pool_list", 0),
    ("nas_storage_smart_get", 0),
    ("nas_storage_volume_get", 0),
    ("nas_storage_volume_list", 0),
    ("nas_system_info", 0),
    ("nas_user_get", 0),
    ("nas_user_list", 0),
    ("nas_group_create", 1),
    ("nas_job_cancel", 1),
    ("nas_job_settle", 1),
    ("nas_share_create", 1),
    ("nas_share_update", 1),
    ("nas_storage_smart_test", 1),
    ("nas_user_create", 1),
    ("nas_share_delete", 2),
    ("nas_user_delete", 2),
    ("nas_group_delete", 3),
    ("nas_group_member_add", 3),
    ("nas_group_member_remove", 3),
    ("nas_share_permission_set", 3),
];

/// The five M3-2 capabilities with the lowest `--max-risk` that lists them
/// (ADR-003 section 3, phase column M3-2): `storage.volume.create` is a
/// write, the other four are destructive.
pub const M32_NEW: &[(&str, u8)] = &[
    ("nas_storage_volume_create", 1),
    ("nas_storage_pool_create", 2),
    ("nas_storage_pool_delete", 2),
    ("nas_storage_pool_repair", 2),
    ("nas_storage_volume_delete", 2),
];

/// The names of the five M3-2 capabilities (K34).
pub const M32_TOOLS: &[&str] = &[
    "nas_storage_volume_create",
    "nas_storage_pool_create",
    "nas_storage_pool_delete",
    "nas_storage_pool_repair",
    "nas_storage_volume_delete",
];

/// ADR-003 section 8 M3-2 counts per `--max-risk` read / write / destructive
/// / admin.
pub const M32_COUNTS: [usize; 4] = [20, 28, 34, 38];

/// The sorted tool names of M3-2 (M3-1 plus the five) at `--max-risk
/// <max_risk>`.
pub fn m32_tools(max_risk: &str) -> Vec<&'static str> {
    let rank = match max_risk {
        "read" => 0,
        "write" => 1,
        "destructive" => 2,
        "admin" => 3,
        other => panic!("unknown max-risk {other}"),
    };
    let mut names: Vec<&str> = M31_TOOLS
        .iter()
        .chain(M32_NEW)
        .filter(|(_, r)| *r <= rank)
        .map(|(n, _)| *n)
        .collect();
    names.sort_unstable();
    assert_eq!(names.len(), M32_COUNTS[rank as usize], "{max_risk}");
    names
}

/// Asserts `names` is exactly the M3-2 list at `max_risk`: the M3-1 tools
/// plus every M3-2 tool the risk level lists, and no M3-2 tool above it.
pub fn assert_m32_tools<S: AsRef<str>>(names: &[S], max_risk: &str) {
    let mut got: Vec<&str> = names.iter().map(AsRef::as_ref).collect();
    got.sort_unstable();
    assert_eq!(got, m32_tools(max_risk), "--max-risk {max_risk}");
}
