//! MCP stdio protocol harness, ported from the L-00 spike
//! (`spikes/rmcp-spike/tests/common/mod.rs`) for the real `nas-mcp` binary
//! (ADR-001 gate G5).
//!
//! It speaks raw newline-delimited JSON-RPC over std::process pipes (no rmcp client)
//! and enforces: every stdout line is single-line, valid UTF-8, valid JSON.
//! `serde_json` is reached through `rmcp`'s re-export: the crate has no direct
//! `serde_json` dependency.
#![allow(dead_code)]

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use rmcp::serde_json::{self, Value, json};

pub struct McpProc {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Vec<u8>>,
    stderr: Receiver<Vec<u8>>,
    /// Every raw stdout line seen so far (for G5 "each line is valid JSON" checks).
    pub seen: Vec<Vec<u8>>,
    next_id: u64,
}

fn pump(r: impl std::io::Read + Send + 'static) -> Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut br = BufReader::new(r);
        loop {
            let mut buf = Vec::new();
            match br.read_until(b'\n', &mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if tx.send(buf).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

impl McpProc {
    pub fn spawn(exe: &str, args: &[&str]) -> Self {
        let mut child = Command::new(exe)
            .args(args)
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

    /// Read next stdout message; validates the line-level G5 rules.
    pub fn recv(&mut self, timeout: Duration) -> Option<Value> {
        let raw = match self.lines.recv_timeout(timeout) {
            Ok(b) => b,
            Err(RecvTimeoutError::Timeout) => return None,
            Err(RecvTimeoutError::Disconnected) => return None,
        };
        self.seen.push(raw.clone());
        Some(check_line(&raw))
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

    /// Close stdin and require the process to exit within 5 s; returns stdout lines
    /// that arrived afterwards have been validated too.
    pub fn close_and_wait_exit(&mut self) -> std::process::ExitStatus {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            while let Ok(raw) = self.lines.try_recv() {
                self.seen.push(raw.clone());
                check_line(&raw);
            }
            if let Some(st) = self.child.try_wait().unwrap() {
                return st;
            }
            if Instant::now() > deadline {
                let _ = self.child.kill();
                panic!("process did not exit within 5s of stdin EOF");
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn stderr_text(&self) -> String {
        let mut s = Vec::new();
        while let Ok(b) = self.stderr.try_recv() {
            s.extend(b);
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
