//! Helpers for the M2-2 gates (ADR-002 section 10: H6 rerun, H16, H19,
//! H21-H24): users, groups and share permissions through the real `nas` /
//! `nas-mcp`, and the whole plan -> human approval -> redeem path for ANY
//! high-risk capability (the M2-1 helpers in [`super::high`] only know
//! `share.delete`).
//!
//! No helper here retries a child: every step in these tests runs one process
//! at a time on its own root, so a lock wait cannot happen. (Where a test
//! does overlap a child with a live `nas-mcp` call it waits for an observable
//! signal first. The only retryable result, exit 9 / `E_BUSY` / `ok:false`,
//! would fail the test as it is, never be masked.)
#![allow(dead_code)]

use std::path::Path;

use serde_json::{Value, json};

use super::high::*;
use super::{McpProc, Root, Run, envelope, nas};

/// A secret that must never show up anywhere but in the process that is
/// handed it.
pub const MARKER: &str = "MARKER-pw-9f3a7c41-NEVER-LOG";

// ---------------------------------------------------------------------------
// A CLI request, as a value
// ---------------------------------------------------------------------------

/// One CLI request (`nas --state-dir <state> <args>`), optionally with bytes
/// on stdin. `flow` / `run` perform issue -> approve -> redeem.
#[derive(Clone)]
pub struct Cmd {
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
}

pub fn cmd(args: &[&str]) -> Cmd {
    Cmd {
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        stdin: None,
    }
}

impl Cmd {
    #[must_use]
    pub fn stdin(mut self, bytes: &[u8]) -> Self {
        self.stdin = Some(bytes.to_vec());
        self
    }

    fn with(&self, extra: &[&str]) -> Vec<String> {
        let mut a = self.args.clone();
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        a
    }

    fn exec(&self, state: &Path, extra: &[&str]) -> Run {
        let a = self.with(extra);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        nas_io(state, &a, &[], self.stdin.as_deref())
    }

    /// Plain run (read / write capabilities, or a refused high-risk try).
    pub fn go(&self, state: &Path) -> Run {
        self.exec(state, &[])
    }

    /// Plain run that must succeed.
    pub fn ok(&self, state: &Path) -> Run {
        let r = self.go(state);
        assert_eq!(r.code, 0, "{:?}: {}", self.args, r.env);
        r
    }

    pub fn dry(&self, state: &Path) -> Run {
        self.exec(state, &["--dry-run"])
    }

    /// Dry-run that must succeed: the token.
    pub fn issue(&self, state: &Path) -> String {
        let r = self.dry(state);
        assert_eq!(r.code, 0, "dry-run of {:?}: {}", self.args, r.env);
        assert_eq!(r.env["dry_run"], json!(true), "{}", r.env);
        r.token()
    }

    pub fn redeem(&self, state: &Path, tok: &str) -> Run {
        self.exec(state, &["--confirm-token", tok])
    }

    /// Issue and approve (the human step, by the test approver).
    pub fn ready(&self, state: &Path) -> String {
        let t = self.issue(state);
        approve_ok(state, &t);
        t
    }

    /// Issue, approve, redeem; returns the redeem run.
    pub fn flow(&self, state: &Path) -> Run {
        let t = self.ready(state);
        self.redeem(state, &t)
    }

    /// `flow` that must succeed.
    pub fn flow_ok(&self, state: &Path) -> Run {
        let r = self.flow(state);
        assert_eq!(r.code, 0, "{:?}: {}", self.args, r.env);
        r
    }
}

// ---------------------------------------------------------------------------
// Fixtures: users, groups, shares, permissions
// ---------------------------------------------------------------------------

pub fn user_create(state: &Path, name: &str) -> Value {
    cmd(&["user", "create", name]).ok(state).env["data"].clone()
}

pub fn group_create(state: &Path, name: &str) -> Value {
    cmd(&["group", "create", name]).ok(state).env["data"].clone()
}

pub fn share_create(state: &Path, name: &str) {
    cmd(&["share", "create", name, "--volume", "volume1"]).ok(state);
}

/// `nas share permission set <share> --principal-kind <kind> --principal <p>
/// --access <access>`.
pub fn perm(share: &str, kind: &str, principal: &str, access: &str) -> Cmd {
    cmd(&[
        "share",
        "permission",
        "set",
        share,
        "--principal-kind",
        kind,
        "--principal",
        principal,
        "--access",
        access,
    ])
}

pub fn perm_set(state: &Path, share: &str, kind: &str, principal: &str, access: &str) -> Run {
    perm(share, kind, principal, access).flow_ok(state)
}

/// `nas share permission effective <share> --user <user>`: its `data`.
pub fn effective(state: &Path, share: &str, user: &str) -> Value {
    let r = nas(
        state,
        &["share", "permission", "effective", share, "--user", user],
    );
    assert_eq!(r.code, 0, "effective {share}/{user}: {}", r.env);
    r.env["data"].clone()
}

/// `nas share permission get <share>`: `[(kind, principal, access)]`.
pub fn entries(state: &Path, share: &str) -> Vec<(String, String, String)> {
    let r = nas(state, &["share", "permission", "get", share]);
    assert_eq!(r.code, 0, "permission get {share}: {}", r.env);
    r.env["data"]["permissions"]
        .as_array()
        .expect("permissions")
        .iter()
        .map(|e| {
            (
                e["principal_kind"].as_str().expect("kind").to_owned(),
                e["principal"].as_str().expect("principal").to_owned(),
                e["access"].as_str().expect("access").to_owned(),
            )
        })
        .collect()
}

pub fn get_data(state: &Path, args: &[&str]) -> Value {
    let r = nas(state, args);
    assert_eq!(r.code, 0, "{args:?}: {}", r.env);
    r.env["data"].clone()
}

pub fn group_members(state: &Path, group: &str) -> Vec<u64> {
    let d = get_data(state, &["group", "get", group]);
    d["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|m| m.as_u64().expect("member uid"))
        .collect()
}

pub fn member_add(group: &str, user: &str) -> Value {
    json!({"group": group, "user": user})
}

impl Root {
    /// An admin-capable v2 root with users `alice` and `bob`, groups `staff`
    /// and `blocked`, and share `media` (all created by write-level
    /// capabilities: no approval needed).
    pub fn people(tag: &str) -> Root {
        let r = Root::current(tag, &[]);
        let s = r.state();
        user_create(&s, "alice");
        user_create(&s, "bob");
        group_create(&s, "staff");
        group_create(&s, "blocked");
        share_create(&s, "media");
        r
    }

    /// `nas-mcp --max-risk admin` for this root.
    pub fn mcp_admin(&self) -> McpProc {
        self.mcp(&["--max-risk", "admin"])
    }
}

// ---------------------------------------------------------------------------
// MCP: plan -> approve -> redeem for any capability
// ---------------------------------------------------------------------------

pub fn mcp_dry(p: &mut McpProc, tool: &str, args: &Value) -> Value {
    let mut a = args.clone();
    a["dry_run"] = json!(true);
    envelope(&p.call_tool(tool, a))
}

pub fn mcp_token(p: &mut McpProc, tool: &str, args: &Value) -> String {
    let e = mcp_dry(p, tool, args);
    assert_eq!(e["ok"], json!(true), "dry-run of {tool}: {e}");
    token_of(&e)
}

pub fn mcp_redeem_with(p: &mut McpProc, tool: &str, args: &Value, tok: &str) -> Value {
    let mut a = args.clone();
    a["confirm_token"] = json!(tok);
    envelope(&p.call_tool(tool, a))
}

/// Issue over MCP, approve with the test approver, redeem over MCP.
pub fn mcp_flow(p: &mut McpProc, state: &Path, tool: &str, args: &Value) -> Value {
    let t = mcp_token(p, tool, args);
    approve_ok(state, &t);
    mcp_redeem_with(p, tool, args, &t)
}

pub fn mcp_flow_ok(p: &mut McpProc, state: &Path, tool: &str, args: &Value) -> Value {
    let e = mcp_flow(p, state, tool, args);
    assert_eq!(e["ok"], json!(true), "{tool} {args}: {e}");
    e
}

// ---------------------------------------------------------------------------
// Searching bytes for a secret
// ---------------------------------------------------------------------------

/// The spellings of `secret` a leak could take: plain, hex (lower / upper),
/// standard and URL-safe base64 at the three alignments.
pub fn spellings(secret: &str) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![secret.as_bytes().to_vec()];
    let hex: String = secret.bytes().map(|b| format!("{b:02x}")).collect();
    out.push(hex.to_uppercase().into_bytes());
    out.push(hex.into_bytes());
    let enc = |bytes: &[u8], alphabet: &[u8; 64]| -> Vec<u8> {
        let mut o = Vec::new();
        for c in bytes.chunks(3) {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for i in 0..=c.len() {
                o.push(alphabet[((n >> (18 - 6 * i)) & 63) as usize]);
            }
        }
        o
    };
    const STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    // A base64 text of the secret inside a longer message starts at one of
    // three alignments: shift the secret by 0, 1 or 2 bytes and keep the
    // characters whose six bits all come from the secret.
    for shift in 0..3usize {
        let mut padded = vec![b'x'; shift];
        padded.extend_from_slice(secret.as_bytes());
        for alphabet in [STD, URL] {
            let e = enc(&padded, alphabet);
            let first = (8 * shift).div_ceil(6);
            let last = (8 * (shift + secret.len())) / 6;
            if last > first {
                out.push(e[first..last].to_vec());
            }
        }
    }
    out
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Asserts none of `secret`'s spellings occur in `bytes`.
pub fn assert_no_secret(bytes: &[u8], secret: &str, what: &str) {
    for s in spellings(secret) {
        assert!(
            !contains(bytes, &s),
            "{what} contains the secret ({:?})",
            String::from_utf8_lossy(&s)
        );
    }
}

/// Asserts the output and the error output of `r` carry no secret.
pub fn assert_run_clean(r: &Run, secret: &str, what: &str) {
    assert_no_secret(r.stdout.as_bytes(), secret, &format!("{what}: stdout"));
    assert_no_secret(r.stderr.as_bytes(), secret, &format!("{what}: stderr"));
}

/// Asserts no file of the state dir (state, audit, key, lock, config) carries
/// the secret. (The test's own secret files live beside it, not inside.)
pub fn assert_root_clean(root: &Root, secret: &str, what: &str) {
    fn walk(dir: &Path, secret: &str, what: &str) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, secret, what);
            } else if let Ok(b) = std::fs::read(&p) {
                assert_no_secret(&b, secret, &format!("{what}: {}", p.display()));
            }
        }
    }
    walk(&root.state(), secret, what);
}
