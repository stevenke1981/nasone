//! Helpers for the M2-1 gates H1-H24 (ADR-002 section 10): a v2 profile,
//! plan tokens through the real CLI and MCP, the test approver as a real
//! process, byte-exact file comparison and the audit chain read-out.
//!
//! The gates run on the profile `nas init` creates today. Since ADR-003 that
//! is schema 3: the batch-2 contracts the gates check (tokens, approvals,
//! the audit chain, secrets) are unchanged on v3, and ADR-003 §8 lists
//! `schema_version = 3` as an allowed difference. Behaviour that is specific
//! to an unmigrated v2 profile is tested on a real v2 state instead
//! (`h_compat`, `l202_e2e`, and the batch-2 writer under `cargo xtask accept`).
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use nasone_core::token::{self, TokenKey};
use serde_json::{Value, json};

use super::{McpProc, Root, Run, envelope, nas, nas_exe};

/// The state schema `nas init` creates and every write needs (ADR-003 K27).
pub const CURRENT_SCHEMA: u64 = 3;

/// `config.toml` that lets the default profile run admin capabilities.
pub const ADMIN: &str = "[profiles.default]\nmax_risk = \"admin\"\n";

/// `NASONE_ACC_APPROVER`: the `approve_for_test` example, built and handed
/// over by `cargo xtask accept`.
pub const ENV_APPROVER: &str = "NASONE_ACC_APPROVER";

// ---------------------------------------------------------------------------
// Bytes of the profile
// ---------------------------------------------------------------------------

/// The two files every "bytes unchanged" claim is about.
#[derive(Clone, PartialEq, Eq)]
pub struct Files {
    pub state: Vec<u8>,
    /// `None` when `audit.jsonl` does not exist.
    pub audit: Option<Vec<u8>>,
}

impl std::fmt::Debug for Files {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Files {{ state: {} bytes, audit: {:?} bytes }}",
            self.state.len(),
            self.audit.as_ref().map(Vec::len)
        )
    }
}

impl Files {
    /// The audit bytes (empty when the file is absent).
    pub fn audit_bytes(&self) -> &[u8] {
        self.audit.as_deref().unwrap_or_default()
    }

    /// The bytes appended to `before`'s audit file; panics unless `self`
    /// extends it byte for byte.
    pub fn appended_since(&self, before: &Files) -> Vec<u8> {
        let (a, b) = (before.audit_bytes(), self.audit_bytes());
        assert!(
            b.starts_with(a),
            "audit.jsonl does not extend its earlier bytes ({} -> {})",
            a.len(),
            b.len()
        );
        b[a.len()..].to_vec()
    }
}

/// Whole lines (LF-terminated) of `bytes`, each as JSON.
pub fn json_lines(bytes: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(bytes)
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("audit line {l:?}: {e}")))
        .collect()
}

impl Root {
    /// Writes `<state>/config.toml` (creating the state dir).
    pub fn config(&self, text: &str) {
        std::fs::create_dir_all(self.state()).expect("mkdir state");
        std::fs::write(self.state().join("config.toml"), text).expect("write config");
    }

    pub fn files(&self) -> Files {
        Files {
            state: std::fs::read(self.state_json()).expect("state.json"),
            audit: std::fs::read(self.audit()).ok(),
        }
    }

    pub fn state_doc(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.state_json()).expect("state.json"))
            .expect("state.json is JSON")
    }

    pub fn schema(&self) -> u64 {
        self.state_doc()["schema_version"].as_u64().expect("schema")
    }

    pub fn revision(&self) -> u64 {
        self.state_doc()["revision"].as_u64().expect("revision")
    }

    pub fn key_path(&self) -> PathBuf {
        self.profile_dir().join("token.key")
    }

    /// The profile's key, read from `token.key` (8 bytes LE generation, then
    /// 32 secret bytes).
    pub fn key(&self) -> TokenKey {
        key_from_file(&self.key_path())
    }

    /// `kind` of every audit line ("" for a first-batch line).
    pub fn kinds(&self) -> Vec<String> {
        self.audit_lines()
            .iter()
            .map(|l| l["kind"].as_str().unwrap_or("").to_owned())
            .collect()
    }

    /// An initialised, admin-capable root of the current schema
    /// ([`CURRENT_SCHEMA`], what `nas init` creates) holding `shares` on
    /// `volume1`.
    pub fn current(tag: &str, shares: &[&str]) -> Self {
        let r = Root::new(tag);
        r.config(ADMIN);
        r.init();
        assert_eq!(r.schema(), CURRENT_SCHEMA, "`nas init` creates v3");
        for s in shares {
            let c = nas(
                &r.state(),
                &["share", "create", s, "--volume", "volume1", "--json"],
            );
            assert_eq!(
                c.code, 0,
                "creating share `{s}` on the v2 profile: {}",
                c.env
            );
        }
        r
    }

    /// A profile copied from a batch-1 fixture directory
    /// (`tests/golden/b1/v1/<name>`), exactly as batch 1 left it.
    pub fn from_fixture(tag: &str, name: &str) -> Self {
        let r = Root::new(tag);
        let src = fixture_dir(name);
        std::fs::create_dir_all(r.profile_dir()).expect("mkdir profile");
        for f in ["state.json", "audit.jsonl"] {
            let p = src.join(f);
            if p.is_file() {
                std::fs::copy(&p, r.profile_dir().join(f)).expect("copy fixture");
            }
        }
        // `nas init` of batch 1 also left the (empty) lock file.
        std::fs::write(r.profile_dir().join("state.lock"), b"").expect("lock file");
        r
    }

    /// Existing share names, via `nas share list`.
    pub fn share_names(&self) -> Vec<String> {
        let l = nas(&self.state(), &["share", "list"]);
        assert_eq!(l.code, 0, "{}", l.env);
        super::shares_of(&l.env)
    }
}

pub fn fixture_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
        .join("b1")
        .join("v1")
        .join(name)
}

pub fn key_from_file(path: &Path) -> TokenKey {
    let b = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    assert_eq!(b.len(), 40, "token.key is 8 + 32 bytes");
    let generation = u64::from_le_bytes(b[..8].try_into().expect("8 bytes"));
    let secret: [u8; 32] = b[8..].try_into().expect("32 bytes");
    TokenKey::new(generation, secret)
}

// ---------------------------------------------------------------------------
// Envelope readers
// ---------------------------------------------------------------------------

impl Run {
    pub fn reason(&self) -> &str {
        reason_of(&self.env)
    }

    pub fn token(&self) -> String {
        token_of(&self.env)
    }

    /// Asserts `code`, `reason` and the exit code of the error class.
    pub fn assert_refused(&self, code: &str, reason: &str) {
        assert_refused(&self.env, code, reason);
        assert!(self.code != 0, "exit code of a refusal: {}", self.env);
    }
}

pub fn reason_of(env: &Value) -> &str {
    env["error"]["details"]["reason"].as_str().unwrap_or("")
}

pub fn token_of(env: &Value) -> String {
    env["plan"]["confirmation"]["token"]
        .as_str()
        .unwrap_or_else(|| panic!("no plan.confirmation.token: {env}"))
        .to_owned()
}

pub fn assert_refused(env: &Value, code: &str, reason: &str) {
    assert_eq!(env["ok"], json!(false), "{env}");
    assert_eq!(env["error"]["code"], json!(code), "{env}");
    assert_eq!(reason_of(env), reason, "{env}");
    assert_eq!(env["data"], Value::Null, "{env}");
}

pub fn warning_codes(env: &Value) -> Vec<String> {
    env["warnings"]
        .as_array()
        .map(|w| {
            w.iter()
                .map(|x| x["code"].as_str().unwrap_or("").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// The message of warning `code` (it starts with the reason), if present.
pub fn warning_message(env: &Value, code: &str) -> Option<String> {
    env["warnings"].as_array()?.iter().find_map(|x| {
        (x["code"] == json!(code)).then(|| x["message"].as_str().unwrap_or("").to_owned())
    })
}

/// The payload of a token, decoded WITHOUT verifying (tests only).
pub fn payload_of(tok: &str) -> Value {
    let body = tok.split('.').nth(1).expect("token body");
    let bytes = token::b64url_decode(body).expect("base64url body");
    serde_json::from_slice(&bytes).expect("payload JSON")
}

// ---------------------------------------------------------------------------
// CLI: tokens, redemption, stdin, environment
// ---------------------------------------------------------------------------

/// `nas --state-dir <state> <args>` with extra environment and stdin bytes.
pub fn nas_io(state: &Path, args: &[&str], env: &[(&str, &str)], stdin: Option<&[u8]>) -> Run {
    use std::io::Write;
    let mut c = Command::new(nas_exe());
    c.arg("--state-dir")
        .arg(state)
        .args(args)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_STATE_DIR")
        .env_remove("NASONE_YES");
    super::without_mock_env(&mut c)
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn().expect("spawn nas");
    let mut pipe = child.stdin.take().expect("stdin pipe");
    if let Some(b) = stdin {
        // The child may exit without reading.
        let _ = pipe.write_all(b);
    }
    drop(pipe);
    run_of(child.wait_with_output().expect("wait nas"))
}

pub fn run_of(out: std::process::Output) -> Run {
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    assert_eq!(stdout.lines().count(), 1, "one envelope: {stdout:?}");
    Run {
        code: out.status.code().expect("exit code"),
        env: serde_json::from_str(&stdout).expect("stdout is a JSON envelope"),
        stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// `nas share delete <name> --dry-run`: the plan with its token.
pub fn delete_dry_run(state: &Path, name: &str) -> Run {
    nas(state, &["share", "delete", name, "--dry-run"])
}

/// Dry-run succeeds and returns the token.
pub fn issue(state: &Path, name: &str) -> String {
    let r = delete_dry_run(state, name);
    assert_eq!(r.code, 0, "dry-run of share delete {name}: {}", r.env);
    assert_eq!(r.env["dry_run"], json!(true), "{}", r.env);
    r.token()
}

/// `nas share delete <name> --confirm-token <token>`.
pub fn redeem(state: &Path, name: &str, tok: &str) -> Run {
    nas(state, &["share", "delete", name, "--confirm-token", tok])
}

pub fn redeem_spawn(state: &Path, name: &str, tok: &str) -> Child {
    super::nas_spawn(state, &["share", "delete", name, "--confirm-token", tok])
}

// ---------------------------------------------------------------------------
// The test approver, as a process
// ---------------------------------------------------------------------------

/// What the approver process printed.
pub struct Approved {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    /// The `nas approve` envelope (`Null` when stdout was not JSON).
    pub env: Value,
}

/// The `approve_for_test` example: `NASONE_ACC_APPROVER` or, next to `nas`,
/// `examples/approve_for_test`.
pub fn approver_exe() -> PathBuf {
    if let Some(p) = std::env::var_os(ENV_APPROVER) {
        let p = PathBuf::from(p);
        assert!(
            p.is_file(),
            "{ENV_APPROVER} names {} (not a file)",
            p.display()
        );
        return p;
    }
    let dir = nas_exe().parent().expect("nas dir").to_path_buf();
    let exe = dir
        .join("examples")
        .join(format!("approve_for_test{}", std::env::consts::EXE_SUFFIX));
    assert!(
        exe.is_file(),
        "no approver: {} does not exist and {ENV_APPROVER} is unset; run `cargo xtask accept` \
         (or `cargo test --workspace`, which builds examples)",
        exe.display()
    );
    exe
}

pub fn approver_command(state: &Path, profile: Option<&str>, tok: &str) -> Command {
    let mut c = Command::new(approver_exe());
    c.arg("--state-dir").arg(state);
    if let Some(p) = profile {
        c.args(["--profile", p]);
    }
    c.arg(tok)
        .env("NASONE_TEST_ROOT", state)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_STATE_DIR")
        .env_remove("NASONE_YES")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

pub fn approved_of(out: std::process::Output) -> Approved {
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    Approved {
        code: out.status.code().expect("approver exit code"),
        env: stdout
            .lines()
            .next()
            .and_then(|l| serde_json::from_str(l).ok())
            .unwrap_or(Value::Null),
        stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Runs the test approver on `tok` (the human step of H1).
pub fn approve(state: &Path, tok: &str) -> Approved {
    approved_of(
        approver_command(state, None, tok)
            .output()
            .expect("spawn approver"),
    )
}

pub fn approve_spawn(state: &Path, tok: &str) -> Child {
    approver_command(state, None, tok)
        .spawn()
        .expect("spawn approver")
}

/// Approves and asserts success.
pub fn approve_ok(state: &Path, tok: &str) {
    let a = approve(state, tok);
    assert_eq!(a.code, 0, "approver: {} {} {}", a.stdout, a.stderr, a.env);
}

/// Issue, approve: the token is ready for a third process to redeem.
pub fn ready_token(state: &Path, name: &str) -> String {
    let t = issue(state, name);
    approve_ok(state, &t);
    t
}

// ---------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------

/// `nas-mcp` for high-risk work: `--max-risk destructive`.
pub fn mcp_destructive(root: &Root) -> McpProc {
    root.mcp(&["--max-risk", "destructive"])
}

pub fn mcp_dry_run(p: &mut McpProc, name: &str) -> Value {
    envelope(&p.call_tool("nas_share_delete", json!({"name": name, "dry_run": true})))
}

pub fn mcp_issue(p: &mut McpProc, name: &str) -> String {
    let e = mcp_dry_run(p, name);
    assert_eq!(e["ok"], json!(true), "{e}");
    token_of(&e)
}

pub fn mcp_redeem(p: &mut McpProc, name: &str, tok: &str) -> Value {
    envelope(&p.call_tool(
        "nas_share_delete",
        json!({"name": name, "confirm_token": tok}),
    ))
}

// ---------------------------------------------------------------------------
// Waiting
// ---------------------------------------------------------------------------

/// Sleeps until the wall clock reaches `unix_ms`.
pub fn sleep_until_unix_ms(unix_ms: u128) {
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis();
        if now >= unix_ms {
            return;
        }
        std::thread::sleep(Duration::from_millis(((unix_ms - now) as u64).min(50)));
    }
}

pub fn now_unix_ms() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_millis()
}

// ---------------------------------------------------------------------------
// Audit chain
// ---------------------------------------------------------------------------

/// `nas audit verify`'s report: `data` when it answers, else the report
/// inside the `E_PRECONDITION` details.
pub fn verify_report(r: &Run) -> Value {
    if r.env["ok"] == json!(true) {
        r.env["data"].clone()
    } else {
        r.env["error"]["details"]["report"].clone()
    }
}

/// Physical audit lines (LF-split, whole file) as raw strings.
pub fn raw_lines(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes
        .split_inclusive(|b| *b == b'\n')
        .map(<[u8]>::to_vec)
        .collect()
}

/// `audit_head.unconfirmed` of the state: the committed bytes the audit
/// file may still be missing.
pub fn unconfirmed(root: &Root) -> Vec<u8> {
    root.state_doc()["audit_head"]["unconfirmed"]
        .as_str()
        .unwrap_or("")
        .as_bytes()
        .to_vec()
}

/// Copies the profile dir of `root` to `<root>/../<tag>` for later restore.
pub fn copy_profile(root: &Root, dest: &Path) {
    std::fs::create_dir_all(dest).expect("mkdir copy");
    for e in std::fs::read_dir(root.profile_dir()).expect("profile dir") {
        let e = e.expect("entry");
        if e.path().is_file() {
            std::fs::copy(e.path(), dest.join(e.file_name())).expect("copy");
        }
    }
}

// ---------------------------------------------------------------------------
// Minting and damaging tokens (H12)
// ---------------------------------------------------------------------------

/// Signs `tok`'s own payload again with `key`.
pub fn resign(tok: &str, key: &TokenKey) -> String {
    let p: token::TokenPayload = serde_json::from_value(payload_of(tok)).expect("payload");
    token::issue(key, &p).expect("issue")
}

/// A well-formed token for `cap` on `{"name": name}` signed with `key`
/// (so it verifies exactly when `key` is the profile's key).
pub fn forged(key: &TokenKey, cap: &str, name: &str) -> String {
    let now = now_unix_ms() as u64 / 1000;
    let input = json!({ "name": name });
    let p: token::TokenPayload = serde_json::from_value(json!({
        "kg": key.generation(),
        "nonce": "00112233445566778899aabbccddeeff",
        "cap": cap,
        "input_mac": token::input_mac(key, &input).expect("input mac"),
        "caller": {
            "via": "cli",
            "os_user": std::env::var("USERNAME").or_else(|_| std::env::var("USER")).unwrap_or_default(),
        },
        "profile": "default",
        "policy": "0".repeat(64),
        "fp": "0".repeat(64),
        "iat": now,
        "exp": now + 600,
        "summary": {
            "affected": [{"kind": "share", "id": name}],
            "removes": [],
            "data_loss": "certain",
        },
    }))
    .expect("payload");
    token::issue(key, &p).expect("issue")
}

/// `tok` with the character at `at` (counted from the start) replaced by a
/// different base64url character.
pub fn flip_char(tok: &str, at: usize) -> String {
    let mut chars: Vec<char> = tok.chars().collect();
    chars[at] = if chars[at] == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

/// A key of the same generation as `key` with a different secret.
pub fn other_key(key: &TokenKey) -> TokenKey {
    let mut secret = *key.secret();
    secret[0] ^= 0xff;
    TokenKey::new(key.generation(), secret)
}

// ---------------------------------------------------------------------------
// Refusal lines
// ---------------------------------------------------------------------------

/// Asserts `after` is `before` plus exactly one `refusal` line for `cap`
/// with `result.code == code` and `reason`, containing no part of `secret`
/// (the token), and the state file did not change.
pub fn assert_one_refusal(
    before: &Files,
    after: &Files,
    cap: &str,
    code: &str,
    reason: &str,
    secret: &str,
) {
    assert_eq!(before.state, after.state, "state.json bytes changed");
    let added = after.appended_since(before);
    assert!(added.ends_with(b"\n"), "the refusal ends with LF");
    let lines = json_lines(&added);
    assert_eq!(
        lines.len(),
        1,
        "exactly one new audit line: {}",
        String::from_utf8_lossy(&added)
    );
    let l = &lines[0];
    assert_eq!(l["kind"], json!("refusal"), "{l}");
    assert_eq!(l["capability"], json!(cap), "{l}");
    assert_eq!(l["result"]["code"], json!(code), "{l}");
    assert_eq!(l["reason"], json!(reason), "{l}");
    assert_eq!(l["dry_run"], json!(false), "{l}");
    if !secret.is_empty() {
        let text = String::from_utf8_lossy(&added);
        assert!(!text.contains(secret), "the refusal line carries the token");
        let body = secret.split('.').nth(1).unwrap_or(secret);
        assert!(
            !text.contains(body),
            "the refusal line carries the token payload"
        );
    }
}

/// Asserts nothing at all changed under the whole root.
pub fn assert_untouched(root: &Root, before: &[(PathBuf, Option<Vec<u8>>)], what: &str) {
    assert!(
        root.snapshot() == before,
        "{what} changed bytes under the root"
    );
}

// ---------------------------------------------------------------------------
// The batch-1 `nas` (H17's v1 writer)
// ---------------------------------------------------------------------------

/// `NASONE_ACC_B1_NAS`: the `nas` built from batch-1 `main` c653f3e. `cargo
/// xtask accept` builds it into a cache outside the repository, hands it
/// over and deletes the cache afterwards.
pub const ENV_B1_NAS: &str = "NASONE_ACC_B1_NAS";

pub fn b1_nas() -> PathBuf {
    let p = std::env::var_os(ENV_B1_NAS)
        .unwrap_or_else(|| panic!("{ENV_B1_NAS} is not set; run `cargo xtask accept`"));
    let p = PathBuf::from(p);
    assert!(
        p.is_file(),
        "{ENV_B1_NAS} names {} (not a file)",
        p.display()
    );
    p
}

fn b1_command(state: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(b1_nas());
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

/// The batch-1 `nas` to completion.
pub fn b1(state: &Path, args: &[&str]) -> Run {
    run_of(b1_command(state, args).output().expect("spawn batch-1 nas"))
}

pub fn b1_spawn(state: &Path, args: &[&str]) -> Child {
    b1_command(state, args).spawn().expect("spawn batch-1 nas")
}

pub fn wait(child: Child) -> Run {
    run_of(child.wait_with_output().expect("wait"))
}

// ---------------------------------------------------------------------------
// The batch-2 binaries (ADR-003 J12/J13, L3-05)
// ---------------------------------------------------------------------------

/// `NASONE_ACC_B2_NAS`: the `nas` built from batch-2 `main` 2ccfc3f, and
/// `NASONE_ACC_B2_APPROVER`: that commit's `approve_for_test` example. `cargo
/// xtask accept` builds both into a per-run directory outside the
/// repository, hands them over and deletes the directory afterwards.
pub const ENV_B2_NAS: &str = "NASONE_ACC_B2_NAS";
pub const ENV_B2_APPROVER: &str = "NASONE_ACC_B2_APPROVER";

fn old_exe(var: &str) -> PathBuf {
    let p = std::env::var_os(var)
        .unwrap_or_else(|| panic!("{var} is not set; run `cargo xtask accept`"));
    let p = PathBuf::from(p);
    assert!(p.is_file(), "{var} names {} (not a file)", p.display());
    p
}

fn b2_command(state: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(old_exe(ENV_B2_NAS));
    c.arg("--state-dir")
        .arg(state)
        .args(args)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_STATE_DIR")
        .env_remove("NASONE_YES");
    super::without_mock_env(&mut c)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

/// The batch-2 `nas` to completion.
pub fn b2(state: &Path, args: &[&str]) -> Run {
    run_of(b2_command(state, args).output().expect("spawn batch-2 nas"))
}

/// The batch-2 `nas` with `env` for this child only (`NASONE_MOCK_FAULT`).
pub fn b2_env(state: &Path, args: &[&str], env: &[(&str, &str)]) -> Run {
    run_of(
        b2_command(state, args)
            .envs(env.iter().copied())
            .output()
            .expect("spawn batch-2 nas"),
    )
}

/// The batch-2 test approver approves `tok` (a ledger line written by the
/// batch-2 code, on a v2 profile).
pub fn b2_approve(state: &Path, tok: &str) -> Approved {
    let mut c = Command::new(old_exe(ENV_B2_APPROVER));
    c.arg("--state-dir")
        .arg(state)
        .arg(tok)
        .env("NASONE_TEST_ROOT", state)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_STATE_DIR")
        .env_remove("NASONE_YES");
    super::without_mock_env(&mut c)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    approved_of(c.output().expect("spawn batch-2 approver"))
}

/// Starts the batch-2 `nas` without waiting (lock-ordering tests).
pub fn b2_spawn(state: &Path, args: &[&str]) -> Child {
    b2_command(state, args).spawn().expect("spawn batch-2 nas")
}
