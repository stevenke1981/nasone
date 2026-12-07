//! L2-02 end to end: every new command through the built `nas` binary on
//! the real mock backend, with piped stdio (no controlled-terminal
//! conditions: stdout is not a terminal).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use nasone_core::backend::Backend;
use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nasone-l202-e2e-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        Self(dir)
    }
    fn state(&self) -> PathBuf {
        self.0.join("state")
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Run {
    code: i32,
    env: Value,
}

fn nas(state: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_nas"))
        .args(args)
        .env("NASONE_STATE_DIR", state)
        .env_remove("NASONE_PROFILE")
        .stdin(Stdio::null())
        .output()
        .expect("spawn nas");
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert_eq!(stdout.lines().count(), 1, "one envelope: {stdout:?}");
    Run {
        code: out.status.code().expect("exit code"),
        env: serde_json::from_str(&stdout).expect("json envelope"),
    }
}

fn code(r: &Run) -> &str {
    r.env["error"]["code"].as_str().unwrap_or("")
}

fn snapshot(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut acc = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p.clone());
                acc.push((p, Vec::new()));
            } else {
                acc.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
            }
        }
    }
    acc.sort();
    acc
}

#[test]
fn terminal_commands_refuse_without_a_terminal_and_write_nothing() {
    let t = Tmp::new("noterm");
    let s = t.state();
    assert_eq!(nas(&s, &["init", "--seed", "home-4bay"]).code, 0);
    let before = snapshot(&s);
    for (args, cap) in [
        (&["approve", "nt1.AAAA.AAAA"][..], "cli.approve"),
        (&["key", "rotate"], "cli.key.rotate"),
        (&["audit", "reanchor"], "cli.audit.reanchor"),
    ] {
        let r = nas(&s, args);
        assert_eq!(
            (r.code, code(&r)),
            (6, "E_CONFIRMATION_REQUIRED"),
            "{args:?}"
        );
        assert_eq!(r.env["capability"], cap);
        assert_eq!(r.env["error"]["details"]["reason"], "approval_pending");
        let why = r.env["error"]["details"]["terminal"].as_str().unwrap_or("");
        assert!(
            ["no_controlled_terminal", "stderr_not_terminal", "json_mode"].contains(&why),
            "{why}"
        );
    }
    // `--profile` before the command, as in `approve_command`.
    let r = nas(&s, &["--profile", "default", "approve", "nt1.AAAA.AAAA"]);
    assert_eq!(r.code, 6);
    assert_eq!(snapshot(&s), before, "nothing written");
}

/// A v2 profile created directly through the mock's C2-01 entry point.
fn init_v2(state: &Path) {
    nasone_backend_mock::MockBackend::new(state, "default")
        .expect("mock")
        .init_v2("home-4bay")
        .expect("init_v2");
}

fn audit_lines(state: &Path) -> Vec<Value> {
    let text =
        std::fs::read_to_string(state.join("profiles/default/audit.jsonl")).unwrap_or_default();
    text.lines()
        .map(|l| serde_json::from_str(l).expect("audit line"))
        .collect()
}

#[test]
fn migrate_upgrades_a_v1_profile_with_the_cli_request_identity() {
    let t = Tmp::new("migrate");
    let s = t.state();
    // A first-batch (v1) profile, as an older `nas init` left it.
    nasone_backend_mock::MockBackend::new(&s, "default")
        .expect("mock")
        .init("home-4bay")
        .expect("v1 init");
    let r = nas(&s, &["audit", "verify"]);
    assert_eq!(
        (r.code, code(&r)),
        (8, "E_STATE_VERSION"),
        "v1 has no chain: {}",
        r.env
    );
    assert_eq!(r.env["error"]["details"]["direction"], "older");
    let r = nas(&s, &["migrate"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["capability"], "cli.migrate");
    assert_eq!(r.env["data"]["schema_version"], 2);
    let dir = s.join("profiles").join("default");
    assert!(
        dir.join("token.key").is_file(),
        "first migrate creates the key"
    );
    let lines = audit_lines(&s);
    let start = lines.last().expect("chain_start");
    assert_eq!(start["kind"], "chain_start", "{start}");
    assert_eq!(start["request_id"], r.env["request_id"], "{start}");
    assert_eq!(start["actor"]["via"], "cli", "{start}");
    let after = snapshot(&s);
    // Re-running a complete migration changes nothing.
    let r = nas(&s, &["migrate"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(snapshot(&s), after);
    let r = nas(&s, &["audit", "verify"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["status"], "complete");
    assert_eq!(snapshot(&s), after);
}

#[test]
fn maintenance_commands_on_a_v2_profile() {
    let t = Tmp::new("maint");
    let s = t.state();
    init_v2(&s);
    let lines = audit_lines(&s);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["kind"], "chain_start");
    let before = snapshot(&s);
    let r = nas(&s, &["migrate"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(
        snapshot(&s),
        before,
        "migrating a healthy v2 profile writes nothing"
    );
    let r = nas(&s, &["audit", "verify"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["status"], "complete");
    // `nas init` on an existing profile: refused, nothing touched.
    let r = nas(&s, &["init", "--seed", "empty"]);
    assert_ne!(r.code, 0, "{}", r.env);
    assert_eq!(snapshot(&s), before);
    let r = nas(&s, &["migrate", "--dry-run"]);
    assert_eq!(code(&r), "E_VALIDATION");
    // `nas audit repair` on a valid tail: nothing to append, nothing touched.
    let r = nas(&s, &["audit", "repair"]);
    assert_eq!(r.env["capability"], "cli.audit.repair");
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["repaired"], false);
    assert_eq!(r.env["data"]["appended_bytes"], 0);
    assert_eq!(snapshot(&s), before);
}

#[test]
fn audit_verify_exits_7_on_a_broken_mock_chain() {
    let t = Tmp::new("broken");
    let s = t.state();
    init_v2(&s);
    let audit = s.join("profiles").join("default").join("audit.jsonl");
    let mut bytes = std::fs::read(&audit).expect("audit");
    let pos = bytes.iter().position(|b| *b == b'"').expect("quote");
    bytes[pos + 1] ^= 1;
    std::fs::write(&audit, bytes).expect("write");
    let r = nas(&s, &["audit", "verify"]);
    assert_eq!((r.code, code(&r)), (7, "E_PRECONDITION"), "{}", r.env);
    assert_eq!(r.env["error"]["details"]["reason"], "audit_chain_broken");
    assert_eq!(r.env["error"]["details"]["report"]["status"], "broken");
}

#[test]
#[ignore = "needs C2-02: Backend::repair_audit on the mock"]
fn audit_repair_on_the_mock() {
    let t = Tmp::new("repair");
    let s = t.state();
    init_v2(&s);
    let before = snapshot(&s);
    let r = nas(&s, &["audit", "repair"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["repaired"], false);
    assert_eq!(snapshot(&s), before);
    let audit = s.join("profiles").join("default").join("audit.jsonl");
    let mut bytes = std::fs::read(&audit).expect("audit");
    let pos = bytes.iter().position(|b| *b == b'"').expect("quote");
    bytes[pos + 1] ^= 1;
    std::fs::write(&audit, bytes).expect("write");
    let r = nas(&s, &["audit", "repair"]);
    assert_eq!(code(&r), "E_PRECONDITION");
}

#[test]
fn help_text_names_the_new_commands() {
    let out = Command::new(env!("CARGO_BIN_EXE_nas"))
        .args(["help", "agent"])
        .output()
        .expect("spawn");
    assert_eq!(out.status.code(), Some(0));
    let env: Value = serde_json::from_slice(&out.stdout).expect("json");
    let limits = env["data"]["limits"].as_str().unwrap_or("");
    assert!(limits.contains("`nasd`"), "{limits}");
}

#[test]
#[ignore = "needs C2-02 write_v2 and C2-03 v2 share.create/share.delete wired on the mock"]
fn share_delete_without_a_terminal_needs_token_and_approval() {
    let t = Tmp::new("delete");
    let s = t.state();
    init_v2(&s);
    // `share.delete` is destructive: above the default `max_risk = "write"`.
    std::fs::write(
        s.join("config.toml"),
        "[profiles.default]
max_risk = \"destructive\"
",
    )
    .expect("config");
    let r = nas(&s, &["share", "create", "media", "--volume", "volume1"]);
    assert_eq!(r.code, 0, "{}", r.env);
    let r = nas(&s, &["share", "delete", "media"]);
    assert_eq!(r.env["error"]["details"]["reason"], "token_missing");
    let r = nas(&s, &["share", "delete", "media", "--dry-run"]);
    let token = r.env["plan"]["confirmation"]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let r = nas(&s, &["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(r.env["error"]["details"]["reason"], "approval_pending");
    // Nothing was deleted.
    let r = nas(&s, &["share", "get", "media"]);
    assert_eq!(r.code, 0, "{}", r.env);
}
