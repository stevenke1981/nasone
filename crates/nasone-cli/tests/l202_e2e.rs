//! L2-02 end to end: every new command through the built `nas` binary on
//! the real mock backend, with piped stdio (no controlled-terminal
//! conditions: stdout is not a terminal). Tests that need the v2 mock are
//! ignored until C2-01 / C2-02 / C2-03 land on main.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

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

#[test]
fn maintenance_commands_answer_through_the_backend() {
    let t = Tmp::new("maint");
    let s = t.state();
    // init falls back to the first-batch initializer until C2-01.
    let r = nas(&s, &["init", "--seed", "home-4bay"]);
    assert_eq!(r.code, 0, "{}", r.env);
    let before = snapshot(&s);
    for (args, cap) in [
        (&["migrate"][..], "cli.migrate"),
        (&["audit", "repair"], "cli.audit.repair"),
    ] {
        let r = nas(&s, args);
        assert_eq!(r.env["capability"], cap, "{args:?}");
        // Until the mock implements the entry point: E_UNSUPPORTED, no
        // file touched. (Replaced by the ignored tests below.)
        if !r.env["ok"].as_bool().unwrap_or(false) {
            assert_eq!(code(&r), "E_UNSUPPORTED", "{}", r.env);
            assert_eq!(snapshot(&s), before);
        }
    }
    let r = nas(&s, &["migrate", "--dry-run"]);
    assert_eq!(code(&r), "E_VALIDATION");
    // `nas audit verify` never exits 7 without a break.
    let r = nas(&s, &["audit", "verify"]);
    assert_ne!(r.code, 7, "{}", r.env);
    assert_eq!(r.env["capability"], "audit.verify");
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
#[ignore = "needs C2-01"]
fn migrate_then_key_and_verify_on_the_v2_mock() {
    let t = Tmp::new("v2");
    let s = t.state();
    assert_eq!(nas(&s, &["init", "--seed", "home-4bay"]).code, 0);
    let r = nas(&s, &["migrate"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["schema_version"], 2);
    let after = snapshot(&s);
    // Re-running a complete migration changes nothing.
    assert_eq!(nas(&s, &["migrate"]).code, 0);
    assert_eq!(snapshot(&s), after);
    let r = nas(&s, &["audit", "verify"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["status"], "complete");
    let r = nas(&s, &["audit", "repair"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["repaired"], false);
    assert_eq!(snapshot(&s), after);
}

#[test]
#[ignore = "needs C2-02"]
fn audit_verify_exits_7_on_a_broken_mock_chain() {
    let t = Tmp::new("broken");
    let s = t.state();
    assert_eq!(nas(&s, &["init", "--seed", "home-4bay"]).code, 0);
    let audit = s.join("profiles").join("default").join("audit.jsonl");
    let mut bytes = std::fs::read(&audit).expect("audit");
    let pos = bytes.iter().position(|b| *b == b'"').expect("quote");
    bytes[pos + 1] ^= 1;
    std::fs::write(&audit, bytes).expect("write");
    let r = nas(&s, &["audit", "verify"]);
    assert_eq!((r.code, code(&r)), (7, "E_PRECONDITION"), "{}", r.env);
    assert_eq!(r.env["error"]["details"]["reason"], "audit_chain_broken");
    let r = nas(&s, &["audit", "repair"]);
    assert_eq!(code(&r), "E_PRECONDITION");
}

#[test]
#[ignore = "needs C2-01, C2-02 and C2-03 (share.delete on the v2 mock)"]
fn share_delete_without_a_terminal_needs_token_and_approval() {
    let t = Tmp::new("delete");
    let s = t.state();
    assert_eq!(nas(&s, &["init", "--seed", "home-4bay"]).code, 0);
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
}
