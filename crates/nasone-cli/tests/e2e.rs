//! L-01 end to end: spawns the built `nas` binary (real mock backend and
//! ops) on a fresh temp state dir.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nasone-cli-e2e-{tag}-{}-{nanos}",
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
    stderr: String,
}

fn nas(state: &Path, args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_nas"))
        .args(args)
        .env("NASONE_STATE_DIR", state)
        .env_remove("NASONE_PROFILE")
        .output()
        .expect("spawn nas");
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert_eq!(stdout.lines().count(), 1, "one envelope: {stdout:?}");
    Run {
        code: out.status.code().expect("exit code"),
        env: serde_json::from_str(&stdout).expect("json envelope"),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn err_code(r: &Run) -> &str {
    r.env["error"]["code"].as_str().unwrap_or("")
}

#[test]
fn init_create_list_and_duplicate() {
    let t = Tmp::new("flow");
    let s = t.state();

    let r = nas(&s, &["share", "list"]);
    assert_eq!((r.code, err_code(&r)), (8, "E_NOT_INITIALIZED"));
    assert!(!s.exists(), "a failing read creates nothing");

    let r = nas(&s, &["init", "--seed", "home-4bay"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["capability"], "cli.init");
    assert_eq!(r.env["meta"]["backend"], "mock");
    assert_eq!(r.env["meta"]["simulated"], true);
    assert_eq!(r.env["meta"]["revision"], 0);

    let r = nas(&s, &["init", "--seed", "empty"]);
    assert_eq!((r.code, err_code(&r)), (4, "E_ALREADY_EXISTS"));

    let r = nas(
        &s,
        &[
            "share",
            "create",
            "media",
            "--volume",
            "volume1",
            "--dry-run",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["dry_run"], true);
    assert!(r.env["plan"].is_object());

    let r = nas(&s, &["share", "create", "media", "--volume", "volume1"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["ok"], true);
    assert_eq!(r.env["capability"], "share.create");
    assert_eq!(r.env["meta"]["revision"], 1, "dry-run did not commit");
    for key in ["data", "plan", "error"] {
        assert!(r.env.get(key).is_some(), "{key} always present");
    }

    let r = nas(&s, &["share", "list"]);
    assert_eq!(r.code, 0, "{}", r.env);
    let text = r.env["data"].to_string();
    assert!(text.contains("\"media\""), "{text}");

    let r = nas(&s, &["share", "create", "MEDIA", "--volume", "volume1"]);
    assert_eq!((r.code, err_code(&r)), (4, "E_ALREADY_EXISTS"), "{}", r.env);

    let r = nas(&s, &["share", "create", "x", "--volum", "volume1"]);
    assert_eq!((r.code, err_code(&r)), (2, "E_VALIDATION"));
    assert_eq!(r.env["error"]["details"]["reason"], "unknown_field");

    let r = nas(&s, &["system", "info"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["simulated"], true);

    let r = nas(&s, &["version"]);
    assert_eq!(
        (r.code, r.env["capability"].as_str()),
        (0, Some("cli.version"))
    );
    assert!(r.stderr.is_empty(), "{}", r.stderr);
}

#[test]
fn corrupt_state_is_reported_and_left_untouched() {
    let t = Tmp::new("corrupt");
    let s = t.state();
    assert_eq!(nas(&s, &["init", "--seed", "empty"]).code, 0);
    let file = s.join("profiles").join("default").join("state.json");
    assert!(file.exists(), "mock keeps state in {}", file.display());
    let garbage = b"{ this is not json".to_vec();
    std::fs::write(&file, &garbage).expect("corrupt");

    for args in [
        &["share", "list"][..],
        &["share", "create", "m", "--volume", "volume1"],
        &["share", "create", "m", "--volume", "volume1", "--dry-run"],
    ] {
        let r = nas(&s, args);
        assert_eq!(
            (r.code, err_code(&r)),
            (8, "E_STATE_CORRUPT"),
            "{args:?}: {}",
            r.env
        );
        assert_eq!(
            std::fs::read(&file).expect("read"),
            garbage,
            "bytes unchanged"
        );
    }
    let r = nas(&s, &["init", "--seed", "empty"]);
    assert_eq!(r.code, 4, "{}", r.env);
    assert_eq!(std::fs::read(&file).expect("read"), garbage);
}
