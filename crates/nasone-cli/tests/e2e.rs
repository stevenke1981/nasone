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

fn summary(r: &Run) -> (i64, i64, i64, i64) {
    let s = &r.env["data"]["summary"];
    let n = |k: &str| s[k].as_i64().expect(k);
    (n("ok"), n("warn"), n("fail"), n("skip"))
}

#[test]
fn doctor_exit_codes_and_forms() {
    let t = Tmp::new("doctor");
    let s = t.state();

    // uninitialised: warnings only (nothing to fail), nothing created
    let r = nas(&s, &["doctor"]);
    assert_eq!(r.code, 20, "{}", r.env);
    assert_eq!(r.env["capability"], "doctor.run");
    assert_eq!(r.env["ok"], true);
    assert!(summary(&r).1 > 0 && summary(&r).2 == 0);
    assert!(!s.exists(), "doctor creates nothing");

    // healthy init: the simulated backend still warns on backend.mode
    assert_eq!(nas(&s, &["init", "--seed", "home-4bay"]).code, 0);
    let r = nas(&s, &["doctor"]);
    assert_eq!(r.code, 20, "{}", r.env);
    let warns: Vec<&str> = r.env["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "warn")
        // A schema v1 profile (until the v2 mock, C2-01) also warns on
        // `state.file` with the `nas migrate` hint (ADR-002 §7).
        .filter(|c| !(c["id"] == "state.file" && c["evidence"]["schema_version"] == 1))
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert_eq!(warns, ["backend.mode"]);
    // Schema v1 (until the v2 mock) adds the `state.file` upgrade warning.
    let v1 = r.env["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "state.file" && c["evidence"]["schema_version"] == 1);
    let state_code = if v1 { 20 } else { 0 };
    let again = nas(&s, &["doctor", "run"]);
    assert_eq!(again.code, 20);
    assert_eq!(again.env["data"]["summary"], r.env["data"]["summary"]);

    // filters: --category and --check, on both spellings
    for args in [
        &["doctor", "--category", "state"][..],
        &["doctor", "run", "--category", "state"],
    ] {
        let r = nas(&s, args);
        assert_eq!(r.code, state_code, "{args:?}: {}", r.env);
        let cats: Vec<&str> = r.env["data"]["checks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["category"].as_str().unwrap())
            .collect();
        assert!(
            !cats.is_empty() && cats.iter().all(|c| *c == "state"),
            "{cats:?}"
        );
    }
    let r = nas(&s, &["doctor", "--check", "backend.mode"]);
    assert_eq!(r.code, 20);
    assert_eq!(r.env["data"]["checks"].as_array().unwrap().len(), 1);
    let r = nas(
        &s,
        &["doctor", "--check", "state.file", "--category", "state"],
    );
    let expected = if v1 { (0, 1, 0, 0) } else { (1, 0, 0, 0) };
    assert_eq!((r.code, summary(&r)), (state_code, expected), "{}", r.env);

    // a failed envelope keeps its normal exit code
    let r = nas(&s, &["doctor", "--check", "no.such"]);
    assert_eq!((r.code, err_code(&r)), (2, "E_VALIDATION"), "{}", r.env);
    assert_eq!(r.env["ok"], false);
}

#[test]
fn doctor_reports_corrupt_state_and_changes_nothing() {
    let t = Tmp::new("doctor-corrupt");
    let s = t.state();
    assert_eq!(nas(&s, &["init", "--seed", "empty"]).code, 0);
    let file = s.join("profiles").join("default").join("state.json");
    let garbage = b"{ not json".to_vec();
    std::fs::write(&file, &garbage).expect("corrupt");
    let r = nas(&s, &["doctor"]);
    assert_eq!(r.code, 21, "{}", r.env);
    assert_eq!(r.env["ok"], true);
    assert!(summary(&r).2 >= 1);
    let failing: Vec<&str> = r.env["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["status"] == "fail")
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert!(failing.contains(&"state.file"), "{failing:?}");
    assert_eq!(std::fs::read(&file).unwrap(), garbage);
}

#[test]
fn doctor_survives_broken_config() {
    let t = Tmp::new("doctor-config");
    let s = t.state();
    std::fs::create_dir_all(&s).unwrap();
    std::fs::write(s.join("config.toml"), "not [toml").unwrap();
    let r = nas(&s, &["doctor"]);
    assert_eq!(r.code, 21, "{}", r.env);
    let cfg = r.env["data"]["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "config.parse")
        .unwrap();
    assert_eq!(cfg["status"], "fail");
}

#[test]
fn help_through_the_binary() {
    let t = Tmp::new("help");
    let s = t.state();
    let r = nas(&s, &["help"]);
    assert_eq!(r.code, 0);
    assert_eq!(r.env["capability"], "cli.help");
    let ids: Vec<&str> = r.env["data"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    assert!(
        ids.contains(&"doctor.run") && ids.contains(&"share.create"),
        "{ids:?}"
    );
    let r = nas(&s, &["doctor", "--help"]);
    assert_eq!(r.env["data"]["view"], "group");
    let r = nas(&s, &["help", "doctor", "run"]);
    let flags: Vec<&str> = r.env["data"]["capability"]["flags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["flags"][0].as_str().unwrap())
        .collect();
    assert_eq!(flags, ["--category", "--check"]);
    assert_eq!(nas(&s, &["help", "nope"]).code, 3);
    assert!(!s.exists(), "help creates nothing");
}
