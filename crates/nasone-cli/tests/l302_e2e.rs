//! L3-02 end to end through the built `nas` binary on the real mock backend.
//!
//! Every test here needs mock work that is not on this branch yet and is
//! `#[ignore]`d with the task that provides it (X3-01a enables them):
//! `C3-01` (v3 state, seeds, migration), `C3-02` (Job transactions and
//! `NASONE_MOCK_JOB_SECS`), `C3-04` (`storage.smart.test`, `job.settle`,
//! `job.cancel`). Piped stdio, so no terminal conditions hold.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

struct Tmp(PathBuf);

impl Tmp {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("nasone-l302-{tag}-{}-{nanos}", std::process::id()));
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

fn nas_with(state: &Path, job_secs: Option<&str>, args: &[&str]) -> Run {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nas"));
    cmd.args(args)
        .env("NASONE_STATE_DIR", state)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_MOCK_JOB_SECS")
        .stdin(Stdio::null());
    if let Some(s) = job_secs {
        cmd.env("NASONE_MOCK_JOB_SECS", s);
    }
    let out = cmd.output().expect("spawn nas");
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert_eq!(stdout.lines().count(), 1, "one envelope: {stdout:?}");
    Run {
        code: out.status.code().expect("exit code"),
        env: serde_json::from_str(&stdout).expect("json envelope"),
    }
}

fn nas(state: &Path, args: &[&str]) -> Run {
    nas_with(state, None, args)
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

fn start_smart_test(state: &Path, job_secs: &str) -> u64 {
    let r = nas_with(
        state,
        Some(job_secs),
        &[
            "storage", "smart", "test", "--disk", "disk1", "--kind", "short",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.env);
    r.env["data"]["job"]["id"].as_u64().expect("job id")
}

/// J4/J5: the seeds of ADR-003 §4.4 initialize as v3 at revision 0.
#[test]
#[ignore = "needs C3-01"]
fn init_creates_every_seed_as_v3() {
    for seed in ["empty", "bare-4bay", "home-4bay", "home-4bay-degraded"] {
        let t = Tmp::new(seed);
        let r = nas(&t.state(), &["init", "--seed", seed]);
        assert_eq!(r.code, 0, "{seed}: {}", r.env);
        assert_eq!(r.env["data"]["revision"], 0);
        let d = nas(&t.state(), &["doctor"]);
        assert!(d.env["ok"].as_bool().unwrap_or(false), "{seed}: {}", d.env);
    }
}

/// J12: v2 -> v3 in one call; a rerun changes no byte and adds no second
/// `migrate` line.
#[test]
#[ignore = "needs C3-01"]
fn migrate_takes_a_v2_profile_to_v3_and_a_rerun_is_a_no_op() {
    use nasone_core::backend::Backend as _;
    let t = Tmp::new("migrate-v2");
    nasone_backend_mock::MockBackend::new(t.state(), "default")
        .expect("mock")
        .init_v2("home-4bay")
        .expect("init_v2");
    let r = nas(&t.state(), &["migrate"]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["schema_version"], 3);
    let after = snapshot(&t.state());
    let again = nas(&t.state(), &["migrate"]);
    assert_eq!(again.code, 0, "{}", again.env);
    assert_eq!(snapshot(&t.state()), after, "a rerun writes nothing");
    let audit = std::fs::read_to_string(t.state().join("profiles/default/audit.jsonl")).unwrap();
    assert_eq!(audit.matches("\"kind\":\"migrate\"").count(), 1, "{audit}");
}

/// J5: `nas job wait --timeout 1` on a 3600 s Job: `E_TIMEOUT`, exit 9, the
/// Job still running and not one byte changed.
#[test]
#[ignore = "needs C3-02 and C3-04"]
fn job_wait_times_out_without_touching_the_job() {
    let t = Tmp::new("wait-timeout");
    assert_eq!(nas(&t.state(), &["init", "--seed", "bare-4bay"]).code, 0);
    let id = start_smart_test(&t.state(), "3600");
    let before = snapshot(&t.state());
    let started = Instant::now();
    let r = nas(
        &t.state(),
        &["job", "wait", &id.to_string(), "--timeout", "1"],
    );
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(
        (r.code, r.env["error"]["code"].as_str()),
        (9, Some("E_TIMEOUT"))
    );
    assert_eq!(r.env["error"]["details"]["job_id"], id);
    assert_eq!(snapshot(&t.state()), before);
    let g = nas(&t.state(), &["job", "get", &id.to_string()]);
    assert_eq!(g.env["data"]["job"]["phase"], "running");
}

/// J5: waiting on a Job that is due settles it; waiting on a finished Job
/// answers at once and writes nothing.
#[test]
#[ignore = "needs C3-02 and C3-04"]
fn job_wait_settles_a_due_job_and_returns_a_finished_one_unchanged() {
    let t = Tmp::new("wait-settle");
    assert_eq!(nas(&t.state(), &["init", "--seed", "bare-4bay"]).code, 0);
    let id = start_smart_test(&t.state(), "1");
    let r = nas(
        &t.state(),
        &["job", "wait", &id.to_string(), "--timeout", "30"],
    );
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["capability"], "job.settle");
    assert_eq!(r.env["data"]["job"]["phase"], "succeeded");
    let before = snapshot(&t.state());
    let r = nas(&t.state(), &["job", "wait", &id.to_string()]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["job"]["phase"], "succeeded");
    assert_eq!(snapshot(&t.state()), before);
}

/// J5: an unknown Job.
#[test]
#[ignore = "needs C3-04"]
fn job_wait_on_an_unknown_job_is_not_found() {
    let t = Tmp::new("wait-unknown");
    assert_eq!(nas(&t.state(), &["init", "--seed", "bare-4bay"]).code, 0);
    let r = nas(&t.state(), &["job", "wait", "999"]);
    assert_eq!(r.env["error"]["code"], "E_NOT_FOUND", "{}", r.env);
}

/// J13: on an unmigrated v2 profile `nas job wait` says `older` and the
/// state is not touched.
#[test]
#[ignore = "needs C3-01"]
fn job_wait_on_v2_is_older() {
    use nasone_core::backend::Backend as _;
    let t = Tmp::new("wait-v2");
    nasone_backend_mock::MockBackend::new(t.state(), "default")
        .expect("mock")
        .init_v2("home-4bay")
        .expect("init_v2");
    let before = snapshot(&t.state());
    let r = nas(&t.state(), &["job", "wait", "1", "--timeout", "1"]);
    assert_eq!(r.env["error"]["code"], "E_STATE_VERSION", "{}", r.env);
    assert_eq!(r.env["error"]["details"]["direction"], "older");
    assert_eq!(snapshot(&t.state()), before);
}
