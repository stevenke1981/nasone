//! M3-1 cross-process checks through the real `nas` / `nas-mcp` binaries
//! (ADR-003 §12), the `cargo xtask accept` group "M3-1" (L3-05).
//!
//! - J1: a Job started by one `nas` is seen, settled and read by other
//!   processes (`nas-mcp`, `nas`), with the mock's simulation controls passed
//!   to each child explicitly (`NASONE_MOCK_JOB_SECS`, `NASONE_MOCK_FAULT`).
//! - J8a: with a due, unsettled Job every read, doctor and a high-risk
//!   dry-run leave `state.json` and `audit.jsonl` byte-identical; with the
//!   real `state.lock` held by the test the doctor skips all six rows; a
//!   settle commit placed between known points (a shared lock held by the
//!   test) shows every doctor snapshot as the six rows of one revision that
//!   existed.
//! - J11a/J11b: the M3-1 listing, now the M3-2 one (20/28/34/38): the five
//!   M3-2 capabilities exist on both entries and their dry-runs write nothing.
//! - J14 (the subcases that need no repair): doctor on `home-4bay`,
//!   `home-4bay-degraded`, a due unsettled Job, a corrupt fixture and the
//!   80 % / 90 % and 100,000-line / 64 MiB thresholds on both sides.
//! - J12 / J13 with real v2 (and v1) profiles written by the batch-2 `nas`
//!   (2ccfc3f) and the batch-1 `nas` (c653f3e). Those binaries are built by
//!   `cargo xtask accept` into a per-run directory and handed over in
//!   `NASONE_ACC_B2_NAS`, `NASONE_ACC_B2_APPROVER` and `NASONE_ACC_B1_NAS`;
//!   the tests are `#[ignore]`d elsewhere. J13's doctor rows also run on a v2
//!   profile from the mock's v2 writer, so plain `cargo test` covers them.

mod acc;

use std::time::{Duration, Instant};

use acc::high::*;
use acc::{McpProc, Root, envelope, nas, nas_env, nas_spawn, nas_wait};
use nasone_core::backend::Backend as _;
use serde_json::{Value, json};

const JOB_SECS: &str = "NASONE_MOCK_JOB_SECS";
const FAULT: &str = "NASONE_MOCK_FAULT";

/// The six doctor rows of ADR-003 §9.
const ROWS: [&str; 6] = [
    "storage.disk.health",
    "storage.pool.health",
    "storage.volume.usage",
    "share.volume",
    "job.unsettled",
    "audit.size",
];

/// The M3-2 commands and tools (K34), in the order of [`M32_IDS`].
const M32_CLI: [&[&str]; 5] = [
    &[
        "storage",
        "volume",
        "create",
        "v2",
        "--pool",
        "pool1",
        "--size-bytes",
        "1",
    ],
    &[
        "storage", "pool", "create", "p2", "--raid", "basic", "--disks", "disk4",
    ],
    &["storage", "pool", "delete", "pool1"],
    &["storage", "pool", "repair", "pool1", "--disk", "disk4"],
    &["storage", "volume", "delete", "volume1"],
];

const M32_IDS: [&str; 5] = [
    "storage.volume.create",
    "storage.pool.create",
    "storage.pool.delete",
    "storage.pool.repair",
    "storage.volume.delete",
];

fn seeded(tag: &str, seed: &str) -> Root {
    let r = Root::new(tag);
    r.config(ADMIN);
    let i = nas(&r.state(), &["init", "--seed", seed]);
    assert_eq!(i.code, 0, "{}", i.env);
    assert_eq!(r.schema(), CURRENT_SCHEMA);
    r
}

fn row<'a>(doctor: &'a Value, id: &str) -> &'a Value {
    doctor["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == json!(id))
        .unwrap_or_else(|| panic!("no doctor row {id}: {doctor}"))
}

fn status<'a>(doctor: &'a Value, id: &str) -> &'a str {
    row(doctor, id)["status"].as_str().expect("status")
}

/// `storage smart test disk1 --kind short` with `secs` as the simulated
/// duration of this child only; returns the Job id.
fn start_smart(root: &Root, disk: &str, secs: &str) -> u64 {
    let r = nas_env(
        &root.state(),
        &["storage", "smart", "test", disk, "--kind", "short"],
        &[(JOB_SECS, secs)],
    );
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["job"]["phase"], json!("running"), "{}", r.env);
    assert_eq!(
        r.env["data"]["job"]["duration_secs"].as_u64(),
        Some(secs.parse().expect("secs")),
        "the child's {JOB_SECS} is the committed duration: {}",
        r.env
    );
    assert!(
        warning_codes(&r.env).contains(&"W_FAULT_INJECTION_ACTIVE".to_owned()),
        "K28: a simulation control is announced: {}",
        r.env
    );
    r.env["data"]["job"]["id"].as_u64().expect("job id")
}

fn job_events(root: &Root) -> Vec<(String, u64, String)> {
    root.audit_lines()
        .iter()
        .filter(|l| !l["job"].is_null())
        .map(|l| {
            (
                l["kind"].as_str().unwrap_or("").to_owned(),
                l["job"]["id"].as_u64().unwrap_or(0),
                l["job"]["event"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

fn last_test(root: &Root, disk: &str) -> Value {
    let r = nas(&root.state(), &["storage", "smart", "get", disk]);
    assert_eq!(r.code, 0, "{}", r.env);
    r.env["data"]["last_test"].clone()
}

fn disk(root: &Root, id: &str) -> Value {
    let r = nas(&root.state(), &["storage", "disk", "get", id]);
    assert_eq!(r.code, 0, "{}", r.env);
    r.env["data"]["disk"].clone()
}

fn mcp_env(root: &Root, extra: &[&str], env: &[(&str, &str)]) -> McpProc {
    acc::spawn_mcp_env(&root.state(), extra, env)
}

// ===========================================================================
// J1: a Job across processes, controls passed per child
// ===========================================================================

#[test]
fn j1_a_job_started_by_the_cli_is_settled_by_a_new_nas_mcp_and_read_by_the_cli() {
    let root = seeded("m31-j1", "home-4bay");
    let rev0 = root.revision();
    let id = start_smart(&root, "disk1", "1");
    // The starting process has exited; a new `nas-mcp` (no simulation
    // control of its own) sees the committed Job.
    let mut p = mcp_env(&root, &[], &[]);
    let got = envelope(&p.call_tool("nas_job_get", json!({ "id": id })));
    assert_eq!(got["ok"], json!(true), "{got}");
    assert_eq!(got["data"]["job"]["phase"], json!("running"), "{got}");
    assert_eq!(got["data"]["job"]["duration_secs"], json!(1), "{got}");
    // Due once `now >= started_at + 1`; poll (each read samples the clock).
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let g = envelope(&p.call_tool("nas_job_get", json!({ "id": id })));
        if g["data"]["job"]["observed"]["due"] == json!(true) {
            break;
        }
        assert!(Instant::now() < end, "the Job never became due: {g}");
        std::thread::sleep(Duration::from_millis(100));
    }
    let settled = envelope(&p.call_tool("nas_job_settle", json!({ "id": id })));
    assert_eq!(settled["ok"], json!(true), "{settled}");
    assert_eq!(settled["data"]["job"]["phase"], json!("succeeded"));
    assert_eq!(settled["data"]["job"]["progress_pct"], json!(100));
    acc::mcp_finish(p);

    let t = last_test(&root, "disk1");
    assert_eq!(t["result"], json!("passed"), "{t}");
    assert_eq!(t["kind"], json!("short"), "{t}");
    assert_eq!(
        root.revision(),
        rev0 + 2,
        "start and settle: one commit each"
    );
    assert_eq!(
        job_events(&root),
        [
            ("commit".to_owned(), id, "started".to_owned()),
            ("commit".to_owned(), id, "succeeded".to_owned()),
        ]
    );
    let v = nas(&root.state(), &["audit", "verify"]);
    assert_eq!(v.env["data"]["status"], json!("complete"), "{}", v.env);
}

/// §6.8: `job_fail` is read by the settling process only; the settle is a
/// successful commit with `phase = failed`, and SMART's failed result marks
/// the disk `failing` without touching its `status`.
#[test]
fn job_fail_in_the_settling_child_settles_as_failed_with_the_warning() {
    let root = seeded("m31-fail", "home-4bay");
    let id = start_smart(&root, "disk1", "0");
    let before = disk(&root, "disk1");
    let r = nas_env(
        &root.state(),
        &["job", "settle", &id.to_string()],
        &[(FAULT, "job_fail")],
    );
    assert_eq!((r.code, r.env["ok"].clone()), (0, json!(true)), "{}", r.env);
    assert_eq!(r.env["data"]["job"]["phase"], json!("failed"), "{}", r.env);
    assert!(
        warning_codes(&r.env).contains(&"W_FAULT_INJECTION_ACTIVE".to_owned()),
        "{}",
        r.env
    );
    let after = disk(&root, "disk1");
    assert_eq!(after["health"], json!("failing"), "{after}");
    assert_eq!(after["status"], before["status"], "K32: status unchanged");
    assert_eq!(last_test(&root, "disk1")["result"], json!("failed"));
    // A settle without the control reads the terminal record, no write.
    let files = root.files();
    let again = nas(&root.state(), &["job", "settle", &id.to_string()]);
    assert_eq!(again.code, 0, "{}", again.env);
    assert_eq!(again.env["data"]["job"]["phase"], json!("failed"));
    assert!(warning_codes(&again.env).is_empty(), "{}", again.env);
    assert_eq!(root.files(), files);
}

/// The duration is fixed by the starting child (`nas-mcp` here, 3600 s): a
/// later settle from a process without the control still sees it running,
/// and a cancel over MCP aborts it.
#[test]
fn job_secs_of_the_starting_nas_mcp_is_committed_and_a_cli_settle_is_job_running() {
    let root = seeded("m31-secs", "home-4bay");
    let mut p = mcp_env(&root, &[], &[(JOB_SECS, "3600")]);
    let started = envelope(&p.call_tool(
        "nas_storage_smart_test",
        json!({"disk": "disk2", "kind": "long"}),
    ));
    assert_eq!(started["ok"], json!(true), "{started}");
    assert_eq!(started["data"]["job"]["duration_secs"], json!(3600));
    let id = started["data"]["job"]["id"].as_u64().expect("id");
    let files = root.files();
    let r = nas_env(
        &root.state(),
        &["job", "settle", &id.to_string()],
        &[(JOB_SECS, "0")],
    );
    r.assert_refused("E_PRECONDITION", "job_running");
    assert_eq!(root.files(), files, "job_running writes nothing");
    let c = envelope(&p.call_tool("nas_job_cancel", json!({ "id": id })));
    assert_eq!(c["ok"], json!(true), "{c}");
    assert_eq!(c["data"]["job"]["phase"], json!("cancelled"), "{c}");
    acc::mcp_finish(p);
    assert_eq!(last_test(&root, "disk2")["result"], json!("aborted"));
}

// ===========================================================================
// J8a: a due, unsettled Job: reads, doctor and dry-runs write nothing
// ===========================================================================

#[test]
fn j8a_with_a_due_unsettled_job_reads_doctor_and_dry_runs_change_no_byte() {
    let root = seeded("m31-j8a", "home-4bay");
    let c = nas(
        &root.state(),
        &["share", "create", "media", "--volume", "volume1"],
    );
    assert_eq!(c.code, 0, "{}", c.env);
    let id = start_smart(&root, "disk1", "0");
    let rev = root.revision();
    let files = root.files();
    let snap = root.snapshot();
    let ids = id.to_string();
    let reads: [&[&str]; 13] = [
        &["job", "get", &ids],
        &["job", "list"],
        &["job", "list", "--state", "all"],
        &["storage", "disk", "list"],
        &["storage", "disk", "get", "disk1"],
        &["storage", "smart", "get", "disk1"],
        &["storage", "pool", "list"],
        &["storage", "pool", "get", "pool1"],
        &["storage", "volume", "list"],
        &["storage", "volume", "get", "volume1"],
        &["share", "delete", "media", "--dry-run"],
        &["job", "settle", &ids, "--dry-run"],
        &["job", "cancel", &ids, "--dry-run"],
    ];
    for args in reads {
        let r = nas(&root.state(), args);
        assert!(
            r.code == 0 || args.contains(&"cancel"),
            "{args:?}: {}",
            r.env
        );
        assert_eq!(root.files(), files, "{args:?} wrote");
    }
    // The observation says due; the committed disk is unchanged.
    let g = nas(&root.state(), &["job", "get", &ids]);
    assert_eq!(g.env["data"]["job"]["observed"]["due"], json!(true));
    assert_eq!(g.env["data"]["job"]["phase"], json!("running"));
    assert_eq!(last_test(&root, "disk1"), Value::Null, "K19: no projection");
    let d = nas(&root.state(), &["doctor"]);
    assert_eq!(status(&d.env, "job.unsettled"), "warn", "{}", d.env);
    let text = row(&d.env, "job.unsettled").to_string();
    assert!(text.contains(&format!("nas job settle {id}")), "{text}");
    assert!(root.snapshot() == snap, "a read or doctor wrote a byte");
    assert_eq!(root.revision(), rev);
}

/// A shared lock on the real `state.lock`, held by the test: readers (the
/// doctor's own shared try-lock) still get in, a writer cannot commit.
struct SharedLock(#[allow(dead_code)] std::fs::File);

fn hold_shared(root: &Root) -> SharedLock {
    let path = root.profile_dir().join("state.lock");
    let file = std::fs::File::open(&path).expect("state.lock");
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        match file.try_lock_shared() {
            Ok(()) => return SharedLock(file),
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("shared lock: {e}"),
        }
    }
}

/// The six rows of one doctor run, without the observation instant (the
/// only field sampled per run rather than read from the state).
fn six(d: &Value) -> Vec<Value> {
    ROWS.iter()
        .map(|id| {
            let mut r = row(d, id).clone();
            if let Some(e) = r["evidence"].as_object_mut() {
                e.remove("observed_at");
            }
            r
        })
        .collect()
}

/// One revision that existed: its number and the six rows a doctor run with
/// no writer around reports for it, checked against the files themselves.
struct AtRev {
    rev: u64,
    rows: Vec<Value>,
}

fn at_rev(root: &Root) -> AtRev {
    let rev = root.revision();
    let audit = std::fs::read(root.audit()).expect("audit");
    let d = nas(&root.state(), &["doctor"]);
    for id in ROWS {
        let r = row(&d.env, id);
        assert_ne!(r["status"], json!("skip"), "{id}: {r}");
        assert_eq!(r["evidence"]["state_revision"], json!(rev), "{id}: {r}");
    }
    let size = &row(&d.env, "audit.size")["evidence"];
    assert_eq!(size["bytes"], json!(audit.len()), "{size}");
    let lf = audit.iter().filter(|b| **b == b'\n').count();
    assert_eq!(size["lines"], json!(lf), "{size}");
    assert!(root.revision() == rev, "nothing else writes here");
    AtRev {
        rev,
        rows: six(&d.env),
    }
}

/// What one doctor run saw: `None` when it could not take the snapshot (all
/// six rows `skip`, "write in progress"), else the revision whose rows it
/// reports, all six from that one revision.
fn seen_rev(d: &Value, known: &[&AtRev], what: &str) -> Option<u64> {
    let skipped: Vec<bool> = ROWS.iter().map(|id| status(d, id) == "skip").collect();
    if skipped.iter().any(|s| *s) {
        assert!(
            skipped.iter().all(|s| *s),
            "{what}: skip mixed with data: {d}"
        );
        for id in ROWS {
            let r = row(d, id);
            assert_eq!(
                r["evidence"]["reason"],
                json!("write in progress"),
                "{what}: {r}"
            );
        }
        return None;
    }
    let rows = six(d);
    let hit = known.iter().find(|k| k.rows == rows).unwrap_or_else(|| {
        let revs: Vec<_> = rows
            .iter()
            .map(|r| r["evidence"]["state_revision"].clone())
            .collect();
        panic!("{what}: the six rows match no revision that existed (revisions {revs:?}): {d}")
    });
    Some(hit.rev)
}

/// The rows of the existing doctor checks whose evidence does not depend on
/// the lock: unchanged whether or not a writer holds `state.lock`.
const LOCK_FREE_ROWS: [&str; 6] = [
    "env.platform",
    "config.parse",
    "state.dir",
    "state.file",
    "backend.mode",
    "registry.selfcheck",
];

/// The existing rows that read the batch-2 shared-lock snapshot: they skip
/// for the same reason as the six new rows (ADR-002 §6.3).
const SNAPSHOT_ROWS: [&str; 3] = ["audit.gap", "audit.chain", "token.key"];

/// Every path under the root with its bytes; `state.lock` (which the test
/// itself holds and Windows will not let anyone read) by path only.
fn unlocked_listing(root: &Root) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    root.snapshot()
        .into_iter()
        .map(|(p, b)| {
            let lock = p.file_name().is_some_and(|n| n == "state.lock");
            (p, if lock { None } else { b })
        })
        .collect()
}

/// J8a (a): while the test holds the real `state.lock` exclusively (a write
/// in progress), every doctor run reports all six rows `skip` for that
/// reason, never `ok`; the existing rows keep their meaning (the lock-free
/// ones are unchanged, the lock row reports the holder, the snapshot rows of
/// the audit skip as well); and no file is created or changed.
#[test]
fn j8a_doctor_while_state_lock_is_held_skips_all_six_rows_and_writes_nothing() {
    let root = seeded("m31-j8a-lock", "home-4bay");
    let c = nas(
        &root.state(),
        &["share", "create", "media", "--volume", "volume1"],
    );
    assert_eq!(c.code, 0, "{}", c.env);
    start_smart(&root, "disk1", "0");
    let free = nas(&root.state(), &["doctor"]);
    let base = at_rev(&root);
    let snap = root.snapshot();
    let listing = unlocked_listing(&root);
    let lock = root.hold_state_lock();
    for round in 0..3 {
        let d = nas(&root.state(), &["doctor"]);
        assert_eq!(seen_rev(&d.env, &[&base], "held"), None, "round {round}");
        for id in ROWS {
            let r = row(&d.env, id);
            assert_eq!(
                r["title"],
                json!("Cannot take a consistent snapshot"),
                "{r}"
            );
        }
        for id in LOCK_FREE_ROWS {
            assert_eq!(row(&d.env, id), row(&free.env, id), "{id}: round {round}");
        }
        assert_eq!(status(&free.env, "state.lock"), "ok");
        assert_ne!(status(&d.env, "state.lock"), "ok", "{}", d.env);
        for id in SNAPSHOT_ROWS {
            assert_eq!(status(&free.env, id), "ok", "{id}");
            assert_eq!(status(&d.env, id), "skip", "{id}: {}", d.env);
        }
        assert!(
            unlocked_listing(&root) == listing,
            "round {round}: doctor created or changed a file"
        );
    }
    drop(lock);
    assert_eq!(
        seen_rev(&nas(&root.state(), &["doctor"]).env, &[&base], "released"),
        Some(base.rev)
    );
    assert!(root.snapshot() == snap);
}

/// J8a (b): a settle commit placed between known points. The test holds a
/// shared `state.lock`, starts the settle (it cannot commit) and runs the
/// doctor in between: each run takes its snapshot and reports exactly the
/// revision before the settle. Once released the settle commits and the
/// doctor reports exactly the next revision. Then free-running rounds of a
/// settle and three doctors at once: each doctor either skipped all six rows
/// or reports the six rows (incl. `audit.size` bytes and lines) of one of
/// the two revisions that existed, never a mix.
#[test]
fn j8a_doctor_around_a_settle_commit_reports_exactly_one_existing_revision() {
    let root = seeded("m31-j8a-bar", "home-4bay");
    let c = nas(
        &root.state(),
        &["share", "create", "media", "--volume", "volume1"],
    );
    assert_eq!(c.code, 0, "{}", c.env);
    let id = start_smart(&root, "disk1", "0");
    let before = at_rev(&root);
    assert_eq!(
        status(&nas(&root.state(), &["doctor"]).env, "job.unsettled"),
        "warn"
    );

    let shared = hold_shared(&root);
    let settle = nas_spawn(&root.state(), &["job", "settle", &id.to_string()]);
    for round in 0..2 {
        let d = nas(&root.state(), &["doctor"]);
        assert_eq!(
            seen_rev(&d.env, &[&before], "settle pending"),
            Some(before.rev),
            "round {round}: a doctor between the settle's start and its commit"
        );
    }
    assert_eq!(root.revision(), before.rev, "the settle cannot commit yet");
    drop(shared);
    let mut s = nas_wait(settle);
    if s.is_busy() {
        // It waited past its lock timeout on a slow machine and changed
        // nothing; run it again.
        s = nas(&root.state(), &["job", "settle", &id.to_string()]);
    }
    assert_eq!(s.code, 0, "{}", s.env);
    assert_eq!(s.env["data"]["job"]["phase"], json!("succeeded"));
    let after = at_rev(&root);
    assert_eq!(after.rev, before.rev + 1);
    assert_ne!(after.rows, before.rows);
    assert_eq!(after.rows[4]["status"], json!("ok"), "job.unsettled after");

    let mut snapshots = 0;
    for round in 0..4 {
        let id = start_smart(&root, "disk1", "0");
        let base = at_rev(&root);
        let mut kids = vec![nas_spawn(
            &root.state(),
            &["job", "settle", &id.to_string()],
        )];
        for _ in 0..3 {
            kids.push(nas_spawn(&root.state(), &["doctor"]));
        }
        let mut runs: Vec<acc::Run> = kids.into_iter().map(nas_wait).collect();
        let s = runs.remove(0);
        if s.is_busy() {
            let s = nas(&root.state(), &["job", "settle", &id.to_string()]);
            assert_eq!(s.code, 0, "round {round}: {}", s.env);
        } else {
            assert_eq!(s.code, 0, "round {round}: {}", s.env);
        }
        let next = at_rev(&root);
        assert_eq!(next.rev, base.rev + 1, "round {round}");
        for d in &runs {
            if let Some(rev) = seen_rev(&d.env, &[&base, &next], &format!("round {round}")) {
                assert!(rev == base.rev || rev == next.rev);
                snapshots += 1;
            }
        }
    }
    eprintln!("free-running doctor runs with a snapshot: {snapshots} of 12");
}

// ===========================================================================
// J11b: the M3-2 capabilities exist and their dry-runs write nothing
// ===========================================================================

#[test]
fn j11b_the_m3_2_commands_and_tools_exist_and_their_dry_runs_write_nothing() {
    let root = seeded("m31-j11b", "home-4bay");
    let snap = root.snapshot();
    // An unknown storage command is still the usage error (exit 2).
    let unknown = nas(&root.state(), &["storage", "frobnicate"]);
    assert_eq!(unknown.code, 2, "{}", unknown.env);
    // The five M3-2 commands are known: each dry-run gets as far as the
    // capability (`capability` names it) and none writes a byte.
    for (args, id) in M32_CLI.iter().zip(M32_IDS) {
        let mut a = args.to_vec();
        a.push("--dry-run");
        let r = nas(&root.state(), &a);
        assert_eq!(r.env["capability"], json!(id), "{a:?}: {}", r.env);
        assert_ne!(r.err_code(), "E_NOT_FOUND", "{a:?} is unknown: {}", r.env);
        assert!(root.snapshot() == snap, "{a:?} wrote");
    }
    let mut p = mcp_env(&root, &["--max-risk", "admin"], &[]);
    let names: Vec<String> = p.request("tools/list", json!({}))["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().expect("name").to_owned())
        .collect();
    acc::mcp_common::assert_m32_tools(&names, "admin");
    for tool in acc::mcp_common::M32_TOOLS {
        assert!(names.iter().any(|n| n == tool), "{tool} is not listed");
    }
    acc::mcp_finish(p);
    assert!(root.snapshot() == snap);
}

fn envelope_code(v: &Value) -> Value {
    v["result"]["structuredContent"]["error"]["code"].clone()
}

// ===========================================================================
// J14 (no repair needed): doctor's six rows on the real binary
// ===========================================================================

#[test]
fn j14_doctor_on_home_4bay_six_rows_ok_and_no_byte_changes() {
    let root = seeded("m31-j14ok", "home-4bay");
    let snap = root.snapshot();
    let d = nas(&root.state(), &["doctor"]);
    assert_eq!(d.code, 20, "only the simulated-backend warning: {}", d.env);
    for id in ROWS {
        assert_eq!(status(&d.env, id), "ok", "{id}: {}", d.env);
    }
    assert!(root.snapshot() == snap, "doctor wrote");
}

/// J14 thresholds on the real binary, both sides of each (the doctor test
/// backend covers the same edges in `crates/nasone-doctor/tests/doctor_v3.rs`
/// `volume_usage_thresholds_both_sides`, `audit_size_thresholds_both_sides`,
/// `audit_size_byte_threshold_both_sides`): `storage.volume.usage` just below
/// and at 80 % and 90 % of `size_bytes`; `audit.size` at 99,999 and 100,000
/// lines and at 64 MiB - 1 and 64 MiB. The audit rows only measure the file
/// (length, LF count), so it is padded with empty lines after the chain.
#[test]
fn j14_doctor_thresholds_on_the_real_binary_both_sides() {
    let root = seeded("m31-j14thr", "home-4bay");
    let pristine = root.state_doc();
    let size = pristine["volumes"][0]["size_bytes"].as_u64().expect("size");
    let at = |pct: u64| size / 100 * pct;
    for (used, want) in [
        (at(80) - 1, "ok"),
        (at(80), "warn"),
        (at(90) - 1, "warn"),
        (at(90), "fail"),
    ] {
        let mut doc = pristine.clone();
        doc["volumes"][0]["used_bytes"] = json!(used);
        std::fs::write(root.state_json(), serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
        let snap = root.snapshot();
        let d = nas(&root.state(), &["doctor"]);
        assert_eq!(status(&d.env, "state.file"), "ok", "{}", d.env);
        assert_eq!(
            status(&d.env, "storage.volume.usage"),
            want,
            "used {used} of {size}: {}",
            d.env
        );
        assert!(root.snapshot() == snap, "doctor wrote");
    }
    std::fs::write(
        root.state_json(),
        serde_json::to_vec_pretty(&pristine).unwrap(),
    )
    .unwrap();

    let chain = std::fs::read(root.audit()).expect("audit");
    let lf = chain.iter().filter(|b| **b == b'\n').count();
    let padded = |lines: usize| {
        let mut b = chain.clone();
        b.resize(chain.len() + (lines - lf), b'\n');
        b
    };
    for (lines, want) in [(99_999, "ok"), (100_000, "warn")] {
        std::fs::write(root.audit(), padded(lines)).unwrap();
        let d = nas(&root.state(), &["doctor"]);
        let r = row(&d.env, "audit.size");
        assert_eq!(r["status"], json!(want), "{lines} lines: {r}");
        assert_eq!(r["evidence"]["lines"], json!(lines), "{r}");
    }
    const MIB64: usize = 64 * 1024 * 1024;
    for (bytes, want) in [(MIB64 - 1, "ok"), (MIB64, "warn")] {
        // One long line after the chain: few lines, the byte size decides.
        let mut b = chain.clone();
        b.resize(bytes - 1, b'x');
        b.push(b'\n');
        std::fs::write(root.audit(), &b).unwrap();
        let d = nas(&root.state(), &["doctor"]);
        let r = row(&d.env, "audit.size");
        assert_eq!(r["status"], json!(want), "{bytes} bytes: {r}");
        assert_eq!(r["evidence"]["bytes"], json!(bytes), "{r}");
        if want == "warn" {
            assert_eq!(r["evidence"]["lines"], Value::Null, "no line count: {r}");
        } else {
            assert_eq!(r["evidence"]["lines"], json!(lf + 1), "{r}");
        }
    }
}

#[test]
fn j14_doctor_on_home_4bay_degraded_fails_three_rows_exit_21_and_suggests_a_repair_dry_run_that_runs()
 {
    let root = seeded("m31-j14deg", "home-4bay-degraded");
    let snap = root.snapshot();
    let d = nas(&root.state(), &["doctor"]);
    assert_eq!(d.code, 21, "{}", d.env);
    for id in [
        "storage.disk.health",
        "storage.pool.health",
        "storage.volume.usage",
    ] {
        assert_eq!(status(&d.env, id), "fail", "{id}: {}", d.env);
    }
    for id in ["share.volume", "job.unsettled", "audit.size"] {
        assert_eq!(status(&d.env, id), "ok", "{id}: {}", d.env);
    }
    // §9 (M3-2): the registered repair is suggested with the one eligible
    // disk, as a dry-run first; running that exact command succeeds.
    let pool = row(&d.env, "storage.pool.health");
    let cmds = pool["suggestion"]["commands"].clone();
    assert_eq!(
        cmds,
        json!(["nas storage pool repair pool1 --disk disk4 --dry-run"]),
        "{pool}"
    );
    assert!(root.snapshot() == snap, "doctor wrote");
    let line = cmds[0].as_str().expect("command");
    let args: Vec<&str> = line.split(' ').skip(1).collect();
    let dry = nas(&root.state(), &args);
    assert_eq!(dry.code, 0, "{line}: {}", dry.env);
    assert_eq!(dry.env["dry_run"], json!(true), "{}", dry.env);
    assert!(root.snapshot() == snap, "the suggested dry-run wrote");
}

#[test]
fn j14_doctor_on_a_corrupt_v3_fixture_skips_the_six_rows_and_changes_nothing() {
    for (tag, damage) in [
        ("uid", "duplicate disk uid"),
        ("member", "one-sided membership"),
        ("slot", "duplicate slot"),
    ] {
        let root = seeded(&format!("m31-j14c-{tag}"), "home-4bay");
        let mut doc = root.state_doc();
        let disks = doc["disks"].as_array_mut().expect("disks");
        match tag {
            "uid" => disks[1]["uid"] = disks[0]["uid"].clone(),
            "member" => disks[3]["pool"] = disks[0]["pool"].clone(),
            _ => disks[1]["slot"] = disks[0]["slot"].clone(),
        }
        std::fs::write(
            root.state_json(),
            serde_json::to_vec_pretty(&doc).expect("json"),
        )
        .expect("write fixture");
        let snap = root.snapshot();
        let d = nas(&root.state(), &["doctor"]);
        assert_eq!(d.code, 21, "{damage}: {}", d.env);
        assert_eq!(status(&d.env, "state.file"), "fail", "{damage}");
        for id in ROWS {
            assert_eq!(status(&d.env, id), "skip", "{damage}: {id}");
        }
        let r = nas(&root.state(), &["storage", "disk", "list"]);
        assert_eq!(r.err_code(), "E_STATE_CORRUPT", "{damage}: {}", r.env);
        assert!(root.snapshot() == snap, "{damage}: a byte changed");
    }
}

/// J13 / J14: doctor on an unmigrated v2 profile (the mock's v2 writer; the
/// batch-2 binary's profile is checked by the `batch2` tests below).
#[test]
fn j13_doctor_on_a_v2_profile_skips_the_six_rows_with_the_migrate_hint() {
    let root = Root::new("m31-j13d");
    nasone_backend_mock::MockBackend::new(root.state(), "default")
        .expect("mock")
        .init_v2("home-4bay")
        .expect("init_v2");
    assert_eq!(root.schema(), 2);
    assert_doctor_on_v2(&root);
}

fn assert_doctor_on_v2(root: &Root) {
    let snap = root.snapshot();
    let d = nas(&root.state(), &["doctor"]);
    assert_eq!(d.code, 20, "the existing rows as before: {}", d.env);
    for id in ["state.file", "audit.chain", "token.key"] {
        assert_eq!(status(&d.env, id), "ok", "{id}: {}", d.env);
    }
    for id in ROWS {
        let r = row(&d.env, id);
        assert_eq!(r["status"], json!("skip"), "{id}: {r}");
        assert!(r.to_string().contains("nas migrate"), "{id}: {r}");
    }
    assert!(root.snapshot() == snap, "doctor wrote on v2");
}

// ===========================================================================
// J12 / J13 with the batch-2 (and batch-1) binaries
// ===========================================================================

const B2: &str = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`";
const B1: &str = "needs the batch-1 nas (c653f3e): run by `cargo xtask accept`";

fn b2_ok(root: &Root, args: &[&str]) -> acc::Run {
    let r = b2(&root.state(), args);
    assert_eq!(r.code, 0, "batch-2 {args:?}: {}", r.env);
    assert_eq!(r.env["api_version"], json!("nasone/v2-draft"));
    r
}

/// A v2 `home-4bay` profile written entirely by the batch-2 `nas`: share
/// `media` with a permission for user `alice`, an approved but unredeemed
/// `share.delete` token, and the spent token of that permission.
struct B2Home {
    root: Root,
    delete_token: String,
    spent_token: String,
}

fn b2_home(tag: &str) -> B2Home {
    let root = Root::new(tag);
    root.config(ADMIN);
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    assert_eq!(root.schema(), 2, "the batch-2 nas writes v2");
    b2_ok(&root, &["share", "create", "media", "--volume", "volume1"]);
    b2_ok(&root, &["share", "create", "docs", "--volume", "volume1"]);
    b2_ok(&root, &["user", "create", "alice"]);
    b2_ok(&root, &["group", "create", "editors"]);
    let perm = [
        "share",
        "permission",
        "set",
        "media",
        "--access",
        "rw",
        "--principal",
        "alice",
        "--principal-kind",
        "user",
    ];
    let mut dry = perm.to_vec();
    dry.push("--dry-run");
    let spent_token = b2_ok(&root, &dry).token();
    let a = b2_approve(&root.state(), &spent_token);
    assert_eq!(a.code, 0, "batch-2 approver: {} {}", a.stdout, a.stderr);
    let mut redeem = perm.to_vec();
    redeem.extend(["--confirm-token", &spent_token]);
    b2_ok(&root, &redeem);
    let delete_token = b2_ok(&root, &["share", "delete", "docs", "--dry-run"]).token();
    let a = b2_approve(&root.state(), &delete_token);
    assert_eq!(a.code, 0, "batch-2 approver: {} {}", a.stdout, a.stderr);
    B2Home {
        root,
        delete_token,
        spent_token,
    }
}

fn assert_b2_refuses_newer(root: &Root, args: &[&str]) {
    let snap = root.snapshot();
    let r = b2(&root.state(), args);
    assert_eq!(r.err_code(), "E_STATE_VERSION", "{args:?}: {}", r.env);
    assert_eq!(r.env["error"]["details"]["found"], json!(3), "{}", r.env);
    assert_eq!(
        r.env["error"]["details"]["supported"],
        json!(2),
        "{}",
        r.env
    );
    assert!(root.snapshot() == snap, "the batch-2 nas wrote to v3");
}

fn migrate_line_count(root: &Root) -> usize {
    root.kinds().iter().filter(|k| *k == "migrate").count()
}

#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_home_profile_migrates_once_and_keeps_identities_permissions_and_tokens() {
    let _ = B2;
    let h = b2_home("m31-j12b2");
    let root = &h.root;
    let before = root.state_doc();
    let audit_before = root.files().audit.expect("v2 audit");
    let key_before = std::fs::read(root.key_path()).expect("v2 key");
    let rev = root.revision();

    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(m.env["data"]["schema_version"], json!(3));
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert_eq!(root.revision(), rev + 1, "v2→v3 adds one revision");
    let after = root.state_doc();
    for k in [
        "shares",
        "users",
        "groups",
        "permissions",
        "consumed_nonces",
        "approvals",
        "key_generation",
    ] {
        assert_eq!(after[k], before[k], "{k} is kept as batch 2 wrote it");
    }
    assert_eq!(after["volumes"][0]["name"], json!("volume1"));
    assert!(after["disks"].as_array().is_some_and(|d| d.len() == 4));
    assert_eq!(
        std::fs::read(root.key_path()).unwrap(),
        key_before,
        "no new key"
    );
    let audit = root.files().audit.unwrap();
    assert!(audit.starts_with(&audit_before), "the v2 chain is kept");
    let added = json_lines(&audit[audit_before.len()..]);
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(added[0]["kind"], json!("migrate"));
    assert_eq!(
        (added[0]["from"].clone(), added[0]["to"].clone()),
        (json!(2), json!(3))
    );

    // A second migrate (§5.3) changes nothing and adds no second line.
    let snap = root.snapshot();
    assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
    assert!(root.snapshot() == snap);
    assert_eq!(migrate_line_count(root), 1);
    let v = nas(&root.state(), &["audit", "verify"]);
    assert_eq!(v.env["data"]["status"], json!("complete"), "{}", v.env);

    // The batch-2 nas now finds a newer state and writes nothing.
    assert_b2_refuses_newer(root, &["share", "list"]);
    assert_b2_refuses_newer(root, &["share", "create", "late", "--volume", "volume1"]);

    // §5.3: tokens issued and approved by batch 2 keep working once; a spent
    // one stays spent.
    let r = nas(
        &root.state(),
        &[
            "share",
            "permission",
            "set",
            "media",
            "--access",
            "rw",
            "--principal",
            "alice",
            "--principal-kind",
            "user",
            "--confirm-token",
            &h.spent_token,
        ],
    );
    r.assert_refused("E_PLAN_INVALID", "replayed");
    let r = redeem(&root.state(), "docs", &h.delete_token);
    assert_eq!(
        r.code, 0,
        "the approved batch-2 token redeems once: {}",
        r.env
    );
    redeem(&root.state(), "docs", &h.delete_token).assert_refused("E_PLAN_INVALID", "replayed");
    assert_eq!(root.share_names(), ["media"]);
}

#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_empty_profile_migrates_and_an_unknown_volume_layout_is_refused() {
    let root = Root::new("m31-j12empty");
    b2_ok(&root, &["init", "--seed", "empty"]);
    assert_eq!(root.schema(), 2);
    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(root.state_doc()["disks"], json!([]), "empty: no disks");

    // A legal v2 state whose `volumes` matches no known layout.
    let root = Root::new("m31-j12unk");
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    let mut doc = root.state_doc();
    doc["volumes"] = json!(["volume1", "volume2"]);
    std::fs::write(root.state_json(), serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    // Still a healthy v2 for batch 2 itself.
    b2_ok(&root, &["share", "list"]);
    let snap = root.snapshot();
    let m = nas(&root.state(), &["migrate"]);
    m.assert_refused("E_PRECONDITION", "unknown_volume_layout");
    assert!(root.snapshot() == snap, "a refused migrate wrote");
    assert_eq!(root.schema(), 2);
}

/// J13: an unmigrated v2 profile under the batch-3 binary.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j13_batch2_profile_unmigrated_reads_work_and_everything_else_is_older() {
    let h = b2_home("m31-j13b2");
    let root = &h.root;
    let snap = root.snapshot();
    for args in [
        &["share", "list"][..],
        &["share", "get", "media"],
        &["user", "list"],
        &["group", "get", "editors"],
        &["share", "permission", "get", "media"],
        &["audit", "verify"],
        &["system", "info"],
    ] {
        let r = nas(&root.state(), args);
        assert_eq!(r.code, 0, "{args:?}: {}", r.env);
    }
    let refused_before = root.kinds().len();
    for args in [
        &["storage", "disk", "list"][..],
        &["storage", "pool", "get", "pool1"],
        &["job", "list"],
        &["share", "create", "x", "--volume", "volume1"],
        &["share", "create", "x", "--volume", "volume1", "--dry-run"],
        &["user", "create", "bob", "--dry-run"],
        &["share", "delete", "media"],
        &["share", "delete", "media", "--dry-run"],
        &[
            "share",
            "delete",
            "docs",
            "--confirm-token",
            &h.delete_token,
        ],
        &["storage", "smart", "test", "disk1", "--kind", "short"],
        &["audit", "repair"],
    ] {
        let r = nas(&root.state(), args);
        assert_eq!(r.err_code(), "E_STATE_VERSION", "{args:?}: {}", r.env);
        assert_eq!(r.env["error"]["details"]["direction"], json!("older"));
        assert_eq!(r.code, 8, "{args:?}");
    }
    assert_eq!(root.kinds().len(), refused_before, "no refusal line on v2");
    // The test approver drives `nas approve` at a stand-in terminal, which
    // reports in text on stderr.
    let a = approve(&root.state(), &h.delete_token);
    assert_eq!(a.code, 8, "approve on v2: {} {}", a.stdout, a.stderr);
    assert!(a.stderr.contains("E_STATE_VERSION"), "{}", a.stderr);
    let k = acc::pty::run_nas(
        &root.state(),
        &["key", "rotate"],
        acc::pty::STDIN_PIPE,
        b"",
        Some("default"),
        &[],
    );
    assert_eq!(k.code, Some(8), "{:?}", k.screen);
    assert!(root.snapshot() == snap, "a refused request wrote on v2");
    assert_doctor_on_v2(root);
}

// J12 old-writer ordering (writer before / after the migrate commit, each
// on its own fresh v2 fixture), double migrate and the v1 fault matrix are
// in `x301a.rs` (`j12_batch2_writer_*`, `j12_batch2_profile_two_*`,
// `j12_batch1_profile_faults_*`).

/// J12: faults at the v2→v3 step of a batch-2 profile: before the commit
/// point nothing changes; after it `E_PARTIAL` at v3 and a re-run completes
/// the audit with the stored bytes, one `migrate` line in all.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_profile_faults_at_the_v2_to_v3_step() {
    let root = Root::new("m31-j12f");
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    b2_ok(&root, &["share", "create", "media", "--volume", "volume1"]);
    let snap = root.snapshot();
    let r = nas_env(&root.state(), &["migrate"], &[(FAULT, "state_persist")]);
    assert_ne!(r.code, 0, "{}", r.env);
    assert_ne!(r.err_code(), "E_PARTIAL", "{}", r.env);
    assert!(
        root.snapshot() == snap,
        "a failure before the commit point wrote"
    );
    for point in ["audit_append", "audit_flush"] {
        let root = Root::new(&format!("m31-j12f-{point}"));
        b2_ok(&root, &["init", "--seed", "home-4bay"]);
        let rev = root.revision();
        let r = nas_env(&root.state(), &["migrate"], &[(FAULT, point)]);
        assert_eq!(r.err_code(), "E_PARTIAL", "{point}: {}", r.env);
        assert_eq!(r.env["error"]["details"]["committed"], json!(true));
        assert_eq!(root.schema(), CURRENT_SCHEMA, "{point}");
        assert_eq!(root.revision(), rev + 1, "{point}");
        let m = nas(&root.state(), &["migrate"]);
        assert_eq!(m.code, 0, "{point}: {}", m.env);
        assert_eq!(
            root.revision(),
            rev + 1,
            "{point}: the re-run commits nothing"
        );
        assert_eq!(migrate_line_count(&root), 1, "{point}");
        let v = nas(&root.state(), &["audit", "verify"]);
        assert_eq!(
            v.env["data"]["status"],
            json!("complete"),
            "{point}: {}",
            v.env
        );
    }
}

/// J12: a v1 profile written by the batch-1 `nas` goes v1→v2→v3 in one call.
#[test]
#[ignore = "needs the batch-1 nas (c653f3e): run by `cargo xtask accept`"]
fn j12_batch1_profile_migrates_in_two_steps() {
    let _ = B1;
    let root = Root::new("m31-j12b1");
    let i = b1(&root.state(), &["init", "--seed", "home-4bay"]);
    assert_eq!(i.code, 0, "{}", i.env);
    let c = b1(
        &root.state(),
        &["share", "create", "media", "--volume", "volume1"],
    );
    assert_eq!(c.code, 0, "{}", c.env);
    assert_eq!(root.schema(), 1);
    let rev = root.revision();
    let legacy = std::fs::read(root.audit()).expect("batch-1 audit");
    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert_eq!(root.revision(), rev + 1, "v1→v2 keeps it, v2→v3 adds one");
    assert!(root.key_path().is_file(), "the v1→v2 step makes the key");
    let audit = std::fs::read(root.audit()).unwrap();
    assert!(audit.starts_with(&legacy));
    let added: Vec<String> = json_lines(&audit[legacy.len()..])
        .iter()
        .map(|l| l["kind"].as_str().unwrap_or("").to_owned())
        .collect();
    assert_eq!(added, ["chain_start", "migrate"]);
    assert_eq!(root.share_names(), ["media"]);
}

/// L3-05: `cargo xtask accept` runs the M3-1 group, hands over the old
/// writers and clears the mock's simulation controls for every test run.
#[test]
fn xtask_accept_runs_the_m3_1_group_with_the_old_writers() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../xtask/src/accept.rs"),
    )
    .expect("xtask/src/accept.rs");
    for needle in [
        "\"m31\"",
        "\"l302_e2e\"",
        "\"l303_tools\"",
        "\"l303_real\"",
        "\"l303_jobs\"",
        "NASONE_ACC_B1_NAS",
        "NASONE_ACC_B2_NAS",
        "NASONE_ACC_B2_APPROVER",
        "\"NASONE_MOCK_JOB_SECS\"",
        "\"NASONE_MOCK_FAULT\"",
        "\"c653f3e\"",
        "\"2ccfc3f\"",
    ] {
        assert!(text.contains(needle), "accept.rs lacks {needle}");
    }
}
