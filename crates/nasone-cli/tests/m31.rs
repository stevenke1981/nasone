//! M3-1 cross-process checks through the real `nas` / `nas-mcp` binaries
//! (ADR-003 §12), the `cargo xtask accept` group "M3-1" (L3-05).
//!
//! - J1: a Job started by one `nas` is seen, settled and read by other
//!   processes (`nas-mcp`, `nas`), with the mock's simulation controls passed
//!   to each child explicitly (`NASONE_MOCK_JOB_SECS`, `NASONE_MOCK_FAULT`).
//! - J8a: with a due, unsettled Job every read, doctor and a high-risk
//!   dry-run leave `state.json` and `audit.jsonl` byte-identical.
//! - J11a: the five M3-2 capabilities do not exist on either entry.
//! - J14 (the subcases that need no repair): doctor on `home-4bay`,
//!   `home-4bay-degraded`, a due unsettled Job and a corrupt fixture.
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

/// The M3-2 commands and tools (K34): absent at M3-1.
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

/// J8a: doctor racing a settle reports one real revision: either the Job
/// unsettled at `rev` or settled at `rev + 1`, never a mix.
#[test]
fn j8a_doctor_racing_a_settle_reports_one_real_revision() {
    for round in 0..4 {
        let root = seeded(&format!("m31-race{round}"), "home-4bay");
        let id = start_smart(&root, "disk1", "0");
        let rev = root.revision();
        let ids = id.to_string();
        let (settle, doctor) = if round % 2 == 0 {
            let s = nas_spawn(&root.state(), &["job", "settle", &ids]);
            (s, nas_spawn(&root.state(), &["doctor"]))
        } else {
            let d = nas_spawn(&root.state(), &["doctor"]);
            (nas_spawn(&root.state(), &["job", "settle", &ids]), d)
        };
        let s = nas_wait(settle);
        let d = nas_wait(doctor);
        assert_eq!(s.code, 0, "round {round}: {}", s.env);
        // §9: a doctor that finds the lock held by the settle takes no
        // snapshot and skips all six rows; it never mixes revisions.
        if status(&d.env, "job.unsettled") == "skip" {
            for id in ROWS {
                assert_eq!(status(&d.env, id), "skip", "round {round}: {id}");
            }
            continue;
        }
        let seen: Vec<u64> = ROWS[..5]
            .iter()
            .map(|id| row(&d.env, id)["evidence"]["state_revision"].as_u64())
            .map(|r| r.unwrap_or_else(|| panic!("round {round}: {}", d.env)))
            .collect();
        assert!(
            seen.iter().all(|r| *r == seen[0]),
            "round {round}: rows from different revisions {seen:?}"
        );
        let unsettled = status(&d.env, "job.unsettled");
        match seen[0] {
            r if r == rev => assert_eq!(unsettled, "warn", "round {round}"),
            r if r == rev + 1 => assert_eq!(unsettled, "ok", "round {round}"),
            r => panic!("round {round}: revision {r} never existed"),
        }
    }
}

// ===========================================================================
// J11a: the M3-2 capabilities do not exist
// ===========================================================================

#[test]
fn j11a_the_m3_2_commands_and_tools_are_unknown_and_write_nothing() {
    let root = seeded("m31-j11a", "home-4bay");
    let snap = root.snapshot();
    let unknown = nas(&root.state(), &["storage", "frobnicate"]);
    assert_eq!(unknown.code, 2, "{}", unknown.env);
    for args in M32_CLI {
        for dry in [false, true] {
            let mut a = args.to_vec();
            if dry {
                a.push("--dry-run");
            }
            let r = nas(&root.state(), &a);
            assert_eq!(r.code, unknown.code, "{a:?}: {}", r.env);
            assert_eq!(r.err_code(), unknown.err_code(), "{a:?}: {}", r.env);
            assert_eq!(
                r.env["error"]["details"], unknown.env["error"]["details"],
                "{a:?}"
            );
        }
    }
    let mut p = mcp_env(&root, &["--max-risk", "admin"], &[]);
    let names: Vec<String> = p.request("tools/list", json!({}))["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .map(|t| t["name"].as_str().expect("name").to_owned())
        .collect();
    acc::mcp_common::assert_m31_tools(&names, "admin");
    let shape = |v: &Value| {
        (
            v["error"]["code"].clone(),
            v["result"]["isError"].clone(),
            envelope_code(v),
        )
    };
    let base = shape(&p.call_tool("nas_frobnicate", json!({})));
    for tool in acc::mcp_common::M32_TOOLS {
        let r = p.call_tool(tool, json!({"name": "pool1", "dry_run": true}));
        assert_eq!(shape(&r), base, "{tool}: {r}");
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

#[test]
fn j14_doctor_on_home_4bay_degraded_fails_three_rows_exit_21_without_a_repair_command() {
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
    // §9: the repair command is suggested only once `storage.pool.repair`
    // is registered (M3-2); at M3-1 the row only says a disk is needed.
    let pool = row(&d.env, "storage.pool.health");
    assert_eq!(pool["suggestion"]["commands"], json!([]), "{pool}");
    assert!(!pool.to_string().contains("pool repair"), "{pool}");
    assert!(root.snapshot() == snap, "doctor wrote");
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

/// J12: a batch-2 write before the commit point is migrated with the rest;
/// one after it is refused as newer.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_writer_before_the_migrate_is_kept_and_after_it_is_newer() {
    let root = Root::new("m31-j12w");
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    for round in 0..4 {
        let name = format!("w{round}");
        let lock = root.hold_state_lock();
        let create = ["share", "create", name.as_str(), "--volume", "volume1"];
        let b2_first = round % 2 == 0;
        let mut kids = Vec::new();
        let spawn_b2 = || b2_spawn(&root.state(), &create);
        if b2_first {
            kids.push(spawn_b2());
            kids.push(nas_spawn(&root.state(), &["migrate"]));
        } else {
            kids.push(nas_spawn(&root.state(), &["migrate"]));
            kids.push(spawn_b2());
        }
        lock.release_after_children_queue(&mut kids, Duration::from_millis(400));
        let mut runs: Vec<acc::Run> = kids.into_iter().map(nas_wait).collect();
        let (w, m) = if b2_first {
            (runs.remove(0), runs.remove(0))
        } else {
            let m = runs.remove(0);
            (runs.remove(0), m)
        };
        assert_eq!(m.code, 0, "round {round}: {}", m.env);
        let wrote = w.code == 0;
        if !wrote {
            assert!(
                matches!(w.err_code(), "E_STATE_VERSION" | "E_BUSY"),
                "round {round}: {}",
                w.env
            );
        }
        assert_eq!(root.share_names().contains(&name), wrote, "round {round}");
        assert_eq!(root.schema(), CURRENT_SCHEMA);
        assert_eq!(migrate_line_count(&root), 1, "round {round}");
        let v = nas(&root.state(), &["audit", "verify"]);
        assert_eq!(v.env["data"]["status"], json!("complete"), "{}", v.env);
        if round == 0 {
            // Later rounds start from v3: the batch-2 writer is newer.
            assert_b2_refuses_newer(&root, &create);
        }
    }
}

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
