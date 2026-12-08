//! X3-01b: the M3-2 cross-process gates through the real `nas` / `nas-mcp`
//! binaries (ADR-003 §12), the `cargo xtask accept` group "M3-2".
//!
//! - J2: `storage.pool.repair` end to end (degraded, repairing, healthy), the
//!   replayed token on a valid and on a pending chain tail, `audit_append`
//!   failure at the start.
//! - J3b: what a running repair (or a SMART test) blocks; a token redeemed
//!   into a busy resource.
//! - J6: a failed and a cancelled repair, then a successful second one.
//! - J7b: `state_persist`, `audit_append`, `audit_flush` at start, settle and
//!   cancel of a repair, every tail, both recoveries.
//! - J8b: the four destructive dry-runs change no byte.
//! - J9: the references between volume, share, pool and the tokens' bases;
//!   corrupt fixtures.
//! - J10: the same ordered facts in the ConPTY prompt, `nas approve` and the
//!   elicitation prompt; a different `JOB_SECS` is `state_changed`.
//! - J11b: the M3-2 tool table and the denials.
//! - J14: doctor on repairing and on a failed pool (volume crashed).
//! - J18: a terminal Job pointing at a deleted resource.
//!
//! J16 (skills) is `h_skills.rs`, J17 the G/H suites; see
//! `docs/design/X3-01b-evidence.md`.
//!
//! Race-free by construction: every process is started by the test and its
//! own reply is what is asserted.

mod acc;

use std::time::{Duration, Instant};

use acc::high::{
    ADMIN, CURRENT_SCHEMA, approve_ok, json_lines, payload_of, raw_lines, unconfirmed,
    warning_codes, warning_message,
};
use acc::{Root, envelope, nas, nas_env};
use serde_json::{Value, json};

const JOB_SECS: &str = "NASONE_MOCK_JOB_SECS";
const FAULT: &str = "NASONE_MOCK_FAULT";

type Run = acc::Run;

/// `storage pool repair pool1 --disk disk4` on `home-4bay-degraded`.
const REPAIR: [&str; 6] = ["storage", "pool", "repair", "pool1", "--disk", "disk4"];

fn seeded(tag: &str, seed: &str) -> Root {
    let r = Root::new(tag);
    r.config(ADMIN);
    let i = nas(&r.state(), &["init", "--seed", seed]);
    assert_eq!(i.code, 0, "{}", i.env);
    assert_eq!(r.schema(), CURRENT_SCHEMA);
    r
}

fn run(root: &Root, args: &[&str], env: &[(&str, &str)]) -> Run {
    nas_env(&root.state(), args, env)
}

fn ok(root: &Root, args: &[&str]) -> Run {
    let r = run(root, args, &[]);
    assert_eq!(r.code, 0, "{args:?}: {}", r.env);
    r
}

fn with<'a>(args: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
    let mut a = args.to_vec();
    a.extend_from_slice(extra);
    a
}

fn dry(root: &Root, args: &[&str], env: &[(&str, &str)]) -> Run {
    run(root, &with(args, &["--dry-run"]), env)
}

/// A dry-run that succeeds; returns its token. Writes nothing.
fn issue(root: &Root, args: &[&str], env: &[(&str, &str)]) -> String {
    let before = root.snapshot();
    let r = dry(root, args, env);
    assert_eq!(r.code, 0, "dry-run {args:?}: {}", r.env);
    assert_eq!(r.env["dry_run"], json!(true), "{}", r.env);
    assert!(root.snapshot() == before, "a dry-run wrote {args:?}");
    r.token()
}

/// Dry-run and the test approver: the token a third process may redeem.
fn ready(root: &Root, args: &[&str], env: &[(&str, &str)]) -> String {
    let t = issue(root, args, env);
    approve_ok(&root.state(), &t);
    t
}

fn redeem(root: &Root, args: &[&str], tok: &str, env: &[(&str, &str)]) -> Run {
    run(root, &with(args, &["--confirm-token", tok]), env)
}

/// dry-run, approve, redeem; the redemption's reply.
fn high(root: &Root, args: &[&str], env: &[(&str, &str)]) -> Run {
    let t = ready(root, args, env);
    redeem(root, args, &t, env)
}

fn high_ok(root: &Root, args: &[&str], env: &[(&str, &str)]) -> Run {
    let r = high(root, args, env);
    assert_eq!(r.code, 0, "{args:?}: {}", r.env);
    r
}

fn job_id(r: &Run) -> u64 {
    r.env["data"]["job"]["id"]
        .as_u64()
        .unwrap_or_else(|| panic!("no job id: {}", r.env))
}

/// Starts the repair of `pool1` with `disk4` for `secs` seconds.
fn start_repair(root: &Root, secs: &str) -> u64 {
    let r = high_ok(root, &REPAIR, &[(JOB_SECS, secs)]);
    assert_eq!(r.env["data"]["job"]["phase"], json!("running"), "{}", r.env);
    job_id(&r)
}

/// Starts a SMART test; returns the Job id.
fn start_smart(root: &Root, disk: &str, secs: &str) -> u64 {
    let r = run(
        root,
        &["storage", "smart", "test", disk, "--kind", "short"],
        &[(JOB_SECS, secs)],
    );
    assert_eq!(r.code, 0, "{}", r.env);
    job_id(&r)
}

/// `job settle` once the Job is due (polls, at most ~10 s).
fn settle(root: &Root, id: u64) -> Run {
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        let r = run(root, &["job", "settle", &id.to_string()], &[]);
        if r.code == 0 || Instant::now() > end {
            return r;
        }
        assert_eq!(r.env["error"]["details"]["reason"], json!("job_running"));
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn pool_status(root: &Root, pool: &str) -> String {
    let r = ok(root, &["storage", "pool", "get", pool]);
    r.env["data"]["pool"]["status"]
        .as_str()
        .expect("status")
        .to_owned()
}

fn job_events(root: &Root) -> Vec<(u64, String)> {
    root.audit_lines()
        .iter()
        .filter(|l| !l["job"].is_null())
        .map(|l| {
            (
                l["job"]["id"].as_u64().unwrap_or(0),
                l["job"]["event"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect()
}

fn assert_complete(root: &Root, what: &str) {
    let v = nas(&root.state(), &["audit", "verify"]);
    assert_eq!(v.code, 0, "{what}: {}", v.env);
    assert_eq!(
        v.env["data"]["status"],
        json!("complete"),
        "{what}: {}",
        v.env
    );
}

fn assert_partial(r: &Run, what: &str) {
    assert_eq!(r.err_code(), "E_PARTIAL", "{what}: {}", r.env);
    assert_eq!(r.code, 10, "{what}: {}", r.env);
    assert_eq!(
        r.env["error"]["retryable"],
        json!(false),
        "{what}: {}",
        r.env
    );
    assert_eq!(
        r.env["error"]["details"]["committed"],
        json!(true),
        "{what}: {}",
        r.env
    );
}

fn assert_busy(r: &Run, job: u64, what: &str) {
    assert_eq!(r.code, 4, "{what}: {}", r.env);
    assert_eq!(r.err_code(), "E_CONFLICT", "{what}: {}", r.env);
    assert_eq!(r.reason(), "resource_busy", "{what}: {}", r.env);
    assert_eq!(
        r.env["error"]["details"]["job_id"],
        json!(job),
        "{what}: {}",
        r.env
    );
}

// ---------------------------------------------------------------------------
// state.json readers
// ---------------------------------------------------------------------------

fn by<'a>(doc: &'a Value, list: &str, key: &str, want: &Value) -> &'a Value {
    doc[list]
        .as_array()
        .unwrap_or_else(|| panic!("no {list}"))
        .iter()
        .find(|x| &x[key] == want)
        .unwrap_or_else(|| panic!("no {list} with {key} = {want}"))
}

fn disk_uid(doc: &Value, id: &str) -> u64 {
    by(doc, "disks", "id", &json!(id))["uid"].as_u64().unwrap()
}

fn pool_disks(doc: &Value, name: &str) -> Vec<u64> {
    by(doc, "pools", "name", &json!(name))["disks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u.as_u64().unwrap())
        .collect()
}

/// The membership relations of `doc` are two-way: every member of a pool
/// names the pool, every disk that names a pool is a member, every volume
/// names an existing pool, and no uid repeats.
fn assert_membership(doc: &Value, what: &str) {
    let pools = doc["pools"].as_array().unwrap();
    let disks = doc["disks"].as_array().unwrap();
    for p in pools {
        for u in p["disks"].as_array().unwrap() {
            let d = by(doc, "disks", "uid", u);
            assert_eq!(d["pool"], p["uid"], "{what}: member {u} of {p}");
        }
    }
    for d in disks {
        if let Some(pu) = d.get("pool").filter(|v| !v.is_null()) {
            let p = by(doc, "pools", "uid", pu);
            assert!(
                p["disks"].as_array().unwrap().contains(&d["uid"]),
                "{what}: {d} names {p} but is not a member"
            );
        }
    }
    for v in doc["volumes"].as_array().unwrap() {
        by(doc, "pools", "uid", &v["pool"]);
    }
    let mut uids: Vec<u64> = ["disks", "pools", "volumes", "shares", "users", "groups"]
        .iter()
        .flat_map(|k| doc[*k].as_array().unwrap().iter())
        .map(|x| x["uid"].as_u64().unwrap())
        .collect();
    let n = uids.len();
    uids.sort_unstable();
    uids.dedup();
    assert_eq!(uids.len(), n, "{what}: a uid repeats");
}

/// What a repair never touches: volumes, shares, users, groups, permissions.
fn assert_untouched_by_repair(before: &Value, after: &Value, what: &str) {
    for k in ["volumes", "shares", "users", "groups", "permissions"] {
        assert_eq!(before[k], after[k], "{what}: {k}");
    }
    let (pb, pa) = (
        by(before, "pools", "name", &json!("pool1")),
        by(after, "pools", "name", &json!("pool1")),
    );
    for k in ["uid", "name", "raid", "size_bytes"] {
        assert_eq!(pb[k], pa[k], "{what}: pool {k}");
    }
    let ids = |d: &Value| -> Vec<(Value, Value, Value, Value, Value)> {
        d["disks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| {
                (
                    x["uid"].clone(),
                    x["id"].clone(),
                    x["slot"].clone(),
                    x["serial"].clone(),
                    x["size_bytes"].clone(),
                )
            })
            .collect()
    };
    assert_eq!(ids(before), ids(after), "{what}: disk uid/id/slot/serial");
}

/// A share with a permission on the repaired volume, so "share and
/// permission unchanged" means something.
fn populate(root: &Root) {
    ok(root, &["share", "create", "media", "--volume", "volume1"]);
    ok(root, &["user", "create", "alice"]);
    high_ok(
        root,
        &[
            "share",
            "permission",
            "set",
            "media",
            "--principal-kind",
            "user",
            "--principal",
            "alice",
            "--access",
            "rw",
        ],
        &[],
    );
}

// ===========================================================================
// J2
// ===========================================================================

#[test]
fn j2_repair_goes_degraded_repairing_healthy_and_a_replayed_token_adds_one_refusal_line() {
    let root = seeded("x301b-j2", "home-4bay-degraded");
    populate(&root);
    let before = root.state_doc();
    assert_membership(&before, "before");
    assert_eq!(pool_status(&root, "pool1"), "degraded");
    let failed = disk_uid(&before, "disk2");
    let spare = disk_uid(&before, "disk4");
    let order = pool_disks(&before, "pool1");
    let slot = order.iter().position(|u| *u == failed).expect("slot");

    let env = [(JOB_SECS, "1")];
    let tok = ready(&root, &REPAIR, &env);
    let approved = root.revision();
    let started = redeem(&root, &REPAIR, &tok, &env);
    assert_eq!(started.code, 0, "{}", started.env);
    let id = job_id(&started);
    assert_eq!(started.env["data"]["job"]["phase"], json!("running"));
    assert_eq!(root.revision(), approved + 1);

    // Repairing: the spare took the failed member's RAID slot at once.
    assert_eq!(pool_status(&root, "pool1"), "repairing");
    let mid = root.state_doc();
    assert_membership(&mid, "repairing");
    assert_untouched_by_repair(&before, &mid, "repairing");
    let mut want = order.clone();
    want[slot] = spare;
    assert_eq!(pool_disks(&mid, "pool1"), want, "the spare is in the slot");
    assert_eq!(
        by(&mid, "disks", "uid", &json!(spare))["status"],
        json!("rebuilding")
    );
    assert_eq!(mid["jobs"][0]["repair"]["slot"], json!(slot));

    // The same token again while the tail is valid: replayed, one new
    // refusal line, no new revision.
    let pre = root.files();
    let again = redeem(&root, &REPAIR, &tok, &env);
    again.assert_refused("E_PLAN_INVALID", "replayed");
    let post = root.files();
    let added = json_lines(&post.appended_since(&pre));
    assert_eq!(added.len(), 1, "{added:?}");
    assert_eq!(added[0]["kind"], json!("refusal"));
    assert_eq!(added[0]["reason"], json!("replayed"));
    assert_eq!(added[0]["capability"], json!("storage.pool.repair"));
    assert!(
        !warning_codes(&again.env).contains(&"W_REFUSAL_NOT_RECORDED".to_owned()),
        "{}",
        again.env
    );
    assert_eq!(root.revision(), approved + 1);
    assert_eq!(
        root.state_doc()["jobs"],
        mid["jobs"],
        "the replay did not touch the Job"
    );

    // Settled: healthy, spare in its slot, the failed disk out, the rest as before.
    let s = settle(&root, id);
    assert_eq!(s.code, 0, "{}", s.env);
    assert_eq!(s.env["data"]["job"]["phase"], json!("succeeded"));
    assert_eq!(pool_status(&root, "pool1"), "healthy");
    let after = root.state_doc();
    assert_membership(&after, "healthy");
    assert_untouched_by_repair(&before, &after, "healthy");
    assert_eq!(pool_disks(&after, "pool1"), want);
    assert_eq!(
        by(&after, "disks", "uid", &json!(spare))["status"],
        json!("in_pool")
    );
    assert_eq!(
        by(&after, "disks", "uid", &json!(failed))["status"],
        json!("failed")
    );
    assert!(
        by(&after, "disks", "uid", &json!(failed))
            .get("pool")
            .is_none_or(Value::is_null)
    );
    assert_eq!(root.revision(), approved + 2);
    assert_complete(&root, "J2");
    assert_eq!(
        job_events(&root),
        [(id, "started".to_owned()), (id, "succeeded".to_owned())]
    );
}

#[test]
fn j2_audit_append_failure_at_the_start_is_e_partial_the_job_exists_the_nonce_is_spent_and_the_ledger_entry_is_gone()
 {
    let root = seeded("x301b-j2f", "home-4bay-degraded");
    let tok = ready(&root, &REPAIR, &[(JOB_SECS, "3600")]);
    let nonce = payload_of(&tok)["nonce"]
        .as_str()
        .expect("nonce")
        .to_owned();
    let pre = root.state_doc();
    assert_eq!(pre["approvals"].as_array().unwrap().len(), 1, "approved");
    assert!(!pre["consumed_nonces"].to_string().contains(&nonce));
    let lines0 = root.audit_lines().len();

    let r = redeem(
        &root,
        &REPAIR,
        &tok,
        &[(JOB_SECS, "3600"), (FAULT, "audit_append")],
    );
    assert_partial(&r, "start");
    let doc = root.state_doc();
    assert_eq!(doc["jobs"].as_array().unwrap().len(), 1, "the Job exists");
    assert_eq!(doc["jobs"][0]["phase"], json!("running"));
    assert!(
        doc["consumed_nonces"].to_string().contains(&nonce),
        "the nonce is consumed"
    );
    assert_eq!(doc["approvals"], json!([]), "the ledger entry is removed");
    assert_eq!(root.audit_lines().len(), lines0, "the line is not on disk");
    assert_eq!(pool_status(&root, "pool1"), "repairing");
    let owed = json_lines(&unconfirmed(&root));
    assert_eq!(owed.last().unwrap()["job"]["event"], json!("started"));

    // The same token on the pending tail: replayed, nothing written, the
    // refusal is announced as not recorded.
    let pending = root.files();
    let again = redeem(&root, &REPAIR, &tok, &[(JOB_SECS, "3600")]);
    again.assert_refused("E_PLAN_INVALID", "replayed");
    let w = warning_message(&again.env, "W_REFUSAL_NOT_RECORDED").expect("warning");
    assert!(w.starts_with("audit_tail_pending"), "{w}");
    assert_eq!(root.files(), pending, "a replay on a pending tail wrote");

    let rep = nas(&root.state(), &["audit", "repair"]);
    assert_eq!(rep.code, 0, "{}", rep.env);
    assert_complete(&root, "after repair");
    assert_eq!(job_events(&root).len(), 1);
}

// ===========================================================================
// J3b
// ===========================================================================

#[test]
fn j3b_during_a_repair_the_conflicting_requests_are_resource_busy_and_share_create_succeeds() {
    let root = seeded("x301b-j3b", "home-4bay-degraded");
    let id = start_repair(&root, "3600");
    let snap = root.snapshot();
    // Busy wins over `pool_in_use`: the pool still has a volume.
    for (what, args) in [
        (
            "pool delete (volume on it)",
            vec!["storage", "pool", "delete", "pool1", "--dry-run"],
        ),
        (
            "volume create",
            vec![
                "storage",
                "volume",
                "create",
                "v2",
                "--pool",
                "pool1",
                "--size-bytes",
                "1000",
            ],
        ),
        (
            "volume delete",
            vec!["storage", "volume", "delete", "volume1", "--dry-run"],
        ),
        (
            "smart test, member disk1",
            vec!["storage", "smart", "test", "disk1", "--kind", "short"],
        ),
        (
            "smart test, failed member disk2",
            vec!["storage", "smart", "test", "disk2", "--kind", "short"],
        ),
        (
            "smart test, member disk3",
            vec!["storage", "smart", "test", "disk3", "--kind", "short"],
        ),
        (
            "smart test, replacement disk4",
            vec!["storage", "smart", "test", "disk4", "--kind", "short"],
        ),
        (
            "a second repair",
            vec![
                "storage",
                "pool",
                "repair",
                "pool1",
                "--disk",
                "disk4",
                "--dry-run",
            ],
        ),
        (
            "pool create on the replacement disk",
            vec![
                "storage",
                "pool",
                "create",
                "p2",
                "--raid",
                "basic",
                "--disks",
                "disk4",
                "--dry-run",
            ],
        ),
    ] {
        let r = run(&root, &args, &[]);
        assert_busy(&r, id, what);
        assert!(root.snapshot() == snap, "{what} wrote");
    }
    // A share on the repaired volume is not blocked.
    let s = run(
        &root,
        &["share", "create", "s2", "--volume", "volume1"],
        &[],
    );
    assert_eq!(s.code, 0, "{}", s.env);
    assert_eq!(root.share_names(), ["s2"]);
    assert_complete(&root, "J3b");
}

#[test]
fn j3b_a_smart_test_on_the_replacement_blocks_the_repair_and_one_on_an_unused_disk_blocks_pool_create()
 {
    let root = seeded("x301b-j3b-r", "home-4bay-degraded");
    let smart = start_smart(&root, "disk4", "3600");
    let snap = root.snapshot();
    assert_busy(&dry(&root, &REPAIR, &[]), smart, "repair on a tested disk");
    assert!(root.snapshot() == snap);

    let root = seeded("x301b-j3b-p", "bare-4bay");
    let smart = start_smart(&root, "disk1", "3600");
    let snap = root.snapshot();
    let create = [
        "storage", "pool", "create", "pa", "--raid", "raid1", "--disks", "disk1", "--disks",
        "disk2",
    ];
    assert_busy(
        &dry(&root, &create, &[]),
        smart,
        "pool create on a tested disk",
    );
    assert!(root.snapshot() == snap);
    // Other unused disks are free.
    let free = [
        "storage", "pool", "create", "pb", "--raid", "raid1", "--disks", "disk3", "--disks",
        "disk4",
    ];
    assert_eq!(dry(&root, &free, &[]).code, 0);
}

#[test]
fn j3b_a_token_redeemed_into_a_busy_resource_stays_unspent_and_is_judged_anew_once_the_job_is_terminal()
 {
    for terminal in ["cancel", "settle"] {
        let root = seeded(&format!("x301b-j3b-t-{terminal}"), "home-4bay-degraded");
        let tok = ready(&root, &REPAIR, &[]);
        let secs = if terminal == "cancel" { "3600" } else { "0" };
        let smart = start_smart(&root, "disk4", secs);
        let before = root.files();
        let doc0 = root.state_doc();

        // Running (or due but unsettled): busy, nothing spent, no refusal line.
        let r = redeem(&root, &REPAIR, &tok, &[]);
        assert_busy(&r, smart, terminal);
        assert_eq!(root.files(), before, "{terminal}: busy redemption wrote");
        let doc = root.state_doc();
        assert_eq!(doc["approvals"], doc0["approvals"], "the approval stays");
        assert_eq!(doc["consumed_nonces"], doc0["consumed_nonces"]);
        assert!(
            root.audit_lines()
                .iter()
                .all(|l| l["kind"] != json!("refusal")),
            "{terminal}: no refusal line"
        );

        // Terminal: the token is judged again against the changed disk.
        let t = if terminal == "cancel" {
            run(&root, &["job", "cancel", &smart.to_string()], &[])
        } else {
            settle(&root, smart)
        };
        assert_eq!(t.code, 0, "{}", t.env);
        let r = redeem(&root, &REPAIR, &tok, &[]);
        r.assert_refused("E_PLAN_STALE", "state_changed");
        // A fresh plan on the new state starts the repair.
        let started = high(&root, &REPAIR, &[]);
        assert_eq!(started.code, 0, "{terminal}: {}", started.env);
        assert_eq!(pool_status(&root, "pool1"), "repairing");
    }
}

// ===========================================================================
// J6
// ===========================================================================

#[test]
fn j6_a_failed_and_a_cancelled_repair_restore_the_pool_and_a_second_repair_succeeds() {
    for how in ["failed", "cancelled"] {
        let root = seeded(&format!("x301b-j6-{how}"), "home-4bay-degraded");
        populate(&root);
        let before = root.state_doc();
        let (secs, expect) = if how == "failed" {
            ("0", "failed")
        } else {
            ("3600", "cancelled")
        };
        let id = start_repair(&root, secs);
        assert_eq!(pool_status(&root, "pool1"), "repairing", "{how}");
        let r = if how == "failed" {
            run(
                &root,
                &["job", "settle", &id.to_string()],
                &[(FAULT, "job_fail")],
            )
        } else {
            run(&root, &["job", "cancel", &id.to_string()], &[])
        };
        assert_eq!(r.code, 0, "{how}: {}", r.env);
        assert_eq!(r.env["ok"], json!(true), "{how}: {}", r.env);
        assert_eq!(r.env["data"]["job"]["phase"], json!(expect), "{how}");

        let after = root.state_doc();
        assert_membership(&after, how);
        assert_eq!(pool_status(&root, "pool1"), "degraded", "{how}");
        for k in [
            "pools",
            "disks",
            "volumes",
            "shares",
            "users",
            "permissions",
        ] {
            assert_eq!(after[k], before[k], "{how}: {k} is as before the repair");
        }
        // Occupation released: the Job holds nothing, and a SMART test on
        // the replacement and on a member starts.
        let pool = ok(&root, &["storage", "pool", "get", "pool1"]);
        assert!(
            pool.env["data"]["pool"]
                .get("job_id")
                .is_none_or(Value::is_null)
        );
        for d in ["disk4", "disk1"] {
            let id = start_smart(&root, d, "3600");
            let c = run(&root, &["job", "cancel", &id.to_string()], &[]);
            assert_eq!(c.code, 0, "{how}: {}", c.env);
        }

        // Dry-run again, approve, redeem: the second repair succeeds.
        let second = high_ok(&root, &REPAIR, &[(JOB_SECS, "0")]);
        let id2 = job_id(&second);
        assert_ne!(id, id2);
        let s = settle(&root, id2);
        assert_eq!(s.env["data"]["job"]["phase"], json!("succeeded"), "{how}");
        assert_eq!(pool_status(&root, "pool1"), "healthy", "{how}");
        assert_membership(&root.state_doc(), how);
        assert_complete(&root, how);
        let events = job_events(&root);
        assert_eq!(events[0], (id, "started".to_owned()));
        assert!(
            events.contains(&(id2, "succeeded".to_owned())),
            "{events:?}"
        );
    }
}

// ===========================================================================
// J7b: after-commit failures of start, settle and cancel of a repair
// ===========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Start,
    Settle,
    Cancel,
}

const OPS: [Op; 3] = [Op::Start, Op::Settle, Op::Cancel];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tail {
    /// `audit_append` fault: the line is missing.
    Missing,
    /// The file ends in the middle of the line.
    Half,
    /// `audit_flush` fault: the line is whole.
    Complete,
    /// A pending tail from an earlier commit, then the op commits for real.
    PendingThenCommit,
    /// A pending tail, then the op's append fails too.
    PendingThenFault,
}

const TAILS: [Tail; 5] = [
    Tail::Missing,
    Tail::Half,
    Tail::Complete,
    Tail::PendingThenCommit,
    Tail::PendingThenFault,
];

struct Scene {
    root: Root,
    /// The approved token a start redeems.
    token: Option<String>,
    /// The repair Job (known after a start).
    job: Option<u64>,
}

fn scene(tag: &str, op: Op) -> Scene {
    let root = seeded(tag, "home-4bay-degraded");
    let (token, job) = match op {
        Op::Start => (Some(ready(&root, &REPAIR, &[(JOB_SECS, "3600")])), None),
        Op::Settle => (None, Some(start_repair(&root, "0"))),
        Op::Cancel => (None, Some(start_repair(&root, "3600"))),
    };
    Scene { root, token, job }
}

fn op_run(s: &Scene, op: Op, fault: Option<&str>) -> Run {
    let mut env: Vec<(&str, &str)> = Vec::new();
    if let Some(f) = fault {
        env.push((FAULT, f));
    }
    match op {
        Op::Start => {
            env.push((JOB_SECS, "3600"));
            redeem(&s.root, &REPAIR, s.token.as_ref().unwrap(), &env)
        }
        Op::Settle => run(
            &s.root,
            &["job", "settle", &s.job.unwrap().to_string()],
            &env,
        ),
        Op::Cancel => run(
            &s.root,
            &["job", "cancel", &s.job.unwrap().to_string()],
            &env,
        ),
    }
}

fn op_event(op: Op) -> &'static str {
    match op {
        Op::Start => "started",
        Op::Settle => "succeeded",
        Op::Cancel => "cancelled",
    }
}

fn expected_phase(op: Op) -> &'static str {
    match op {
        Op::Start => "running",
        Op::Settle => "succeeded",
        Op::Cancel => "cancelled",
    }
}

/// What the committed op leaves the pool as (a start is repairing, a settled
/// repair healthy, a cancelled one degraded again).
fn expected_pool(op: Op) -> &'static str {
    match op {
        Op::Start => "repairing",
        Op::Settle => "healthy",
        Op::Cancel => "degraded",
    }
}

fn phase_of(root: &Root, id: u64) -> String {
    let g = ok(root, &["job", "get", &id.to_string()]);
    g.env["data"]["job"]["phase"].as_str().unwrap().to_owned()
}

/// The pending tail an earlier committed `user create` leaves: the user is
/// not part of any repair basis, so a token issued before it stays valid.
fn pending_user(s: &Scene, what: &str) {
    let r = run(
        &s.root,
        &["user", "create", "p1"],
        &[(FAULT, "audit_append")],
    );
    assert_partial(&r, what);
}

/// One scenario up to (not including) the recovery; returns the Job id, the
/// audit lines before the op and the extra lines the pending commit owes.
fn faulted(s: &mut Scene, op: Op, tail: Tail, what: &str) -> (u64, usize, usize) {
    let base_lines = s.root.audit_lines().len();
    let rev = s.root.revision();
    let mut extra: usize = 0;
    let rev_extra = |e: usize| rev + e as u64 + 1;
    if matches!(tail, Tail::PendingThenCommit | Tail::PendingThenFault) {
        pending_user(s, what);
        extra = 1;
        assert!(
            s.root.audit_lines().len() == base_lines,
            "{what}: the pending line is not on disk"
        );
    }
    let fault = match tail {
        Tail::Missing | Tail::PendingThenFault => Some("audit_append"),
        Tail::Complete => Some("audit_flush"),
        Tail::Half | Tail::PendingThenCommit => None,
    };
    let pre = s.root.files();
    let r = op_run(s, op, fault);
    if fault.is_some() {
        assert_partial(&r, what);
        assert_eq!(
            r.env["error"]["details"]["revision"],
            json!(rev_extra(extra)),
            "{what}: E_PARTIAL names the committed revision: {}",
            r.env
        );
    } else {
        assert_eq!(r.code, 0, "{what}: {}", r.env);
    }
    if op == Op::Start {
        // The Job id comes from the persisted state (the committed bytes),
        // before any restart read or snapshot, not from the start reply.
        let doc = s.root.state_doc();
        let jobs = doc["jobs"].as_array().expect("jobs");
        assert_eq!(jobs.len(), 1, "{what}: the start committed one Job");
        let id = jobs[0]["id"].as_u64().expect("persisted job id");
        if let Some(from_reply) = r.env["data"]["job"]["id"].as_u64() {
            assert_eq!(from_reply, id, "{what}: the reply names the stored Job");
        }
        s.job = Some(id);
    }
    assert_eq!(s.root.revision(), rev_extra(extra), "{what}: committed");
    // The actual tail bytes the op left, before any restart query.
    let id = s.job.unwrap();
    let appended = s.root.files().appended_since(&pre);
    let op_line = |line: &Value| {
        assert_eq!(line["kind"], json!("commit"), "{what}: {line}");
        assert_eq!(
            line["job"],
            json!({ "id": id, "event": op_event(op) }),
            "{what}"
        );
        assert_eq!(line["revision"], json!(rev_extra(extra)), "{what}");
    };
    let pending = unconfirmed(&s.root);
    match tail {
        Tail::Missing | Tail::PendingThenFault => {
            assert!(appended.is_empty(), "{what}: {} bytes", appended.len());
            let owed = json_lines(&pending);
            op_line(owed.last().expect("owed line"));
            assert_eq!(owed.len(), 1 + extra, "{what}: owed lines");
        }
        Tail::Complete => {
            assert_eq!(raw_lines(&appended).len(), 1, "{what}");
            assert!(appended.ends_with(b"\n"), "{what}");
            assert!(pending.ends_with(&appended), "{what}: the committed bytes");
            op_line(&json_lines(&appended)[0]);
        }
        Tail::PendingThenCommit => {
            let lines = json_lines(&appended);
            assert_eq!(raw_lines(&appended).len(), 2, "{what}");
            assert_eq!(lines[0]["input"]["name"], json!("p1"), "{what}");
            op_line(&lines[1]);
        }
        Tail::Half => {
            assert_eq!(raw_lines(&appended).len(), 1, "{what}");
            op_line(&json_lines(&appended)[0]);
            let full = appended.clone();
            let bytes = s.root.files().audit.unwrap();
            let cut = pre.audit_bytes().len() + full.len() / 2;
            std::fs::write(s.root.audit(), &bytes[..cut]).unwrap();
            let half = s.root.files().appended_since(&pre);
            assert_eq!(half, full[..full.len() / 2], "{what}");
            assert!(!half.contains(&b'\n'), "{what}");
        }
    }
    (id, base_lines, extra)
}

#[test]
fn j7b_after_commit_failures_of_a_repair_are_e_partial_and_every_tail_recovers_by_repair_or_the_next_commit()
 {
    for op in OPS {
        for tail in TAILS {
            for by_repair in [true, false] {
                let what = format!(
                    "{op:?}/{tail:?}/{}",
                    if by_repair { "repair" } else { "commit" }
                );
                let mut s = scene(&format!("x301b-j7b-{op:?}-{tail:?}-{by_repair}"), op);
                let (id, base_lines, extra) = faulted(&mut s, op, tail, &what);
                let root = &s.root;

                // A restart: fresh CLI and MCP processes agree on the committed
                // Job and pool, and these reads leave the tail as it was.
                let tail_bytes = root.files();
                assert_eq!(phase_of(root, id), expected_phase(op), "{what}");
                assert_eq!(pool_status(root, "pool1"), expected_pool(op), "{what}");
                let mut p = acc::spawn_mcp_env(&root.state(), &[], &[]);
                let g = envelope(&p.call_tool("nas_job_get", json!({ "id": id })));
                assert_eq!(g["ok"], json!(true), "{what}: {g}");
                assert_eq!(
                    g["data"]["job"]["phase"],
                    json!(expected_phase(op)),
                    "{what}"
                );
                acc::mcp_finish(p);
                assert_eq!(root.files(), tail_bytes, "{what}: a read touched the tail");

                // A re-settle / re-cancel of a terminal Job writes nothing.
                if op != Op::Start {
                    let before = root.files();
                    let again = ok(
                        root,
                        &[
                            "job",
                            if op == Op::Settle { "settle" } else { "cancel" },
                            &id.to_string(),
                        ],
                    );
                    assert_eq!(again.env["data"]["job"]["phase"], json!(expected_phase(op)));
                    assert_eq!(root.files(), before, "{what}: a re-run wrote");
                }

                let before = root.files();
                let committed_lines = if by_repair {
                    let r = ok(root, &["audit", "repair"]);
                    assert_eq!(r.env["ok"], json!(true), "{what}");
                    assert_eq!(
                        root.files().state,
                        before.state,
                        "{what}: repair keeps the state"
                    );
                    base_lines + 1 + extra
                } else {
                    ok(root, &["share", "create", "nextc", "--volume", "volume1"]);
                    base_lines + 1 + extra + 1
                };
                assert_eq!(
                    root.audit_lines().len(),
                    committed_lines,
                    "{what}: exactly one line per event"
                );
                assert_complete(root, &what);
                let mut want: Vec<(u64, String)> = Vec::new();
                if op != Op::Start {
                    want.push((id, "started".to_owned()));
                }
                want.push((id, op_event(op).to_owned()));
                assert_eq!(job_events(root), want, "{what}");
                assert_eq!(phase_of(root, id), expected_phase(op), "{what}");
                assert_eq!(pool_status(root, "pool1"), expected_pool(op), "{what}");
            }
        }
    }
}

/// Before the commit point (`state_persist`) nothing changes, not even with a
/// pending tail: state, audit, nonce, approval and occupation stay byte for
/// byte; the same request then succeeds.
#[test]
fn j7b_state_persist_before_the_commit_point_changes_no_byte_and_the_retry_commits() {
    for op in OPS {
        for pending in [false, true] {
            let what = format!("{op:?}/pending={pending}");
            let mut s = scene(&format!("x301b-j7bsp-{op:?}-{pending}"), op);
            if pending {
                pending_user(&s, &what);
            }
            let snap = s.root.snapshot();
            let files = s.root.files();
            let r = op_run(&s, op, Some("state_persist"));
            assert_eq!(r.env["ok"], json!(false), "{what}: {}", r.env);
            assert_ne!(r.err_code(), "E_PARTIAL", "{what}: {}", r.env);
            assert!(s.root.snapshot() == snap, "{what}: bytes changed");
            assert_eq!(s.root.files(), files, "{what}");
            if op == Op::Start {
                assert_eq!(s.root.state_doc()["approvals"].as_array().unwrap().len(), 1);
                assert_eq!(s.root.state_doc()["consumed_nonces"], json!([]));
            }
            // Nothing was half done: a plain retry commits.
            let r = op_run(&s, op, None);
            assert_eq!(r.code, 0, "{what}: retry: {}", r.env);
            if op == Op::Start {
                s.job = Some(job_id(&r));
            }
            assert_eq!(
                phase_of(&s.root, s.job.unwrap()),
                expected_phase(op),
                "{what}"
            );
            assert_eq!(pool_status(&s.root, "pool1"), expected_pool(op), "{what}");
            assert_complete(&s.root, &what);
        }
    }
}

/// A lost reply is not an `E_PARTIAL`: the caller finds the Job through
/// `job.list` with `state = all` (§6.7); the token is replayed, a new plan is
/// `resource_busy` naming the Job.
#[test]
fn j7b_a_lost_start_reply_is_found_through_job_list_state_all_and_is_not_resent() {
    let root = seeded("x301b-j7blost", "home-4bay-degraded");
    let tok = ready(&root, &REPAIR, &[(JOB_SECS, "3600")]);
    let reply = redeem(&root, &REPAIR, &tok, &[(JOB_SECS, "3600")]);
    assert_eq!(reply.code, 0, "{}", reply.env);
    let id = job_id(&reply);
    drop(reply); // the reply is lost
    let l = ok(&root, &["job", "list", "--state", "all"]);
    let jobs = l.env["data"]["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 1, "{}", l.env);
    assert_eq!(jobs[0]["id"], json!(id));
    assert_eq!(jobs[0]["capability"], json!("storage.pool.repair"));
    assert_eq!(jobs[0]["input"], json!({"disk": "disk4", "name": "pool1"}));
    let again = redeem(&root, &REPAIR, &tok, &[(JOB_SECS, "3600")]);
    again.assert_refused("E_PLAN_INVALID", "replayed");
    assert_ne!(again.err_code(), "E_PARTIAL");
    assert_busy(&dry(&root, &REPAIR, &[(JOB_SECS, "3600")]), id, "resend");
}

// ===========================================================================
// J8b: the four destructive dry-runs write nothing
// ===========================================================================

/// The four destructive capabilities of M3-2 as dry-runs against `pool` /
/// `volume` / `disk`.
fn four_dry_runs(pool: &str, volume: &str, disk: &str, spare: &[&str]) -> Vec<Vec<String>> {
    let mut create = vec!["storage", "pool", "create", "pnew", "--raid", "basic"];
    for d in spare {
        create.push("--disks");
        create.push(d);
    }
    vec![
        create.iter().map(|s| (*s).to_owned()).collect(),
        ["storage", "pool", "delete", pool]
            .map(str::to_owned)
            .to_vec(),
        ["storage", "pool", "repair", pool, "--disk", disk]
            .map(str::to_owned)
            .to_vec(),
        ["storage", "volume", "delete", volume]
            .map(str::to_owned)
            .to_vec(),
    ]
}

/// One destructive capability of M3-2 on a fixture where its dry-run is
/// valid: (capability, seed, commands that shape the fixture, CLI args, MCP
/// tool and arguments).
struct J8b {
    cap: &'static str,
    seed: &'static str,
    setup: Vec<Vec<&'static str>>,
    args: Vec<&'static str>,
    tool: &'static str,
    mcp: Value,
}

fn j8b_cases() -> Vec<J8b> {
    vec![
        J8b {
            cap: "storage.pool.create",
            seed: "bare-4bay",
            setup: vec![],
            args: vec![
                "storage", "pool", "create", "pnew", "--raid", "raid1", "--disks", "disk2",
                "--disks", "disk3",
            ],
            tool: "nas_storage_pool_create",
            mcp: json!({"name": "pnew", "raid": "raid1", "disks": ["disk2", "disk3"]}),
        },
        J8b {
            cap: "storage.pool.delete",
            seed: "home-4bay",
            // A pool with no volume left: the delete plan is valid.
            setup: vec![vec!["storage", "volume", "delete", "volume1"]],
            args: vec!["storage", "pool", "delete", "pool1"],
            tool: "nas_storage_pool_delete",
            mcp: json!({"name": "pool1"}),
        },
        J8b {
            cap: "storage.pool.repair",
            seed: "home-4bay-degraded",
            setup: vec![],
            args: REPAIR.to_vec(),
            tool: "nas_storage_pool_repair",
            mcp: json!({"name": "pool1", "disk": "disk4"}),
        },
        J8b {
            cap: "storage.volume.delete",
            seed: "home-4bay",
            setup: vec![],
            args: vec!["storage", "volume", "delete", "volume1"],
            tool: "nas_storage_volume_delete",
            mcp: json!({"name": "volume1"}),
        },
    ]
}

/// Each of the four destructive capabilities, one by one, on a fixture where
/// it is valid and with a due, unsettled (unrelated) SMART Job present: the
/// dry-run succeeds with a plan and a token, through the CLI and through MCP,
/// and no byte of the root directory changes.
#[test]
fn j8b_each_destructive_dry_run_plans_and_changes_no_byte_with_a_due_unsettled_job_over_cli_and_mcp()
 {
    for (i, c) in j8b_cases().iter().enumerate() {
        let root = seeded(&format!("x301b-j8b-{i}"), c.seed);
        for s in &c.setup {
            high_ok(&root, s, &[]);
        }
        // An unrelated Job: a spare disk nothing here refers to.
        let spare = add_spare(&root, 5);
        let due = start_smart(&root, &spare, "0");
        let snap = root.snapshot();
        let files = root.files();

        // CLI.
        let r = dry(&root, &c.args, &[]);
        assert_eq!(r.code, 0, "{}: CLI dry-run: {}", c.cap, r.env);
        assert_eq!(r.env["ok"], json!(true), "{}: {}", c.cap, r.env);
        assert_eq!(r.env["dry_run"], json!(true), "{}: {}", c.cap, r.env);
        assert_eq!(r.env["capability"], json!(c.cap), "{}: {}", c.cap, r.env);
        let cli_tok = r.token();
        assert!(!cli_tok.is_empty(), "{}: empty token", c.cap);
        assert_eq!(
            payload_of(&cli_tok)["cap"],
            json!(c.cap),
            "{}: the token is for the capability",
            c.cap
        );
        assert!(root.snapshot() == snap, "{}: CLI dry-run wrote", c.cap);
        assert_eq!(root.files(), files, "{}: CLI dry-run wrote", c.cap);

        // MCP.
        let mut p = root.mcp(&["--max-risk", "admin"]);
        let mut args = c.mcp.clone();
        args["dry_run"] = json!(true);
        let e = envelope(&p.call_tool(c.tool, args));
        assert_eq!(e["ok"], json!(true), "{}: MCP dry-run: {e}", c.cap);
        assert_eq!(e["dry_run"], json!(true), "{}: {e}", c.cap);
        assert_eq!(e["capability"], json!(c.cap), "{}: {e}", c.cap);
        let mcp_tok = e["plan"]["confirmation"]["token"]
            .as_str()
            .unwrap_or_else(|| panic!("{}: MCP plan has no token: {e}", c.cap));
        assert!(!mcp_tok.is_empty(), "{}", c.cap);
        assert_eq!(
            token_facts(mcp_tok),
            token_facts(&cli_tok),
            "{}: CLI and MCP plan the same facts",
            c.cap
        );
        acc::mcp_finish(p);
        assert!(root.snapshot() == snap, "{}: MCP dry-run wrote", c.cap);
        assert_eq!(root.files(), files, "{}: MCP dry-run wrote", c.cap);

        // The Job is still due and unsettled; reading it writes nothing.
        let g = ok(&root, &["job", "get", &due.to_string()]);
        assert_eq!(g.env["data"]["job"]["phase"], json!("running"), "{}", c.cap);
        assert!(root.snapshot() == snap, "{}: job get wrote", c.cap);
    }

    // A due unsettled repair: the four are busy, byte for byte nothing.
    let root = seeded("x301b-j8b-repair", "home-4bay-degraded");
    let id = start_repair(&root, "0");
    let snap = root.snapshot();
    for a in four_dry_runs("pool1", "volume1", "disk4", &["disk4"]) {
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        assert_busy(&dry(&root, &a, &[]), id, &format!("{a:?}"));
        assert!(root.snapshot() == snap, "{a:?} wrote");
    }
}

// ===========================================================================
// J9
// ===========================================================================

/// Writes `doc` back to `state.json` (a test fixture, never a product path).
fn write_doc(root: &Root, doc: &Value) {
    std::fs::write(root.state_json(), serde_json::to_vec_pretty(doc).unwrap()).unwrap();
}

/// A fresh unused disk `disk<n>` in slot `n` (the seeds only have four).
fn add_spare(root: &Root, n: u64) -> String {
    let mut doc = root.state_doc();
    let mut d = by(&doc, "disks", "id", &json!("disk4")).clone();
    let id = format!("disk{n}");
    d["uid"] = doc["next_uid"].clone();
    d["id"] = json!(id);
    d["slot"] = json!(n);
    d["serial"] = json!(format!("MOCK-4BAY-0{n}"));
    d["status"] = json!("unused");
    d.as_object_mut().unwrap().remove("pool");
    doc["next_uid"] = json!(doc["next_uid"].as_u64().unwrap() + 1);
    doc["disks"].as_array_mut().unwrap().push(d);
    write_doc(root, &doc);
    id
}

fn assert_precondition(r: &Run, reason: &str, what: &str) {
    assert_eq!(r.code, 7, "{what}: {}", r.env);
    assert_eq!(r.err_code(), "E_PRECONDITION", "{what}: {}", r.env);
    assert_eq!(r.reason(), reason, "{what}: {}", r.env);
}

#[test]
fn j9_a_volume_with_a_permissioned_share_is_volume_in_use_until_the_share_goes_then_volume_and_pool_delete_in_order()
 {
    let root = seeded("x301b-j9a", "home-4bay");
    ok(
        &root,
        &[
            "storage",
            "volume",
            "create",
            "v2",
            "--pool",
            "pool1",
            "--size-bytes",
            "1000000000",
        ],
    );
    ok(&root, &["share", "create", "media", "--volume", "v2"]);
    ok(&root, &["user", "create", "alice"]);
    high_ok(
        &root,
        &[
            "share",
            "permission",
            "set",
            "media",
            "--principal-kind",
            "user",
            "--principal",
            "alice",
            "--access",
            "rw",
        ],
        &[],
    );
    assert_eq!(root.state_doc()["permissions"].as_array().unwrap().len(), 1);

    // The volume holds a share with a permission: refused at the plan (a
    // token planned before the share is refused at the redemption, below);
    // nothing is deleted.
    let snap = root.snapshot();
    let d = dry(&root, &["storage", "volume", "delete", "v2"], &[]);
    assert_precondition(&d, "volume_in_use", "dry-run");
    assert!(root.snapshot() == snap);
    assert_eq!(root.state_doc()["volumes"].as_array().unwrap().len(), 2);

    // Share, then volume, then (after the last volume) pool.
    high_ok(&root, &["share", "delete", "media"], &[]);
    let doc = root.state_doc();
    assert_eq!(
        doc["permissions"],
        json!([]),
        "the permission went with the share"
    );
    assert_eq!(doc["shares"], json!([]));
    high_ok(&root, &["storage", "volume", "delete", "v2"], &[]);
    let r = dry(&root, &["storage", "pool", "delete", "pool1"], &[]);
    assert_precondition(&r, "pool_in_use", "pool with volume1");
    high_ok(&root, &["storage", "volume", "delete", "volume1"], &[]);
    high_ok(&root, &["storage", "pool", "delete", "pool1"], &[]);
    let doc = root.state_doc();
    assert_eq!(doc["pools"], json!([]));
    assert_eq!(doc["volumes"], json!([]));
    assert_membership(&doc, "after the deletions");
    assert!(
        doc["disks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|d| d["status"] == json!("unused") && d.get("pool").is_none_or(Value::is_null)),
        "the members are released"
    );
    assert_complete(&root, "J9a");
}

#[test]
fn j9_a_token_is_stale_when_its_basis_changes_and_survives_changes_outside_it() {
    // volume delete: a share is created on the volume after the plan.
    let root = seeded("x301b-j9b1", "home-4bay");
    ok(
        &root,
        &[
            "storage",
            "volume",
            "create",
            "v2",
            "--pool",
            "pool1",
            "--size-bytes",
            "1000000000",
        ],
    );
    let del = ["storage", "volume", "delete", "v2"];
    let tok = ready(&root, &del, &[]);
    ok(&root, &["share", "create", "media", "--volume", "v2"]);
    assert_precondition(
        &redeem(&root, &del, &tok, &[]),
        "volume_in_use",
        "share after the plan",
    );

    // pool create: a member finishes a SMART test after the plan.
    let root = seeded("x301b-j9b2", "bare-4bay");
    let create = [
        "storage", "pool", "create", "pa", "--raid", "raid1", "--disks", "disk1", "--disks",
        "disk2",
    ];
    let tok = ready(&root, &create, &[]);
    let id = start_smart(&root, "disk1", "0");
    assert_eq!(settle(&root, id).code, 0);
    let before = root.state_doc();
    let r = redeem(&root, &create, &tok, &[]);
    r.assert_refused("E_PLAN_STALE", "state_changed");
    assert_eq!(r.code, 6);
    assert_eq!(
        root.state_doc()["pools"],
        before["pools"],
        "nothing created"
    );
    // The same pool, planned anew, is created.
    high_ok(&root, &create, &[]);

    // repair: a share on its own volume changes the basis; a share on another
    // pool and a permission change on an existing share of its volume do not.
    let build = |tag: &str| -> (Root, String) {
        let root = seeded(tag, "home-4bay");
        high_ok(
            &root,
            &[
                "storage", "pool", "create", "pb", "--raid", "basic", "--disks", "disk4",
            ],
            &[],
        );
        ok(
            &root,
            &[
                "storage",
                "volume",
                "create",
                "vb",
                "--pool",
                "pb",
                "--size-bytes",
                "1000000000",
            ],
        );
        // Degrade pool1: disk2 fails; a fresh spare is the replacement.
        let mut doc = root.state_doc();
        for d in doc["disks"].as_array_mut().unwrap() {
            if d["id"] == json!("disk2") {
                d["status"] = json!("failed");
                d["health"] = json!("failing");
            }
        }
        for p in doc["pools"].as_array_mut().unwrap() {
            if p["name"] == json!("pool1") {
                p["status"] = json!("degraded");
            }
        }
        write_doc(&root, &doc);
        let spare = add_spare(&root, 5);
        ok(&root, &["share", "create", "media", "--volume", "volume1"]);
        ok(&root, &["user", "create", "alice"]);
        (root, spare)
    };
    let (root, spare) = build("x301b-j9b3");
    let rep = [
        "storage",
        "pool",
        "repair",
        "pool1",
        "--disk",
        spare.as_str(),
    ];
    let tok = ready(&root, &rep, &[]);
    ok(&root, &["share", "create", "s2", "--volume", "volume1"]);
    redeem(&root, &rep, &tok, &[]).assert_refused("E_PLAN_STALE", "state_changed");
    assert_eq!(pool_status(&root, "pool1"), "degraded");

    let (root, spare) = build("x301b-j9b4");
    let rep = [
        "storage",
        "pool",
        "repair",
        "pool1",
        "--disk",
        spare.as_str(),
    ];
    let tok = ready(&root, &rep, &[]);
    ok(&root, &["share", "create", "sb", "--volume", "vb"]);
    high_ok(
        &root,
        &[
            "share",
            "permission",
            "set",
            "media",
            "--principal-kind",
            "user",
            "--principal",
            "alice",
            "--access",
            "rw",
        ],
        &[],
    );
    let r = redeem(&root, &rep, &tok, &[]);
    assert_eq!(r.code, 0, "still valid: {}", r.env);
    assert_eq!(pool_status(&root, "pool1"), "repairing");

    // A volume deleted and recreated under the same name is another object.
    let root = seeded("x301b-j9b5", "home-4bay");
    let make = |root: &Root| {
        ok(
            root,
            &[
                "storage",
                "volume",
                "create",
                "v2",
                "--pool",
                "pool1",
                "--size-bytes",
                "1000000000",
            ],
        )
    };
    let old_uid = make(&root).env["data"]["volume"]["uid"].as_u64().unwrap();
    let t1 = ready(&root, &del, &[]);
    let t2 = ready(&root, &del, &[]);
    assert_eq!(redeem(&root, &del, &t1, &[]).code, 0);
    let new_uid = make(&root).env["data"]["volume"]["uid"].as_u64().unwrap();
    assert_ne!(old_uid, new_uid, "a uid is never reused");
    let v = ok(&root, &["storage", "volume", "get", "v2"]);
    assert_eq!(v.env["data"]["volume"]["share_count"], json!(0));
    assert_eq!(root.state_doc()["shares"], json!([]));
    assert_eq!(root.state_doc()["permissions"], json!([]));
    redeem(&root, &del, &t2, &[]).assert_refused("E_PLAN_STALE", "state_changed");
    assert_eq!(
        ok(&root, &["storage", "volume", "get", "v2"]).env["data"]["volume"]["uid"],
        json!(new_uid),
        "the old token deleted nothing"
    );
}

#[test]
fn j9_corrupt_fixtures_are_e_state_corrupt_and_the_file_is_left_alone() {
    let cmds: [&[&str]; 5] = [
        &[
            "storage",
            "volume",
            "create",
            "v2",
            "--pool",
            "pool1",
            "--size-bytes",
            "1000",
        ],
        &[
            "storage", "pool", "create", "p2", "--raid", "basic", "--disks", "disk4",
        ],
        &["storage", "pool", "delete", "pool1"],
        &["storage", "volume", "delete", "volume1"],
        &["storage", "pool", "repair", "pool1", "--disk", "disk4"],
    ];
    for kind in [
        "dangling reference",
        "duplicate uid",
        "duplicate slot",
        "over-allocation",
        "one-sided membership",
        "in_pool disk missing from the members",
    ] {
        let root = seeded(
            &format!("x301b-j9c-{}", kind.replace(' ', "-")),
            "home-4bay",
        );
        let mut doc = root.state_doc();
        match kind {
            "dangling reference" => doc["volumes"][0]["pool"] = json!(999),
            "duplicate uid" => doc["disks"][1]["uid"] = doc["disks"][0]["uid"].clone(),
            "duplicate slot" => doc["disks"][1]["slot"] = doc["disks"][0]["slot"].clone(),
            "over-allocation" => {
                doc["volumes"][0]["size_bytes"] =
                    json!(doc["pools"][0]["size_bytes"].as_u64().unwrap() + 1);
            }
            "one-sided membership" => doc["disks"][3]["pool"] = doc["pools"][0]["uid"].clone(),
            _ => {
                // disk4 is `in_pool` and names pool1, but pool1 does not list it.
                assert_eq!(doc["disks"][3]["id"], json!("disk4"));
                assert!(
                    !doc["pools"][0]["disks"]
                        .as_array()
                        .unwrap()
                        .contains(&doc["disks"][3]["uid"])
                );
                doc["disks"][3]["status"] = json!("in_pool");
                doc["disks"][3]["pool"] = doc["pools"][0]["uid"].clone();
            }
        }
        write_doc(&root, &doc);
        let snap = root.snapshot();
        for a in cmds {
            for as_dry in [true, false] {
                let args = if as_dry {
                    with(a, &["--dry-run"])
                } else {
                    a.to_vec()
                };
                let r = run(&root, &args, &[]);
                assert_eq!(
                    r.err_code(),
                    "E_STATE_CORRUPT",
                    "{kind}: {args:?}: {}",
                    r.env
                );
                assert_eq!(r.code, 8, "{kind}: {args:?}");
                assert!(root.snapshot() == snap, "{kind}: {args:?} wrote");
            }
        }
    }
}

// ===========================================================================
// J10 (the part that needs no terminal): the Job duration is in the basis
// ===========================================================================

#[test]
fn j10_issue_and_redeem_with_different_job_secs_is_state_changed_and_the_nonce_is_unspent() {
    let root = seeded("x301b-j10secs", "home-4bay-degraded");
    let tok = ready(&root, &REPAIR, &[(JOB_SECS, "3600")]);
    let before = root.state_doc();
    // ADR §6.8: cross-process acceptance only uses 0, 1 and 3600.
    for other in [Some("1"), Some("0"), None] {
        let env: Vec<(&str, &str)> = other.map(|s| (JOB_SECS, s)).into_iter().collect();
        let r = redeem(&root, &REPAIR, &tok, &env);
        r.assert_refused("E_PLAN_STALE", "state_changed");
        let doc = root.state_doc();
        assert_eq!(doc["approvals"], before["approvals"], "the approval stays");
        assert_eq!(
            doc["consumed_nonces"], before["consumed_nonces"],
            "the nonce is unspent"
        );
        assert_eq!(doc["jobs"], json!([]));
    }
    let r = redeem(&root, &REPAIR, &tok, &[(JOB_SECS, "3600")]);
    assert_eq!(r.code, 0, "the same duration redeems: {}", r.env);
    assert_eq!(r.env["data"]["job"]["duration_secs"], json!(3600));
}

// ===========================================================================
// J11b
// ===========================================================================

#[test]
fn j11b_each_max_risk_lists_the_m3_2_table_and_the_cli_help_names_all_of_it() {
    let root = seeded("x301b-j11b", "home-4bay");
    for level in ["read", "write", "destructive", "admin"] {
        let mut p = root.mcp(&["--max-risk", level]);
        let names = acc::tool_names(&mut p);
        acc::mcp_common::assert_m32_tools(&names, level);
        for (tool, rank) in acc::mcp_common::M32_NEW {
            let rank_of = ["read", "write", "destructive", "admin"]
                .iter()
                .position(|l| *l == level)
                .unwrap() as u8;
            assert_eq!(
                names.iter().any(|n| n == tool),
                *rank <= rank_of,
                "{tool} at {level}"
            );
        }
        acc::mcp_finish(p);
    }
    let help = ok(&root, &["help"]);
    let ids: Vec<&str> = help.env["data"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    for id in [
        "storage.volume.create",
        "storage.pool.create",
        "storage.pool.delete",
        "storage.pool.repair",
        "storage.volume.delete",
    ] {
        assert!(ids.contains(&id), "`nas help` lacks {id}");
    }
}

#[test]
fn j11b_naming_a_destructive_storage_tool_below_the_ceiling_is_denied_with_one_refusal_line() {
    let calls: [(&str, &[&str], Value); 4] = [
        (
            "storage.pool.create",
            &[
                "storage", "pool", "create", "p2", "--raid", "basic", "--disks", "disk4",
            ],
            json!({"name": "p2", "raid": "basic", "disks": ["disk4"]}),
        ),
        (
            "storage.pool.delete",
            &["storage", "pool", "delete", "pool1"],
            json!({"name": "pool1"}),
        ),
        (
            "storage.pool.repair",
            &["storage", "pool", "repair", "pool1", "--disk", "disk4"],
            json!({"name": "pool1", "disk": "disk4"}),
        ),
        (
            "storage.volume.delete",
            &["storage", "volume", "delete", "volume1"],
            json!({"name": "volume1"}),
        ),
    ];
    for level in ["read", "write"] {
        // CLI: the profile ceiling.
        let root = seeded(&format!("x301b-j11b-cli-{level}"), "home-4bay-degraded");
        root.config(&format!("[profiles.default]\nmax_risk = \"{level}\"\n"));
        for (cap, args, _) in &calls {
            let before = root.files();
            let r = run(&root, args, &[]);
            assert_eq!(r.err_code(), "E_PERMISSION_DENIED", "{cap}: {}", r.env);
            assert_eq!(r.code, 5, "{cap}");
            let after = root.files();
            assert_eq!(before.state, after.state, "{cap}: state");
            let added = json_lines(&after.appended_since(&before));
            assert_eq!(added.len(), 1, "{cap}: {added:?}");
            assert_eq!(added[0]["kind"], json!("refusal"), "{cap}");
            assert_eq!(added[0]["capability"], json!(cap), "{cap}");
            assert_eq!(
                added[0]["result"]["code"],
                json!("E_PERMISSION_DENIED"),
                "{cap}"
            );
        }
        // MCP: the process ceiling; the tool is not listed, but named.
        let root = seeded(&format!("x301b-j11b-mcp-{level}"), "home-4bay-degraded");
        let mut p = root.mcp(&["--max-risk", level]);
        for (cap, _, args) in &calls {
            let tool = cap.replace('.', "_");
            let tool = format!("nas_{tool}");
            let before = root.files();
            let resp = p.call_tool(&tool, args.clone());
            let r = &resp["result"]["structuredContent"];
            assert_eq!(r["ok"], json!(false), "{tool}: {resp}");
            assert_eq!(
                r["error"]["code"],
                json!("E_PERMISSION_DENIED"),
                "{tool}: {resp}"
            );
            let after = root.files();
            assert_eq!(before.state, after.state, "{tool}: state");
            let added = json_lines(&after.appended_since(&before));
            assert_eq!(added.len(), 1, "{tool}: {added:?}");
            assert_eq!(added[0]["kind"], json!("refusal"), "{tool}");
        }
        acc::mcp_finish(p);
    }
}

#[test]
fn j11b_a_write_only_process_cannot_cancel_a_repair_and_a_revoked_origin_cannot_cancel_a_cancelled_job()
 {
    let root = seeded("x301b-j11b-origin", "home-4bay-degraded");
    let id = start_repair(&root, "3600");
    // A process that may only write: cancel is refused, nothing changes.
    root.config("[profiles.default]\nmax_risk = \"write\"\n");
    let before = root.files();
    let r = run(&root, &["job", "cancel", &id.to_string()], &[]);
    assert_eq!(r.err_code(), "E_PERMISSION_DENIED", "{}", r.env);
    assert_eq!(r.reason(), "job_origin_not_permitted", "{}", r.env);
    assert_eq!(root.files(), before, "bytes changed");
    // The same process over MCP.
    let mut p = root.mcp(&["--max-risk", "write"]);
    let e = envelope(&p.call_tool("nas_job_cancel", json!({"id": id})));
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    assert_eq!(
        e["error"]["details"]["reason"],
        json!("job_origin_not_permitted")
    );
    acc::mcp_finish(p);
    assert_eq!(root.files(), before, "bytes changed");

    // An admin process cancels; then the origin right is revoked: even the
    // already-cancelled Job is refused, and no byte moves.
    root.config(ADMIN);
    let c = run(&root, &["job", "cancel", &id.to_string()], &[]);
    assert_eq!(c.code, 0, "{}", c.env);
    assert_eq!(c.env["data"]["job"]["phase"], json!("cancelled"));
    root.config("[profiles.default]\nmax_risk = \"write\"\n");
    let before = root.files();
    let r = run(&root, &["job", "cancel", &id.to_string()], &[]);
    assert_eq!(r.reason(), "job_origin_not_permitted", "{}", r.env);
    assert_eq!(r.err_code(), "E_PERMISSION_DENIED");
    assert_eq!(root.files(), before, "bytes changed");
    // Reads and a settle of the terminal Job still work for a write process.
    assert_eq!(
        ok(&root, &["job", "get", &id.to_string()]).env["data"]["job"]["phase"],
        json!("cancelled")
    );
    assert_eq!(
        ok(&root, &["job", "settle", &id.to_string()]).env["data"]["job"]["phase"],
        json!("cancelled")
    );
}

// ===========================================================================
// J14 (M3-2 parts): repairing, failed pool and crashed volume, no candidate
// ===========================================================================

fn row<'a>(doctor: &'a Value, id: &str) -> &'a Value {
    doctor["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == json!(id))
        .unwrap_or_else(|| panic!("no row {id}: {doctor}"))
}

fn status<'a>(doctor: &'a Value, id: &str) -> &'a str {
    row(doctor, id)["status"].as_str().expect("status")
}

fn commands(doctor: &Value, id: &str) -> Vec<String> {
    row(doctor, id)["suggestion"]["commands"]
        .as_array()
        .map(|c| c.iter().map(|s| s.as_str().unwrap().to_owned()).collect())
        .unwrap_or_default()
}

#[test]
fn j14_doctor_on_a_repairing_pool_warns_with_the_job_id_and_a_due_repair_suggests_settle() {
    let root = seeded("x301b-j14r", "home-4bay-degraded");
    let id = start_repair(&root, "3600");
    let snap = root.snapshot();
    let d = run(&root, &["doctor"], &[]);
    assert_eq!(status(&d.env, "storage.pool.health"), "warn", "{}", d.env);
    let pool = row(&d.env, "storage.pool.health");
    assert_eq!(
        pool["evidence"]["unhealthy"][0]["status"],
        json!("repairing")
    );
    assert_eq!(pool["evidence"]["unhealthy"][0]["job_id"], json!(id));
    assert!(commands(&d.env, "storage.pool.health").is_empty(), "{pool}");
    assert_eq!(status(&d.env, "job.unsettled"), "ok", "not yet due");
    for r in [
        "storage.disk.health",
        "storage.pool.health",
        "storage.volume.usage",
        "share.volume",
        "job.unsettled",
        "audit.size",
    ] {
        assert_ne!(status(&d.env, r), "skip", "{r}");
    }
    assert!(root.snapshot() == snap, "doctor wrote");

    // A repair that is due and not settled.
    let root = seeded("x301b-j14d", "home-4bay-degraded");
    let id = start_repair(&root, "0");
    let snap = root.snapshot();
    let d = run(&root, &["doctor"], &[]);
    assert_eq!(status(&d.env, "job.unsettled"), "warn", "{}", d.env);
    assert_eq!(
        commands(&d.env, "job.unsettled"),
        [format!("nas job settle {id}")]
    );
    assert!(root.snapshot() == snap, "doctor wrote");
    let s = ok(&root, &["job", "settle", &id.to_string()]);
    assert_eq!(s.env["data"]["job"]["phase"], json!("succeeded"));
    let d = run(&root, &["doctor"], &[]);
    assert_eq!(status(&d.env, "storage.pool.health"), "ok", "{}", d.env);
    assert_eq!(status(&d.env, "job.unsettled"), "ok", "{}", d.env);
}

#[test]
fn j14_a_failed_pool_crashes_its_volume_the_share_row_fails_and_share_create_is_volume_unavailable()
{
    let root = seeded("x301b-j14f", "home-4bay-degraded");
    ok(&root, &["share", "create", "media", "--volume", "volume1"]);
    // Two members of the raid5 are down: the pool is failed.
    let mut doc = root.state_doc();
    for d in doc["disks"].as_array_mut().unwrap() {
        if d["id"] == json!("disk1") {
            d["status"] = json!("failed");
            d["health"] = json!("failing");
        }
    }
    doc["pools"][0]["status"] = json!("failed");
    write_doc(&root, &doc);
    let v = ok(&root, &["storage", "volume", "get", "volume1"]);
    assert_eq!(
        v.env["data"]["volume"]["status"],
        json!("crashed"),
        "{}",
        v.env
    );

    let snap = root.snapshot();
    let d = run(&root, &["doctor"], &[]);
    assert_eq!(d.code, 21, "{}", d.env);
    assert_eq!(status(&d.env, "storage.pool.health"), "fail", "{}", d.env);
    assert!(
        commands(&d.env, "storage.pool.health").is_empty(),
        "no repair of a failed pool"
    );
    assert_eq!(status(&d.env, "share.volume"), "fail", "{}", d.env);
    let unusable = &row(&d.env, "share.volume")["evidence"]["unusable"];
    assert_eq!(unusable[0]["share"], json!("media"), "{unusable}");
    assert!(root.snapshot() == snap, "doctor wrote");

    // share.create on the crashed volume, and the repair of a failed pool.
    let r = run(
        &root,
        &["share", "create", "s2", "--volume", "volume1"],
        &[],
    );
    assert_precondition(&r, "volume_unavailable", "share create");
    assert!(root.snapshot() == snap, "share create wrote");
    let r = dry(&root, &REPAIR, &[]);
    assert_eq!(r.err_code(), "E_PRECONDITION", "{}", r.env);
    assert!(root.snapshot() == snap);
}

#[test]
fn j14_no_repair_command_without_an_eligible_disk_and_the_command_returns_with_one() {
    let root = seeded("x301b-j14n", "home-4bay-degraded");
    let d = run(&root, &["doctor"], &[]);
    assert_eq!(
        commands(&d.env, "storage.pool.health"),
        ["nas storage pool repair pool1 --disk disk4 --dry-run"]
    );
    // The replacement is being tested: not eligible, so no command.
    let smart = start_smart(&root, "disk4", "3600");
    let snap = root.snapshot();
    let d = run(&root, &["doctor"], &[]);
    assert_eq!(status(&d.env, "storage.pool.health"), "fail", "{}", d.env);
    assert!(
        commands(&d.env, "storage.pool.health").is_empty(),
        "{}",
        d.env
    );
    assert!(root.snapshot() == snap, "doctor wrote");
    ok(&root, &["job", "cancel", &smart.to_string()]);
    let d = run(&root, &["doctor"], &[]);
    let cmd = commands(&d.env, "storage.pool.health");
    assert_eq!(
        cmd,
        ["nas storage pool repair pool1 --disk disk4 --dry-run"]
    );
    // A disk that is too small is no candidate either.
    let mut doc = root.state_doc();
    for x in doc["disks"].as_array_mut().unwrap() {
        if x["id"] == json!("disk4") {
            x["size_bytes"] = json!(1_000_000_000_000u64);
        }
    }
    write_doc(&root, &doc);
    let d = run(&root, &["doctor"], &[]);
    assert!(
        commands(&d.env, "storage.pool.health").is_empty(),
        "{}",
        d.env
    );
}

// ===========================================================================
// J18 (the leftover case): a terminal Job points at a deleted resource
// ===========================================================================

#[test]
fn j18_a_terminal_job_may_point_at_a_deleted_pool_and_volume_and_the_profile_still_loads() {
    let root = seeded("x301b-j18", "home-4bay-degraded");
    let id = start_repair(&root, "0");
    assert_eq!(settle(&root, id).code, 0);
    let before = root.state_doc();
    let old_pool = by(&before, "pools", "name", &json!("pool1"))["uid"]
        .as_u64()
        .unwrap();
    let old_volume = by(&before, "volumes", "name", &json!("volume1"))["uid"]
        .as_u64()
        .unwrap();
    // The stored record (the `observed` block is the reader's clock).
    let stored = |root: &Root| -> Value {
        let mut j = ok(root, &["job", "get", &id.to_string()]).env["data"]["job"].clone();
        j.as_object_mut().unwrap().remove("observed");
        j
    };
    let record = stored(&root);
    assert_eq!(record["target"], json!(old_pool));

    high_ok(&root, &["storage", "volume", "delete", "volume1"], &[]);
    high_ok(&root, &["storage", "pool", "delete", "pool1"], &[]);
    let doc = root.state_doc();
    assert_eq!(doc["pools"], json!([]));
    assert_eq!(doc["volumes"], json!([]));

    // The terminal Job is still there, unchanged, naming the deleted pool.
    let snap = root.snapshot();
    let got = stored(&root);
    assert_eq!(got, record);
    assert_eq!(got["target"], json!(old_pool));
    assert!(
        got["claims"]
            .as_array()
            .unwrap()
            .contains(&json!(old_volume))
    );
    let all = ok(&root, &["job", "list", "--state", "all"]);
    assert_eq!(all.env["data"]["jobs"].as_array().unwrap().len(), 1);
    assert_eq!(
        ok(&root, &["storage", "pool", "list"]).env["data"]["pools"],
        json!([])
    );
    assert_eq!(
        run(&root, &["storage", "pool", "get", "pool1"], &[]).code,
        3
    );
    let d = run(&root, &["doctor"], &[]);
    for r in [
        "storage.pool.health",
        "storage.volume.usage",
        "share.volume",
        "job.unsettled",
    ] {
        assert_eq!(status(&d.env, r), "ok", "{r}: {}", d.env);
    }
    assert!(root.snapshot() == snap, "reads wrote");

    // The name can be reused: a new pool and volume with new uids, which the
    // old Job does not refer to.
    high_ok(
        &root,
        &[
            "storage", "pool", "create", "pool1", "--raid", "raid5", "--disks", "disk1", "--disks",
            "disk3", "--disks", "disk4",
        ],
        &[],
    );
    let v = ok(
        &root,
        &[
            "storage",
            "volume",
            "create",
            "volume1",
            "--pool",
            "pool1",
            "--size-bytes",
            "1000000000",
        ],
    );
    let new_pool = ok(&root, &["storage", "pool", "get", "pool1"]).env["data"]["pool"]["uid"]
        .as_u64()
        .unwrap();
    let new_volume = v.env["data"]["volume"]["uid"].as_u64().unwrap();
    assert!(
        new_pool > old_pool && new_volume > old_volume,
        "uids are not reused"
    );
    let got = stored(&root);
    // The complete old record, field by field: nothing was re-pointed.
    let (want_fields, got_fields) = (record.as_object().unwrap(), got.as_object().unwrap());
    assert_eq!(
        want_fields.keys().collect::<Vec<_>>(),
        got_fields.keys().collect::<Vec<_>>(),
        "the record keeps its fields"
    );
    for (k, v) in want_fields {
        assert_eq!(&got[k], v, "old terminal Job field `{k}` changed");
    }
    assert_eq!(got["target"], json!(old_pool));
    assert_ne!(got["target"], json!(new_pool));
    let claims = got["claims"].as_array().unwrap();
    assert_eq!(claims, record["claims"].as_array().unwrap());
    assert!(claims.contains(&json!(old_pool)) || claims.contains(&json!(old_volume)));
    for c in claims {
        assert_ne!(c, &json!(new_pool), "claims name the new pool");
        assert_ne!(c, &json!(new_volume), "claims name the new volume");
    }
    // The stored state agrees with the reader.
    let stored_job = root.state_doc()["jobs"][0].clone();
    assert_eq!(stored_job["target"], json!(old_pool));
    assert_eq!(stored_job["claims"], record["claims"]);
    assert_membership(&root.state_doc(), "J18");
    assert_complete(&root, "J18");
}

// ===========================================================================
// J10: the same ordered facts in the ConPTY prompt, `nas approve` and the
// elicitation prompt
// ===========================================================================

/// The four destructive capabilities of M3-2: (tool, answer typed at the
/// prompt, fixture seed, setup, args).
struct Cap {
    id: &'static str,
    /// The number of facts the plan lists (checked against the token).
    facts: usize,
    tool: &'static str,
    /// What the prompt asks to type (the target name).
    answer: &'static str,
    seed: &'static str,
    args: Vec<&'static str>,
    /// MCP arguments of the same request.
    mcp: Value,
    /// Commands (each dry-run, approve, redeem) that build the fixture.
    setup: Vec<Vec<&'static str>>,
}

fn caps() -> Vec<Cap> {
    vec![
        Cap {
            id: "storage.pool.repair",
            facts: 51,
            tool: "nas_storage_pool_repair",
            answer: "pool1",
            seed: "home-4bay-degraded",
            args: REPAIR.to_vec(),
            mcp: json!({"name": "pool1", "disk": "disk4"}),
            setup: vec![],
        },
        Cap {
            id: "storage.pool.create",
            facts: 27,
            tool: "nas_storage_pool_create",
            answer: "pa",
            seed: "bare-4bay",
            args: vec![
                "storage", "pool", "create", "pa", "--raid", "raid1", "--disks", "disk1",
                "--disks", "disk2",
            ],
            mcp: json!({"name": "pa", "raid": "raid1", "disks": ["disk1", "disk2"]}),
            setup: vec![],
        },
        Cap {
            id: "storage.pool.delete",
            facts: 29,
            tool: "nas_storage_pool_delete",
            answer: "pa",
            seed: "bare-4bay",
            args: vec!["storage", "pool", "delete", "pa"],
            mcp: json!({"name": "pa"}),
            setup: vec![vec![
                "storage", "pool", "create", "pa", "--raid", "raid1", "--disks", "disk1",
                "--disks", "disk2",
            ]],
        },
        Cap {
            id: "storage.volume.delete",
            facts: 7,
            tool: "nas_storage_volume_delete",
            answer: "volume1",
            seed: "home-4bay",
            args: vec!["storage", "volume", "delete", "volume1"],
            mcp: json!({"name": "volume1"}),
            setup: vec![],
        },
    ]
}

fn cap_root(tag: &str, cap: &Cap) -> Root {
    let root = seeded(tag, cap.seed);
    for s in &cap.setup {
        high_ok(&root, s, &[]);
    }
    root
}

/// The facts of a token, in order, from its (verified-by-the-product) payload.
fn token_facts(tok: &str) -> Vec<(String, String)> {
    payload_of(tok)["summary"]["facts"]
        .as_array()
        .expect("facts")
        .iter()
        .map(|f| {
            (
                f["k"].as_str().unwrap().to_owned(),
                f["v"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

#[cfg(windows)]
mod conpty {
    use super::*;
    use acc::pty::{STDIN_PIPE, run_nas_cols};

    /// Wide enough that no fact line wraps: every line is compared whole.
    const COLS: i16 = 400;

    fn run_nas(
        state: &std::path::Path,
        args: &[&str],
        layout: acc::pty::Layout,
        stdin: &[u8],
        answer: Option<&str>,
        env: &[(&str, &str)],
    ) -> acc::pty::Console {
        run_nas_cols(state, args, layout, stdin, answer, env, COLS)
    }

    /// The screen without VT control sequences and without any white space
    /// (the pseudo console wraps long lines).
    fn squashed(screen: &str) -> String {
        let mut out = String::new();
        let mut it = screen.chars().peekable();
        while let Some(c) = it.next() {
            if c == '\u{1b}' {
                match it.next() {
                    Some('[') => {
                        for n in it.by_ref() {
                            if n.is_ascii_alphabetic() || n == '~' {
                                break;
                            }
                        }
                    }
                    Some(']') => {
                        for n in it.by_ref() {
                            if n == '\u{7}' {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            } else if !c.is_whitespace() {
                out.push(c);
            }
        }
        out
    }

    /// Every fact `n. k: v` of `facts`, in order, appears on `screen`; the
    /// header names the count.
    fn assert_facts_shown(screen: &str, facts: &[(String, String)], what: &str) {
        let text = squashed(screen);
        let header = format!("details({}facts", facts.len());
        let mut cursor = text.find(&header).unwrap_or_else(|| {
            panic!(
                "{what}: no `details ({} facts` header on {screen:?}",
                facts.len()
            )
        });
        for (i, (k, v)) in facts.iter().enumerate() {
            // No truncation: the console is 400 columns, so nothing wraps.
            let line: String = format!("{}.{k}:{v}", i + 1)
                .split_whitespace()
                .collect::<String>();
            let at = text[cursor..].find(&line).unwrap_or_else(|| {
                panic!("{what}: fact {line:?} missing or out of order on {screen:?}")
            });
            cursor += at + line.len();
        }
    }

    #[test]
    fn j10_the_conpty_prompt_and_nas_approve_show_the_complete_ordered_facts_of_each_destructive_capability()
     {
        for cap in caps() {
            // The terminal prompt of the process that redeems.
            let a = cap_root(&format!("x301b-j10p-{}", cap.id), &cap);
            let facts = token_facts(&issue(&a, &cap.args, &[]));
            assert_eq!(facts.len(), cap.facts, "{}: fact count", cap.id);
            // The long closing lines (what stays permanently erased or
            // removed) are among the facts compared whole below.
            if cap.id == "storage.pool.repair" || cap.id == "storage.pool.delete" {
                assert!(
                    facts.iter().any(|(_, v)| v.contains("permanently")),
                    "{}: the plan states the permanent effect",
                    cap.id
                );
            }
            let prompted = run_nas(
                &a.state(),
                &cap.args,
                STDIN_PIPE,
                b"",
                Some(cap.answer),
                &[],
            );
            assert!(prompted.prompted(), "{}: {:?}", cap.id, prompted.screen);
            assert_facts_shown(&prompted.screen, &facts, &format!("{} prompt", cap.id));
            assert_eq!(prompted.code, Some(0), "{}: {:?}", cap.id, prompted.screen);

            // `nas approve` of a token issued on an identical fixture.
            let b = cap_root(&format!("x301b-j10a-{}", cap.id), &cap);
            let tok = issue(&b, &cap.args, &[]);
            assert_eq!(
                token_facts(&tok),
                facts,
                "{}: the same plan, the same facts",
                cap.id
            );
            let approved = run_nas(
                &b.state(),
                &["approve", &tok],
                STDIN_PIPE,
                b"",
                Some(cap.answer),
                &[],
            );
            assert!(approved.prompted(), "{}: {:?}", cap.id, approved.screen);
            assert_facts_shown(&approved.screen, &facts, &format!("{} nas approve", cap.id));
            assert_eq!(approved.code, Some(0), "{}: {:?}", cap.id, approved.screen);
        }
    }

    /// A wrong answer shows the facts first and executes nothing.
    #[test]
    fn j10_a_wrong_answer_shows_the_facts_and_starts_no_repair() {
        let root = seeded("x301b-j10w", "home-4bay-degraded");
        let facts = token_facts(&issue(&root, &REPAIR, &[]));
        let before = root.state_doc();
        let r = run_nas(&root.state(), &REPAIR, STDIN_PIPE, b"", Some("nope"), &[]);
        assert_facts_shown(&r.screen, &facts, "wrong answer");
        assert_ne!(r.code, Some(0), "{:?}", r.screen);
        let after = root.state_doc();
        assert_eq!(after["jobs"], json!([]));
        assert_eq!(after["revision"], before["revision"]);
        assert_eq!(after["approvals"], before["approvals"]);
        assert_eq!(after["consumed_nonces"], before["consumed_nonces"]);
        assert_eq!(pool_status(&root, "pool1"), "degraded");
    }
}

mod elicitation {
    use super::*;

    const CALL: u64 = 100;

    fn start(root: &Root) -> acc::McpProc {
        // The first start of a freshly linked binary can take seconds.
        let out = std::process::Command::new(acc::mcp_exe())
            .arg("--help")
            .output()
            .expect("nas-mcp --help");
        assert!(out.status.success());
        let state = root.state();
        let mut p = acc::McpProc::spawn(
            acc::mcp_exe().to_str().expect("utf-8"),
            &[
                "--profile",
                "default",
                "--state-dir",
                state.to_str().expect("utf-8"),
                "--max-risk",
                "admin",
                "--approval",
                "elicitation",
            ],
        );
        let init = p.request(
            "initialize",
            json!({"protocolVersion": "2025-11-25", "capabilities": {"elicitation": {}},
                   "clientInfo": {"name": "x301b", "version": "0"}}),
        );
        assert_eq!(
            init["result"]["serverInfo"]["name"],
            json!("nas-mcp"),
            "{init}"
        );
        p.notify("notifications/initialized", json!({}));
        p
    }

    fn wait_request(p: &mut acc::McpProc, method: &str) -> Value {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end {
            if let Some(v) = p.recv(Duration::from_millis(200))
                && v["method"] == json!(method)
            {
                return v;
            }
        }
        panic!("no `{method}` request within 20 s");
    }

    fn response(p: &mut acc::McpProc, id: u64) -> Value {
        let end = Instant::now() + Duration::from_secs(60);
        while Instant::now() < end {
            if let Some(v) = p.recv(Duration::from_millis(200))
                && v.get("id") == Some(&json!(id))
                && v.get("method").is_none()
            {
                return v;
            }
        }
        panic!("no response to request {id} within 60 s");
    }

    #[test]
    fn j10_the_elicitation_prompt_shows_the_same_complete_ordered_facts_and_a_decline_runs_nothing()
    {
        for cap in caps() {
            // The same fixture as the CLI prompt: its facts are the reference.
            let reference = cap_root(&format!("x301b-j10e0-{}", cap.id), &cap);
            let facts = token_facts(&issue(&reference, &cap.args, &[]));
            assert_eq!(facts.len(), cap.facts, "{}: fact count", cap.id);

            let root = cap_root(&format!("x301b-j10e-{}", cap.id), &cap);
            let mut p = start(&root);
            let mut dry_args = cap.mcp.clone();
            dry_args["dry_run"] = json!(true);
            let plan = envelope(&p.call_tool(cap.tool, dry_args));
            assert_eq!(plan["ok"], json!(true), "{}: {plan}", cap.id);
            let tok = plan["plan"]["confirmation"]["token"]
                .as_str()
                .unwrap()
                .to_owned();
            assert_eq!(
                token_facts(&tok),
                facts,
                "{}: CLI and MCP plan the same",
                cap.id
            );

            let before = root.files();
            let mut args = cap.mcp.clone();
            args["confirm_token"] = json!(tok);
            p.send_raw(
                &json!({"jsonrpc": "2.0", "id": CALL, "method": "tools/call",
                        "params": {"name": cap.tool, "arguments": args}})
                .to_string(),
            );
            let req = wait_request(&mut p, "elicitation/create");
            let msg = req["params"]["message"].as_str().expect("message");
            let header = format!("Plan facts ({}):\n", facts.len());
            let mut cursor = msg
                .find(&header)
                .unwrap_or_else(|| panic!("{}: no `{header}` in {msg}", cap.id));
            for (k, v) in &facts {
                let line = format!("  {k}: {v}\n");
                let at = msg[cursor..].find(&line).unwrap_or_else(|| {
                    panic!("{}: `{k}: {v}` missing or out of order in:\n{msg}", cap.id)
                });
                cursor += at + line.len();
            }
            assert!(!msg.contains(&tok), "the token is not shown");
            p.send_raw(
                &json!({"jsonrpc": "2.0", "id": req["id"], "result": {"action": "decline"}})
                    .to_string(),
            );
            let env = envelope(&response(&mut p, CALL));
            assert_eq!(env["ok"], json!(false), "{}: {env}", cap.id);
            assert_eq!(
                env["error"]["code"],
                json!("E_CONFIRMATION_REQUIRED"),
                "{}: {env}",
                cap.id
            );
            assert_eq!(env["error"]["details"]["reason"], json!("approval_pending"));
            assert_eq!(
                root.state_doc()["jobs"],
                json!([]),
                "{}: a decline started a Job",
                cap.id
            );
            assert_eq!(
                root.files().state,
                before.state,
                "{}: a decline changed the state",
                cap.id
            );
            acc::mcp_finish(p);
        }
    }

    /// J15 with the destructive start: an accepted repair returns at once
    /// with its Job and the same connection keeps answering.
    #[test]
    fn j15_an_accepted_repair_over_elicitation_returns_the_job_at_once_and_the_connection_keeps_working()
     {
        let root = seeded("x301b-j15", "home-4bay-degraded");
        let mut p = start(&root);
        let plan = envelope(&p.call_tool(
            "nas_storage_pool_repair",
            json!({"name": "pool1", "disk": "disk4", "dry_run": true}),
        ));
        let tok = plan["plan"]["confirmation"]["token"]
            .as_str()
            .unwrap()
            .to_owned();
        let t0 = Instant::now();
        p.send_raw(
            &json!({"jsonrpc": "2.0", "id": CALL, "method": "tools/call",
                    "params": {"name": "nas_storage_pool_repair",
                               "arguments": {"name": "pool1", "disk": "disk4", "confirm_token": tok}}})
            .to_string(),
        );
        let req = wait_request(&mut p, "elicitation/create");
        p.send_raw(
            &json!({"jsonrpc": "2.0", "id": req["id"], "result": {"action": "accept"}}).to_string(),
        );
        let env = envelope(&response(&mut p, CALL));
        assert_eq!(env["ok"], json!(true), "{env}");
        assert!(t0.elapsed() < Duration::from_secs(30));
        assert_eq!(env["data"]["job"]["phase"], json!("running"), "{env}");
        let id = env["data"]["job"]["id"].clone();
        let pool = envelope(&p.call_tool("nas_storage_pool_get", json!({"name": "pool1"})));
        assert_eq!(pool["data"]["pool"]["status"], json!("repairing"), "{pool}");
        let job = envelope(&p.call_tool("nas_job_get", json!({"id": id})));
        assert_eq!(
            job["data"]["job"]["approval"]["source"],
            json!("elicitation"),
            "{job}"
        );
        acc::mcp_finish(p);
        assert_complete(&root, "J15 repair");
    }
}

// ===========================================================================
// accept registration
// ===========================================================================

/// X3-01b: `cargo xtask accept` runs this file and the ConPTY test, and the
/// MCP staged-list tests.
#[test]
fn xtask_accept_registers_the_x301b_tests() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../xtask/src/accept.rs"),
    )
    .expect("xtask/src/accept.rs");
    for needle in [
        "&[\"x301b\", \"l302_pty\"]",
        "&[\"l303_tools\", \"l303_real\", \"l303_jobs\"]",
        "&[\"acceptance\"]",
    ] {
        assert!(text.contains(needle), "accept does not run {needle}");
    }
    // No test of this file may be ignored: accept would not run it.
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/x301b.rs"),
    )
    .expect("x301b.rs");
    let attr = format!("#[{}", "ignore");
    let ignored = src
        .lines()
        .filter(|l| l.trim_start().starts_with(&attr))
        .count();
    assert_eq!(ignored, 0, "an X3-01b test is ignored: accept skips it");
}
