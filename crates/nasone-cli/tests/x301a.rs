//! X3-01a: the remaining M3-1 cross-process gates of ADR-003 §12, through
//! the real `nas` / `nas-mcp` binaries (fresh temp roots, explicit seeds,
//! simulation controls passed to one child at a time):
//!
//! - J3a: two `nas` start `storage smart test` on one disk (the test holds the
//!   real `state.lock` until both are queued) / on two members of one pool.
//! - J4: concurrent settles, cancel of a due Job, settle-first then cancel,
//!   cancel-first then settle, and the two racing.
//! - J7a: `state_persist`, `audit_append`, `audit_flush` on SMART start,
//!   settle and cancel; every audit tail state; recovery by `nas audit
//!   repair` and by the next real commit; the lost reply (§6.7).
//! - J18: 256-record terminal retention through `nas-mcp` and `nas`.
//! - J12 completeness: sub-cases of the J12 row that the L3-05 tests leave
//!   open (these need the batch-1/2 writers and are `#[ignore]`d under plain
//!   `cargo test`; `cargo xtask accept` runs them): old tokens, the missing
//!   key, the `broken` v2 chain and its terminal reanchor (v2 kept, checked
//!   by the batch-2 `nas`), the batch-2 writer strictly before and strictly
//!   after the migrate commit on independent fresh fixtures, two concurrent
//!   migrates, and the batch-1 profile's fault matrix with the exact effect
//!   of every re-run.

mod acc;

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use acc::high::*;
use acc::{Root, envelope, nas, nas_env, nas_spawn_env, nas_wait};
use serde_json::{Value, json};

const JOB_SECS: &str = "NASONE_MOCK_JOB_SECS";
const FAULT: &str = "NASONE_MOCK_FAULT";

fn seeded(tag: &str, seed: &str) -> Root {
    let r = Root::new(tag);
    r.config(ADMIN);
    let i = nas(&r.state(), &["init", "--seed", seed]);
    assert_eq!(i.code, 0, "{}", i.env);
    assert_eq!(r.schema(), CURRENT_SCHEMA);
    r
}

fn smart_args(disk: &str) -> Vec<String> {
    ["storage", "smart", "test", disk, "--kind", "short"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect()
}

fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

/// A committed SMART Job; returns its id.
fn start(root: &Root, disk: &str, secs: &str) -> u64 {
    let a = smart_args(disk);
    let r = nas_env(&root.state(), &refs(&a), &[(JOB_SECS, secs)]);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["job"]["phase"], json!("running"), "{}", r.env);
    r.env["data"]["job"]["id"].as_u64().expect("job id")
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

/// Runs every `(args, env)` child while the test holds `state.lock`; each is
/// given time to queue, then the lock is released. The replies are the
/// original processes' own. `None` when a child lost the lock wait
/// (`E_BUSY`): that round proves nothing about the race and is discarded
/// whole by [`rounds`], never patched by a serial rerun.
type Spec<'a> = (Vec<String>, Vec<(&'a str, &'a str)>);

fn queued(root: &Root, specs: &[Spec]) -> Option<Vec<Run>> {
    let lock = root.hold_state_lock();
    let mut kids: Vec<_> = specs
        .iter()
        .map(|(a, e)| nas_spawn_env(&root.state(), &refs(a), e))
        .collect();
    lock.release_after_children_queue(&mut kids, Duration::from_millis(400));
    let runs: Vec<Run> = kids.into_iter().map(nas_wait).collect();
    if runs.iter().any(Run::is_busy) {
        eprintln!("a queued child lost the lock wait; the round is redone on a fresh fixture");
        return None;
    }
    Some(runs)
}

/// Runs `n` race rounds. A round returns `None` when [`queued`] discarded
/// it; it is then redone from a fresh fixture (`attempt` makes the tag new),
/// up to five times, so every asserted round used the original replies.
fn rounds(n: u32, mut round: impl FnMut(u32, u32) -> Option<()>) {
    for r in 0..n {
        let done = (0..5).any(|attempt| round(r, attempt).is_some());
        assert!(
            done,
            "round {r}: every attempt had a child lose the lock wait"
        );
    }
}

type Run = acc::Run;

// ===========================================================================
// J3a
// ===========================================================================

/// Two `nas` start a test on the same disk: exactly one commits, the other
/// is `E_CONFLICT` / `resource_busy` naming the winner's `job_id`.
#[test]
fn j3a_two_processes_on_one_disk_exactly_one_starts_and_the_other_is_resource_busy() {
    rounds(3, |round, attempt| {
        let root = seeded(&format!("x301a-j3a1-{round}-{attempt}"), "home-4bay");
        let rev = root.revision();
        let a = smart_args("disk1");
        let spec = (a, vec![(JOB_SECS, "3600")]);
        let runs = queued(&root, &[spec.clone(), spec])?;
        let (ok, lost): (Vec<&Run>, Vec<&Run>) = runs.iter().partition(|r| r.code == 0);
        assert_eq!(ok.len(), 1, "round {round}: exactly one success");
        assert_eq!(lost.len(), 1);
        let id = ok[0].env["data"]["job"]["id"].as_u64().expect("id");
        let l = lost[0];
        assert_eq!(l.err_code(), "E_CONFLICT", "round {round}: {}", l.env);
        assert_eq!(l.env["error"]["details"]["reason"], json!("resource_busy"));
        assert_eq!(l.env["error"]["details"]["job_id"], json!(id), "{}", l.env);
        assert_eq!(l.env["ok"], json!(false));
        assert_eq!(root.revision(), rev + 1, "one commit");
        assert_eq!(job_events(&root), [(id, "started".to_owned())]);
        let list = nas(&root.state(), &["job", "list"]);
        assert_eq!(list.env["data"]["jobs"].as_array().unwrap().len(), 1);
        assert_complete(&root, "j3a one disk");
        Some(())
    });
}

/// Two members of the same pool test in parallel; the unused disk too.
#[test]
fn j3a_two_members_of_one_pool_both_start() {
    rounds(1, |_, attempt| {
        j3a_two_members(&seeded(&format!("x301a-j3a2-{attempt}"), "home-4bay"))
    });
}

fn j3a_two_members(root: &Root) -> Option<()> {
    let rev = root.revision();
    let specs = [
        (smart_args("disk1"), vec![(JOB_SECS, "3600")]),
        (smart_args("disk2"), vec![(JOB_SECS, "3600")]),
    ];
    let runs = queued(root, &specs)?;
    for r in &runs {
        assert_eq!(r.code, 0, "{}", r.env);
        assert_eq!(r.env["data"]["job"]["phase"], json!("running"));
    }
    let ids: BTreeSet<u64> = runs
        .iter()
        .map(|r| r.env["data"]["job"]["id"].as_u64().unwrap())
        .collect();
    assert_eq!(ids.len(), 2, "two distinct Jobs");
    assert_eq!(root.revision(), rev + 2, "one commit each");
    let claims: BTreeSet<u64> = runs
        .iter()
        .flat_map(|r| r.env["data"]["job"]["claims"].as_array().unwrap().clone())
        .map(|c| c.as_u64().unwrap())
        .collect();
    assert_eq!(claims.len(), 2, "disjoint claims");
    assert_eq!(job_events(root).len(), 2);
    assert_complete(root, "j3a two members");
    // A third start on a claimed member is refused with its Job id.
    let a = smart_args("disk1");
    let r = nas_env(&root.state(), &refs(&a), &[(JOB_SECS, "3600")]);
    assert_eq!(r.err_code(), "E_CONFLICT", "{}", r.env);
    assert_eq!(r.env["error"]["details"]["reason"], json!("resource_busy"));
    assert!(ids.contains(&r.env["error"]["details"]["job_id"].as_u64().unwrap()));
    Some(())
}

// ===========================================================================
// J4
// ===========================================================================

#[test]
fn j4_two_processes_settle_at_once_one_commit_and_the_same_terminal_reply() {
    rounds(3, |round, attempt| {
        let root = seeded(&format!("x301a-j4s-{round}-{attempt}"), "home-4bay");
        let id = start(&root, "disk1", "0");
        let rev = root.revision();
        let a: Vec<String> = ["job", "settle", &id.to_string()]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let runs = queued(&root, &[(a.clone(), vec![]), (a, vec![])])?;
        for r in &runs {
            assert_eq!(r.code, 0, "round {round}: {}", r.env);
            assert_eq!(r.env["data"]["job"]["phase"], json!("succeeded"));
        }
        assert_eq!(
            runs[0].env["data"]["job"], runs[1].env["data"]["job"],
            "round {round}: the same terminal record"
        );
        assert_eq!(root.revision(), rev + 1, "round {round}: +1 only");
        assert_eq!(
            job_events(&root),
            [(id, "started".to_owned()), (id, "succeeded".to_owned())]
        );
        assert_complete(&root, "j4 settle");
        Some(())
    });
}

#[test]
fn j4_cancel_of_a_due_job_is_job_finished_and_writes_nothing() {
    let root = seeded("x301a-j4c0", "home-4bay");
    let id = start(&root, "disk1", "0");
    let snap = root.snapshot();
    let r = nas_env(
        &root.state(),
        &["job", "cancel", &id.to_string()],
        &[(JOB_SECS, "0")],
    );
    r.assert_refused("E_PRECONDITION", "job_finished");
    assert!(root.snapshot() == snap, "job_finished wrote");
    // The hint says to settle; it still works.
    let s = nas(&root.state(), &["job", "settle", &id.to_string()]);
    assert_eq!(s.code, 0, "{}", s.env);
    assert_eq!(s.env["data"]["job"]["phase"], json!("succeeded"));
}

#[test]
fn j4_settle_first_is_job_running_then_cancel_succeeds_and_settle_never_says_cancelled() {
    let root = seeded("x301a-j4sf", "home-4bay");
    let id = start(&root, "disk1", "3600");
    let ids = id.to_string();
    let snap = root.snapshot();
    let s = nas(&root.state(), &["job", "settle", &ids]);
    s.assert_refused("E_PRECONDITION", "job_running");
    assert_ne!(s.env["data"]["job"]["phase"], json!("cancelled"));
    assert!(root.snapshot() == snap, "job_running wrote");
    let c = nas(&root.state(), &["job", "cancel", &ids]);
    assert_eq!(c.code, 0, "{}", c.env);
    assert_eq!(c.env["data"]["job"]["phase"], json!("cancelled"));
    assert_eq!(
        job_events(&root),
        [(id, "started".to_owned()), (id, "cancelled".to_owned())]
    );
    assert_complete(&root, "j4 settle first");
}

#[test]
fn j4_cancel_first_then_settle_returns_the_cancelled_record_and_bytes_stay() {
    let root = seeded("x301a-j4cf", "home-4bay");
    let id = start(&root, "disk1", "3600");
    let ids = id.to_string();
    let c = nas(&root.state(), &["job", "cancel", &ids]);
    assert_eq!(c.code, 0, "{}", c.env);
    let rev = root.revision();
    let snap = root.snapshot();
    let s = nas(&root.state(), &["job", "settle", &ids]);
    assert_eq!(s.code, 0, "{}", s.env);
    assert_eq!(
        s.env["data"]["job"]["phase"],
        json!("cancelled"),
        "{}",
        s.env
    );
    assert_eq!(
        s.env["data"]["job"], c.env["data"]["job"],
        "the same record"
    );
    assert!(root.snapshot() == snap, "settle of a cancelled Job wrote");
    // A second cancel is an idempotent read too.
    let c2 = nas(&root.state(), &["job", "cancel", &ids]);
    assert_eq!(c2.code, 0, "{}", c2.env);
    assert!(root.snapshot() == snap, "re-cancel wrote");
    assert_eq!(root.revision(), rev);
    assert_eq!(
        job_events(&root)
            .iter()
            .filter(|e| e.1 == "cancelled")
            .count(),
        1
    );
}

/// Settle and cancel race for the lock on a Job that is not due: whoever
/// gets the lock first, cancel succeeds exactly once, settle is either
/// `job_running` or the cancelled record, never a success.
#[test]
fn j4_settle_and_cancel_racing_on_a_running_job() {
    rounds(6, |round, attempt| {
        let root = seeded(&format!("x301a-j4r-{round}-{attempt}"), "home-4bay");
        let id = start(&root, "disk1", "3600");
        let rev = root.revision();
        let ids = id.to_string();
        let to = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<String>>();
        let settle = (to(&["job", "settle", &ids]), vec![]);
        let cancel = (to(&["job", "cancel", &ids]), vec![]);
        let runs = if round % 2 == 0 {
            queued(&root, &[settle, cancel])?
        } else {
            let mut r = queued(&root, &[cancel, settle])?;
            r.reverse();
            r
        };
        let (s, c) = (&runs[0], &runs[1]);
        assert_eq!(c.code, 0, "round {round}: cancel always wins: {}", c.env);
        assert_eq!(c.env["data"]["job"]["phase"], json!("cancelled"));
        if s.code == 0 {
            assert_eq!(
                s.env["data"]["job"]["phase"],
                json!("cancelled"),
                "round {round}: settle never reports success of a cancelled Job: {}",
                s.env
            );
        } else {
            s.assert_refused("E_PRECONDITION", "job_running");
        }
        assert_eq!(root.revision(), rev + 1, "round {round}: one commit");
        assert_eq!(
            job_events(&root),
            [(id, "started".to_owned()), (id, "cancelled".to_owned())],
            "round {round}"
        );
        assert_complete(&root, "j4 race");
        Some(())
    });
}

#[test]
fn j4_two_cancels_at_once_commit_once() {
    rounds(1, |_, attempt| {
        let root = seeded(&format!("x301a-j4cc-{attempt}"), "home-4bay");
        let id = start(&root, "disk1", "3600");
        let rev = root.revision();
        let a: Vec<String> = ["job", "cancel", &id.to_string()]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let runs = queued(&root, &[(a.clone(), vec![]), (a, vec![])])?;
        for r in &runs {
            assert_eq!(r.code, 0, "{}", r.env);
            assert_eq!(r.env["data"]["job"]["phase"], json!("cancelled"));
        }
        assert_eq!(runs[0].env["data"]["job"], runs[1].env["data"]["job"]);
        assert_eq!(root.revision(), rev + 1);
        Some(())
    });
}

// ===========================================================================
// J7a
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
    /// the file ends in the middle of the line.
    Half,
    /// `audit_flush` fault: the line is whole.
    Complete,
    /// a pending tail from an earlier commit, then the op commits for real.
    PendingThenCommit,
    /// a pending tail, then the op's append fails too.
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
    /// The Job the op acts on (`Settle`, `Cancel`); the started one for `Start`
    /// once known.
    job: Option<u64>,
}

fn scene(tag: &str, op: Op) -> Scene {
    let root = seeded(tag, "home-4bay");
    let job = match op {
        Op::Start => None,
        Op::Settle => Some(start(&root, "disk1", "0")),
        Op::Cancel => Some(start(&root, "disk1", "3600")),
    };
    Scene { root, job }
}

fn op_run(s: &Scene, op: Op, fault: Option<&str>) -> Run {
    let mut env: Vec<(&str, &str)> = Vec::new();
    if op == Op::Start {
        env.push((JOB_SECS, "3600"));
    }
    if let Some(f) = fault {
        env.push((FAULT, f));
    }
    let args: Vec<String> = match op {
        Op::Start => smart_args("disk1"),
        Op::Settle => vec!["job".into(), "settle".into(), s.job.unwrap().to_string()],
        Op::Cancel => vec!["job".into(), "cancel".into(), s.job.unwrap().to_string()],
    };
    nas_env(&s.root.state(), &refs(&args), &env)
}

/// The event line the op appends, for the Job `id`.
fn op_event(op: Op) -> &'static str {
    match op {
        Op::Start => "started",
        Op::Settle => "succeeded",
        Op::Cancel => "cancelled",
    }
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

/// One J7a scenario up to (not including) the recovery; returns the Job id,
/// the number of audit lines before the op and the extra lines a pending
/// `share create` adds.
fn faulted(s: &mut Scene, op: Op, tail: Tail, what: &str) -> (u64, usize, usize) {
    let base_lines = s.root.audit_lines().len();
    let rev = s.root.revision();
    let mut extra = 0;
    let mut extra_rev = 0;
    if matches!(tail, Tail::PendingThenCommit | Tail::PendingThenFault) {
        let a = ["share", "create", "p1", "--volume", "volume1"];
        let r = nas_env(&s.root.state(), &a, &[(FAULT, "audit_append")]);
        assert_partial(&r, what);
        assert_eq!(
            r.env["error"]["details"]["revision"],
            json!(rev + 1),
            "{what}"
        );
        extra = 1;
        extra_rev = 1;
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
            json!(rev + extra_rev + 1),
            "{what}: E_PARTIAL names the committed revision: {}",
            r.env
        );
    } else {
        assert_eq!(r.code, 0, "{what}: {}", r.env);
    }
    if op == Op::Start {
        s.job = Some(
            r.env["data"]["job"]["id"]
                .as_u64()
                .or_else(|| r.env["error"]["details"]["job_id"].as_u64())
                .unwrap_or_else(|| first_job(&s.root)),
        );
    }
    assert_eq!(s.root.revision(), rev + extra_rev + 1, "{what}: committed");
    // The actual tail bytes the op left (before any restart query).
    let id = s.job.unwrap();
    let appended = s.root.files().appended_since(&pre);
    let op_line = |line: &Value| {
        assert_eq!(line["kind"], json!("commit"), "{what}: {line}");
        assert_eq!(
            line["job"],
            json!({ "id": id, "event": op_event(op) }),
            "{what}"
        );
        assert_eq!(line["revision"], json!(rev + extra_rev + 1), "{what}");
    };
    let pending = unconfirmed(&s.root);
    match tail {
        // Nothing reached the file; the committed line is only in the
        // state's unconfirmed bytes.
        Tail::Missing | Tail::PendingThenFault => {
            assert!(appended.is_empty(), "{what}: {} bytes", appended.len());
            let owed = json_lines(&pending);
            op_line(owed.last().expect("owed line"));
            assert_eq!(owed.len(), 1 + extra, "{what}: owed lines");
        }
        // Exactly one whole line, byte-equal to the committed bytes.
        Tail::Complete => {
            assert_eq!(raw_lines(&appended).len(), 1, "{what}");
            assert!(appended.ends_with(b"\n"), "{what}");
            assert!(pending.ends_with(&appended), "{what}: the committed bytes");
            op_line(&json_lines(&appended)[0]);
        }
        // The pending line and then the op's own, both whole.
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
            // Half a line: a strict prefix of the committed line, no LF.
            let half = s.root.files().appended_since(&pre);
            assert_eq!(half, full[..full.len() / 2], "{what}");
            assert!(!half.contains(&b'\n'), "{what}");
        }
    }
    (id, base_lines, extra)
}

/// The Job of a root with exactly one (read through a fresh process).
fn first_job(root: &Root) -> u64 {
    let l = nas(&root.state(), &["job", "list", "--state", "all"]);
    assert_eq!(l.code, 0, "{}", l.env);
    let jobs = l.env["data"]["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 1, "{}", l.env);
    jobs[0]["id"].as_u64().unwrap()
}

fn phase_of(root: &Root, id: u64) -> String {
    let g = nas(&root.state(), &["job", "get", &id.to_string()]);
    assert_eq!(g.code, 0, "{}", g.env);
    g.env["data"]["job"]["phase"].as_str().unwrap().to_owned()
}

fn expected_phase(op: Op) -> &'static str {
    match op {
        Op::Start => "running",
        Op::Settle => "succeeded",
        Op::Cancel => "cancelled",
    }
}

#[test]
fn j7a_after_commit_failures_are_e_partial_and_every_tail_recovers_by_repair_or_the_next_commit() {
    for op in OPS {
        for tail in TAILS {
            for by_repair in [true, false] {
                let what = format!(
                    "{op:?}/{tail:?}/{}",
                    if by_repair { "repair" } else { "commit" }
                );
                let mut s = scene(&format!("x301a-j7a-{op:?}-{tail:?}-{by_repair}"), op);
                let (id, base_lines, extra) = faulted(&mut s, op, tail, &what);
                let root = &s.root;

                // A restart: fresh processes (CLI and MCP) agree on the
                // committed Job, and these reads leave the chain tail (and
                // the state) byte for byte as the fault left it.
                let tail_bytes = root.files();
                assert_eq!(phase_of(root, id), expected_phase(op), "{what}");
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
                    let again = nas(
                        &root.state(),
                        &[
                            "job",
                            if op == Op::Settle { "settle" } else { "cancel" },
                            &id.to_string(),
                        ],
                    );
                    assert_eq!(again.code, 0, "{what}: {}", again.env);
                    assert_eq!(root.files(), before, "{what}: a re-run wrote");
                }

                let before = root.files();
                let committed_lines = if by_repair {
                    let r = nas(&root.state(), &["audit", "repair"]);
                    assert_eq!(r.code, 0, "{what}: {}", r.env);
                    let after = root.files();
                    assert_eq!(after.state, before.state, "{what}: repair keeps the state");
                    base_lines + 1 + extra
                } else {
                    let r = nas(
                        &root.state(),
                        &["share", "create", "nextc", "--volume", "volume1"],
                    );
                    assert_eq!(r.code, 0, "{what}: {}", r.env);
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
                // The chain has no duplicate request ids on job lines.
                let reqs: Vec<String> = root
                    .audit_lines()
                    .iter()
                    .filter(|l| !l["job"].is_null())
                    .map(|l| l["request_id"].to_string())
                    .collect();
                let uniq: BTreeSet<&String> = reqs.iter().collect();
                assert_eq!(uniq.len(), reqs.len(), "{what}");
                assert_eq!(phase_of(root, id), expected_phase(op), "{what}");
            }
        }
    }
}

/// Before the commit point (`state_persist`) nothing changes, not even with a
/// pending tail; the same request then succeeds.
#[test]
fn j7a_state_persist_before_the_commit_point_changes_no_byte() {
    for op in OPS {
        for pending in [false, true] {
            let what = format!("{op:?}/pending={pending}");
            let s = scene(&format!("x301a-j7sp-{op:?}-{pending}"), op);
            if pending {
                let a = ["share", "create", "p1", "--volume", "volume1"];
                let r = nas_env(&s.root.state(), &a, &[(FAULT, "audit_append")]);
                assert_partial(&r, &what);
            }
            let snap = s.root.snapshot();
            let files = s.root.files();
            let r = op_run(&s, op, Some("state_persist"));
            assert_eq!(r.env["ok"], json!(false), "{what}: {}", r.env);
            assert_ne!(r.err_code(), "E_PARTIAL", "{what}: {}", r.env);
            assert!(s.root.snapshot() == snap, "{what}: bytes changed");
            assert_eq!(s.root.files(), files, "{what}");
            // Nothing was half done: a plain retry commits.
            let mut s = s;
            let r = op_run(&s, op, None);
            assert_eq!(r.code, 0, "{what}: retry: {}", r.env);
            if op == Op::Start {
                s.job = Some(r.env["data"]["job"]["id"].as_u64().unwrap());
            }
            assert_eq!(
                phase_of(&s.root, s.job.unwrap()),
                expected_phase(op),
                "{what}"
            );
            assert_complete(&s.root, &what);
        }
    }
}

/// A lost reply is not an `E_PARTIAL`: the caller finds the Job through
/// `job.list` with `state = all` (§6.7), also after somebody settled it, and
/// does not resend (a resend is `resource_busy`, naming the Job).
#[test]
fn j7a_a_lost_start_reply_is_found_through_job_list_state_all() {
    let root = seeded("x301a-j7lost", "home-4bay");
    let disk = nas(&root.state(), &["storage", "disk", "get", "disk1"]);
    let uid = disk.env["data"]["disk"]["uid"].as_u64().expect("uid");
    // The reply is dropped on the floor: the caller only knows its input.
    let a = smart_args("disk1");
    let lost = nas_env(&root.state(), &refs(&a), &[(JOB_SECS, "0")]);
    drop(lost);
    let rev = root.revision();
    let find = |state: &str| -> Vec<Value> {
        let l = nas(&root.state(), &["job", "list", "--state", state]);
        assert_eq!(l.code, 0, "{}", l.env);
        l.env["data"]["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|j| {
                j["capability"] == json!("storage.smart.test")
                    && j["target"] == json!(uid)
                    && j["claims"] == json!([uid])
            })
            .cloned()
            .collect()
    };
    let found = find("all");
    assert_eq!(found.len(), 1, "{found:?}");
    let id = found[0]["id"].as_u64().unwrap();
    assert_eq!(found[0]["started_by"]["via"], json!("cli"));
    assert!(found[0]["start_request_id"].as_str().is_some());
    // A resend would be refused, naming the same Job.
    let r = nas_env(&root.state(), &refs(&a), &[(JOB_SECS, "0")]);
    assert_eq!(r.err_code(), "E_CONFLICT", "{}", r.env);
    assert_eq!(r.env["error"]["details"]["job_id"], json!(id));
    assert_eq!(root.revision(), rev);
    // Somebody settles it: `active` no longer shows it, `all` still does.
    let s = nas(&root.state(), &["job", "settle", &id.to_string()]);
    assert_eq!(s.code, 0, "{}", s.env);
    assert!(find("active").is_empty(), "active lists only running Jobs");
    let again = find("all");
    assert_eq!(again.len(), 1);
    assert_eq!(again[0]["phase"], json!("succeeded"));
    assert_eq!(again[0]["start_request_id"], found[0]["start_request_id"]);
}

// ===========================================================================
// J18
// ===========================================================================

struct Mcp(acc::McpProc);

impl Mcp {
    fn call(&mut self, tool: &str, args: Value) -> Value {
        let e = envelope(&self.0.call_tool(tool, args));
        assert_eq!(e["ok"], json!(true), "{tool}: {e}");
        e["data"]["job"].clone()
    }
    fn start(&mut self, disk: &str) -> Value {
        self.call(
            "nas_storage_smart_test",
            json!({"disk": disk, "kind": "short"}),
        )
    }
    fn settle(&mut self, id: u64) -> Value {
        let j = self.call("nas_job_settle", json!({ "id": id }));
        assert_eq!(j["phase"], json!("succeeded"), "{j}");
        j
    }
}

fn job_present(root: &Root, id: u64) -> bool {
    let g = nas(&root.state(), &["job", "get", &id.to_string()]);
    if g.code == 0 {
        true
    } else {
        assert_eq!(g.err_code(), "E_NOT_FOUND", "{}", g.env);
        false
    }
}

fn terminal_ids(root: &Root) -> Vec<(u64, u64)> {
    let doc = root.state_doc();
    let mut v: Vec<(u64, u64)> = doc["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|j| j["phase"] != json!("running"))
        .map(|j| {
            (
                j["id"].as_u64().unwrap(),
                j["finished_rev"].as_u64().expect("finished_rev"),
            )
        })
        .collect();
    v.sort_by_key(|(_, rev)| *rev);
    v
}

/// J18 through `nas-mcp` (one long-lived process runs the 250+ transitions,
/// `JOB_SECS=0` start + settle each) and `nas` for the reads.
#[test]
fn j18_retention_keeps_the_newest_256_terminal_jobs_by_finished_rev_and_never_trims_running() {
    let root = seeded("x301a-j18", "home-4bay");
    // Every process of this test judges time at the state's floor, set one
    // day ahead of the wall clock (a valid state: the clock is behind the
    // floor, `now_eff = time_floor`). So every transition below happens in
    // the same effective second, and retention can only order the terminal
    // Jobs by `finished_rev`.
    let floor = u64::try_from(now_unix_ms() / 1000).unwrap() + 86_400;
    let mut doc = root.state_doc();
    doc["time_floor"] = json!(floor);
    std::fs::write(root.state_json(), serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    // A running Job that must survive everything (started first, lowest
    // `started_rev`).
    let running = start(&root, "disk4", "3600");
    let mut p = Mcp(acc::spawn_mcp_env(&root.state(), &[], &[(JOB_SECS, "0")]));
    let mut finished: BTreeMap<u64, u64> = BTreeMap::new(); // id -> finished_rev
    let mut started: BTreeMap<u64, (u64, String)> = BTreeMap::new(); // id -> (started_rev, req id)
    let note_start = |j: &Value, started: &mut BTreeMap<u64, (u64, String)>| -> u64 {
        let id = j["id"].as_u64().unwrap();
        let prev = started.insert(
            id,
            (
                j["started_rev"].as_u64().unwrap(),
                j["start_request_id"].as_str().unwrap().to_owned(),
            ),
        );
        assert!(prev.is_none(), "uid {id} reused");
        id
    };

    // Same-second reverse-order settlement: three Jobs on three disks start
    // together and settle C, B, A; `finished_rev` follows the settle order,
    // not the id.
    let a = note_start(&p.start("disk1"), &mut started);
    let b = note_start(&p.start("disk2"), &mut started);
    let c = note_start(&p.start("disk3"), &mut started);
    assert!(a < b && b < c);
    for id in [c, b, a] {
        let j = p.settle(id);
        finished.insert(id, j["finished_rev"].as_u64().unwrap());
    }
    assert!(finished[&c] < finished[&b] && finished[&b] < finished[&a]);
    // The same second, explicitly: equal `finished_at` for all three, so the
    // trim order below is decided by `finished_rev` alone (not id, not time).
    let doc = root.state_doc();
    let finished_at = |id: u64| {
        doc["jobs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|j| j["id"] == json!(id))
            .and_then(|j| j["finished_at"].as_u64())
            .expect("finished_at")
    };
    assert_eq!(finished_at(a), floor, "settled at the floor second");
    assert_eq!(finished_at(b), floor);
    assert_eq!(finished_at(c), floor);

    // 254 more on the same disk (two Jobs on one target, the earlier one
    // settled): 3 + 254 = 257 terminal Jobs are 1 over the bound.
    let mut same_target: Vec<u64> = Vec::new();
    for _ in 0..254 {
        let id = note_start(&p.start("disk1"), &mut started);
        let j = p.settle(id);
        finished.insert(id, j["finished_rev"].as_u64().unwrap());
        same_target.push(id);
    }
    let kept = terminal_ids(&root);
    assert_eq!(kept.len(), 256, "bounded at 256");
    assert!(
        !job_present(&root, c),
        "oldest by finished_rev (C) is trimmed"
    );
    assert!(
        job_present(&root, b),
        "B has the larger id but is not oldest"
    );
    assert!(job_present(&root, a), "A has the smallest id and is kept");
    let g = nas(&root.state(), &["job", "get", &c.to_string()]);
    assert_eq!(g.err_code(), "E_NOT_FOUND");
    assert!(job_present(&root, running), "running is never trimmed");

    // One more trims B, then A, in finished_rev order: B (larger id, settled
    // first in the same second) goes while A (smaller id, settled after B in
    // that second) stays; the next one trims A.
    for (expect_gone, expect_kept) in [(b, Some(a)), (a, None)] {
        let id = note_start(&p.start("disk1"), &mut started);
        let j = p.settle(id);
        assert_eq!(j["finished_at"], json!(floor), "{j}");
        finished.insert(id, j["finished_rev"].as_u64().unwrap());
        same_target.push(id);
        assert!(!job_present(&root, expect_gone), "{expect_gone} trimmed");
        if let Some(k) = expect_kept {
            assert!(
                job_present(&root, k),
                "{k} kept: same second, later finished_rev"
            );
        }
    }
    // And a few more: steady state.
    for _ in 0..4 {
        let id = note_start(&p.start("disk1"), &mut started);
        let j = p.settle(id);
        finished.insert(id, j["finished_rev"].as_u64().unwrap());
        same_target.push(id);
    }
    acc::mcp_finish(p.0);

    // The kept set is exactly the 256 newest by finished_rev.
    let mut by_rev: Vec<(u64, u64)> = finished.iter().map(|(i, r)| (*i, *r)).collect();
    by_rev.sort_by_key(|(_, r)| *r);
    let want: Vec<(u64, u64)> = by_rev[by_rev.len() - 256..].to_vec();
    assert_eq!(terminal_ids(&root), want, "newest 256 by finished_rev");
    assert!(job_present(&root, running));
    let list = nas(&root.state(), &["job", "list", "--state", "all"]);
    assert_eq!(list.code, 0, "{}", list.env);
    let jobs = list.env["data"]["jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 257, "256 terminal + 1 running");
    assert_eq!(jobs[0]["id"], json!(running), "running first");
    let revs: Vec<u64> = jobs[1..]
        .iter()
        .map(|j| j["finished_rev"].as_u64().unwrap())
        .collect();
    assert!(
        revs.windows(2).all(|w| w[0] > w[1]),
        "descending finished_rev"
    );

    // Two Jobs on the same target are told apart by `started_rev` and
    // `start_request_id`.
    let d1 = nas(&root.state(), &["storage", "disk", "get", "disk1"]);
    let uid = d1.env["data"]["disk"]["uid"].as_u64().unwrap();
    let on_target: Vec<&Value> = jobs.iter().filter(|j| j["target"] == json!(uid)).collect();
    assert!(on_target.len() > 200);
    let key: BTreeSet<(u64, String)> = on_target
        .iter()
        .map(|j| {
            (
                j["started_rev"].as_u64().unwrap(),
                j["start_request_id"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(key.len(), on_target.len(), "distinguishable");
    // A trimmed Job is only in the audit file; its `started` line is there.
    let trimmed = same_target[0];
    assert!(
        !job_present(&root, trimmed),
        "an early Job on disk1 is trimmed"
    );
    let lines = root.audit_lines();
    let started_line = lines
        .iter()
        .find(|l| l["job"]["id"] == json!(trimmed) && l["job"]["event"] == json!("started"))
        .expect("the audit file keeps the trimmed Job's started line");
    assert_eq!(
        started_line["request_id"].as_str().unwrap(),
        started[&trimmed].1,
        "start_request_id identifies it"
    );
    assert!(started[&trimmed].0 < started[&same_target[same_target.len() - 1]].0);

    // uids are never reused: ids are unique and below next_uid, also after
    // trimming; a recreated share gets a fresh uid.
    let doc = root.state_doc();
    let max_job = *started.keys().max().unwrap();
    let next_uid = doc["next_uid"].as_u64().unwrap();
    assert!(next_uid > max_job.max(running), "next_uid {next_uid}");
    let mk = |name: &str| {
        nas(
            &root.state(),
            &["share", "create", name, "--volume", "volume1"],
        )
    };
    assert_eq!(mk("re").code, 0);
    let uid1 = share_uid(&root, "re");
    let tok = ready_token(&root.state(), "re");
    assert_eq!(redeem(&root.state(), "re", &tok).code, 0);
    assert_eq!(mk("re").code, 0);
    let uid2 = share_uid(&root, "re");
    assert!(uid1 > max_job && uid2 > uid1, "{uid1} {uid2} {max_job}");
    assert!(
        !started.contains_key(&uid1) && !started.contains_key(&uid2),
        "no Job id is reused as a share uid"
    );

    // The profile loads and chains: reads, doctor, verify.
    for args in [
        &["job", "list", "--state", "all"][..],
        &["storage", "disk", "list"],
        &["doctor"],
    ] {
        let r = nas(&root.state(), args);
        assert_eq!(r.env["ok"], json!(true), "{args:?}: {}", r.env);
        if args == ["doctor"] {
            assert_eq!(r.env["data"]["summary"]["fail"], json!(0), "{}", r.env);
            assert_eq!(r.env["data"]["summary"]["skip"], json!(0), "{}", r.env);
        }
    }
    assert_complete(&root, "j18");
}

fn share_uid(root: &Root, name: &str) -> u64 {
    root.state_doc()["shares"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == json!(name))
        .unwrap_or_else(|| panic!("no share {name}"))["uid"]
        .as_u64()
        .expect("share uid")
}

// ===========================================================================
// J12 completeness (batch-2 writer; run by `cargo xtask accept`)
// ===========================================================================

fn b2_ok(root: &Root, args: &[&str]) -> Run {
    let r = b2(&root.state(), args);
    assert_eq!(r.code, 0, "batch-2 {args:?}: {}", r.env);
    r
}

fn b2_issue_approved(root: &Root, name: &str) -> String {
    let tok = b2_ok(root, &["share", "delete", name, "--dry-run"]).token();
    let a = b2_approve(&root.state(), &tok);
    assert_eq!(a.code, 0, "batch-2 approver: {} {}", a.stdout, a.stderr);
    tok
}

const TTL5: &str = "[profiles.default]\nmax_risk = \"admin\"\ntoken_ttl_secs = 5\n";

/// J12: tokens the batch-2 writer left behind. After the migrate the approved
/// unredeemed one redeems exactly once, the used one stays `replayed` and the
/// expired one stays `expired`; each refusal is one audit line and changes no
/// state. The policy-mismatch token has its own fixture (the mismatch is made
/// on v2, before the migrate): see
/// `j12_batch2_policy_mismatch_made_on_v2_keeps_policy_changed_after_migrate`.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_tokens_unredeemed_once_and_expired_used_keep_their_refusals() {
    let root = Root::new("x301a-j12tok");
    root.config(ADMIN);
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    for n in ["ok", "used", "exp"] {
        b2_ok(&root, &["share", "create", n, "--volume", "volume1"]);
    }
    let tok_used = b2_issue_approved(&root, "used");
    let r = b2(
        &root.state(),
        &["share", "delete", "used", "--confirm-token", &tok_used],
    );
    assert_eq!(r.code, 0, "batch-2 redeems: {}", r.env);
    let tok_ok = b2_issue_approved(&root, "ok");
    root.config(TTL5);
    let tok_exp = b2_ok(&root, &["share", "delete", "exp", "--dry-run"]).token();
    let exp = payload_of(&tok_exp)["exp"].as_u64().expect("exp");
    root.config(ADMIN);
    sleep_until_unix_ms(u128::from(exp) * 1000 + 300);
    assert_eq!(root.schema(), 2);

    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(root.schema(), CURRENT_SCHEMA);

    // Used: replayed (the token is still valid in time and policy).
    let before = root.files();
    let r = redeem(&root.state(), "used", &tok_used);
    r.assert_refused("E_PLAN_INVALID", "replayed");
    assert_eq!(r.code, 6, "{}", r.env);
    assert_one_refusal(
        &before,
        &root.files(),
        "share.delete",
        "E_PLAN_INVALID",
        "replayed",
        &tok_used,
    );

    // Approved, unredeemed: exactly once.
    let r = redeem(&root.state(), "ok", &tok_ok);
    assert_eq!(r.code, 0, "the batch-2 approval still counts: {}", r.env);
    let before = root.files();
    let r = redeem(&root.state(), "ok", &tok_ok);
    r.assert_refused("E_PLAN_INVALID", "replayed");
    assert_one_refusal(
        &before,
        &root.files(),
        "share.delete",
        "E_PLAN_INVALID",
        "replayed",
        &tok_ok,
    );

    // Expired.
    let before = root.files();
    let r = redeem(&root.state(), "exp", &tok_exp);
    r.assert_refused("E_PLAN_STALE", "expired");
    assert_one_refusal(
        &before,
        &root.files(),
        "share.delete",
        "E_PLAN_STALE",
        "expired",
        &tok_exp,
    );

    let mut names = root.share_names();
    names.sort();
    assert_eq!(names, ["exp"], "only the redeemed deletes happened");
    assert_eq!(migrate_lines(&root), 1);
    assert_complete(&root, "j12 tokens");
}

/// J12: the policy-mismatch token is made on v2. The batch-2 `nas` issues
/// and its approver approves a `share.delete` token; the profile policy then
/// changes on the v2 fixture (config `deny`), and the batch-2 `nas` itself
/// refuses that token there as `policy_changed`. Only then the migrate runs;
/// afterwards the candidate keeps the original refusal: `E_PLAN_STALE` /
/// `policy_changed`, one refusal line, no state change, nonce unconsumed.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_policy_mismatch_made_on_v2_keeps_policy_changed_after_migrate() {
    let root = Root::new("x301a-j12pol");
    root.config(ADMIN);
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    b2_ok(&root, &["share", "create", "pol", "--volume", "volume1"]);
    let tok = b2_issue_approved(&root, "pol");
    // The mismatch is created on v2, before any migrate.
    root.config(&format!("{ADMIN}deny = [\"share.update\"]\n"));
    let before = root.files();
    let r = b2(
        &root.state(),
        &["share", "delete", "pol", "--confirm-token", &tok],
    );
    assert_eq!(r.err_code(), "E_PLAN_STALE", "batch-2 on v2: {}", r.env);
    assert_eq!(r.reason(), "policy_changed", "batch-2 on v2: {}", r.env);
    let after = root.files();
    assert_eq!(after.state, before.state, "batch-2 refusal keeps the state");
    assert_eq!(root.schema(), 2);

    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert!(
        root.state_doc()["consumed_nonces"]
            .as_array()
            .is_none_or(|v| v.is_empty())
    );

    let before = root.files();
    let r = redeem(&root.state(), "pol", &tok);
    r.assert_refused("E_PLAN_STALE", "policy_changed");
    assert_one_refusal(
        &before,
        &root.files(),
        "share.delete",
        "E_PLAN_STALE",
        "policy_changed",
        &tok,
    );
    assert_eq!(root.share_names(), ["pol"]);
    assert_eq!(migrate_lines(&root), 1);
    assert_complete(&root, "j12 policy mismatch");
}

fn migrate_lines(root: &Root) -> usize {
    root.kinds().iter().filter(|k| *k == "migrate").count()
}

/// J12: a v2 profile without its key. The migrate commits v3 and then reports
/// `E_PARTIAL` / `key_missing` (§5.2) without creating a key; the re-run is
/// the §5.3 answer, byte for byte.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_profile_without_its_key_reports_key_missing_and_creates_none() {
    let root = Root::new("x301a-j12key");
    root.config(ADMIN);
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    b2_ok(&root, &["share", "create", "media", "--volume", "volume1"]);
    std::fs::remove_file(root.key_path()).expect("remove the v2 key");
    let rev = root.revision();
    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.err_code(), "E_PARTIAL", "{}", m.env);
    assert_eq!(m.reason(), "key_missing", "{}", m.env);
    assert_eq!(m.env["error"]["details"]["schema_version"], json!(3));
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert_eq!(root.revision(), rev + 1);
    assert!(!root.key_path().exists(), "no key created");
    let snap = root.snapshot();
    let m = nas(&root.state(), &["migrate"]);
    m.assert_refused("E_PRECONDITION", "key_missing");
    assert!(root.snapshot() == snap, "the re-run wrote");
    assert_eq!(migrate_lines(&root), 1);
}

/// J12: a `broken` v2 chain: migrate is refused with `audit_chain_broken` and
/// writes nothing; `nas audit reanchor` (allowed on v2, no version change)
/// reopens it and the migrate then goes through with one 2->3 line.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_broken_chain_is_refused_until_reanchor_then_migrates() {
    let root = Root::new("x301a-j12brk");
    root.config(ADMIN);
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    for n in ["a", "b", "c", "d"] {
        b2_ok(&root, &["share", "create", n, "--volume", "volume1"]);
    }
    let lines = raw_lines(&std::fs::read(root.audit()).unwrap());
    assert!(lines.len() >= 5, "{}", lines.len());
    // The newest two lines are gone: the tail no longer matches its anchor.
    let cut: Vec<u8> = lines[..lines.len() - 2].concat();
    std::fs::write(root.audit(), &cut).unwrap();

    let snap = root.snapshot();
    let m = nas(&root.state(), &["migrate"]);
    m.assert_refused("E_PRECONDITION", "audit_chain_broken");
    assert!(root.snapshot() == snap, "a refused migrate wrote");
    assert_eq!(root.schema(), 2);

    // A non-terminal reanchor is refused; the terminal one keeps v2.
    let r = nas(&root.state(), &["audit", "reanchor"]);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    assert!(root.snapshot() == snap, "a refused reanchor wrote");
    let c = acc::pty::run_nas(
        &root.state(),
        &["audit", "reanchor"],
        acc::pty::STDIN_PIPE,
        b"",
        Some("default"),
        &[],
    );
    assert_eq!(c.code, Some(0), "{:?}", c.screen);
    assert_eq!(root.schema(), 2, "reanchor does not upgrade");
    assert_eq!(root.kinds().last().map(String::as_str), Some("reanchor"));
    // The reanchor kept the v2 format: the same top-level state fields as
    // the batch-2 state, no storage or Job members, and the batch-2 `nas`
    // itself verifies the chain as complete and keeps writing to it.
    let keys = |d: &Value| {
        d.as_object()
            .expect("state object")
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
    };
    let doc = root.state_doc();
    assert_eq!(
        keys(&doc),
        keys(&serde_json::from_slice(&snap_state(&snap)).unwrap())
    );
    for k in ["disks", "pools", "jobs"] {
        assert!(doc.get(k).is_none(), "v3 member {k} after a v2 reanchor");
    }
    let v = b2_ok(&root, &["audit", "verify"]);
    assert_eq!(v.env["data"]["status"], json!("complete"), "{}", v.env);
    b2_ok(&root, &["share", "create", "e", "--volume", "volume1"]);
    assert_eq!(root.schema(), 2);

    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert_eq!(migrate_lines(&root), 1);
    let again = nas(&root.state(), &["migrate"]);
    assert_eq!(again.code, 0, "{}", again.env);
    assert_eq!(migrate_lines(&root), 1, "a second migrate adds no line");
    let mut names = root.share_names();
    names.sort();
    assert_eq!(names, ["a", "b", "c", "d", "e"]);
}

/// `state.json` bytes inside a [`Root::snapshot`].
fn snap_state(snap: &[(std::path::PathBuf, Option<Vec<u8>>)]) -> Vec<u8> {
    snap.iter()
        .find(|(p, _)| p.file_name().is_some_and(|n| n == "state.json"))
        .and_then(|(_, b)| b.clone())
        .expect("state.json in the snapshot")
}

// ===========================================================================
// J12 ordering and faults on independent fresh fixtures (Codex 543fae7)
// ===========================================================================
//
// Every test below starts from its own profile written by an old binary; no
// profile is shared between orderings, so a v2 case never runs on a state an
// earlier round already migrated.

/// A fresh v2 `home-4bay` profile written by the batch-2 `nas` only: share
/// `media`, user `alice`.
fn b2_fresh(tag: &str) -> Root {
    let root = Root::new(tag);
    root.config(ADMIN);
    b2_ok(&root, &["init", "--seed", "home-4bay"]);
    b2_ok(&root, &["share", "create", "media", "--volume", "volume1"]);
    b2_ok(&root, &["user", "create", "alice"]);
    assert_eq!(root.schema(), 2, "the batch-2 nas writes v2");
    root
}

/// `(kind, revision)` of each audit line in `bytes`.
fn kinds_revs(bytes: &[u8]) -> Vec<(String, Option<u64>)> {
    json_lines(bytes)
        .iter()
        .map(|l| {
            (
                l["kind"].as_str().unwrap_or("").to_owned(),
                l["revision"].as_u64(),
            )
        })
        .collect()
}

fn share_uid_in(doc: &Value, name: &str) -> Option<u64> {
    doc["shares"]
        .as_array()?
        .iter()
        .find(|s| s["name"] == json!(name))?["uid"]
        .as_u64()
}

/// The batch-2 `nas` finds a newer state: `E_STATE_VERSION` with
/// `found = 3`, `supported = 2`, and not one byte (or file) of the root
/// changes.
fn assert_b2_newer_unchanged(root: &Root, args: &[&str]) {
    let files = root.files();
    let snap = root.snapshot();
    let r = b2(&root.state(), args);
    assert_eq!(r.err_code(), "E_STATE_VERSION", "{args:?}: {}", r.env);
    let d = &r.env["error"]["details"];
    assert_eq!(
        (d["found"].clone(), d["supported"].clone()),
        (json!(3), json!(2)),
        "{args:?}: {}",
        r.env
    );
    assert_eq!(root.files(), files, "{args:?}: state/audit bytes changed");
    assert!(root.snapshot() == snap, "{args:?}: a file changed");
}

/// J12, old writer first: the batch-2 writer runs to completion and its
/// commit is observed on disk (revision + 1, still v2) before the migrate
/// process even exists. The migrate then carries the share (same `uid`) into
/// v3 and the writer's audit line comes before the `migrate` line. With the
/// writer's own audit append failing (`E_PARTIAL`, tail `pending`) the
/// migrate appends the missing old line first, then its own (§5.2 step 2).
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_writer_committed_before_the_migrate_is_carried_into_v3_before_the_migrate_line() {
    for pending in [false, true] {
        let what = if pending {
            "pending tail"
        } else {
            "valid tail"
        };
        let root = b2_fresh(&format!("x301a-j12pre{}", u8::from(pending)));
        let rev0 = root.revision();
        let before = root.files();
        let create = ["share", "create", "early", "--volume", "volume1"];
        let w = if pending {
            b2_env(&root.state(), &create, &[(FAULT, "audit_append")])
        } else {
            b2(&root.state(), &create)
        };
        if pending {
            assert_eq!(w.err_code(), "E_PARTIAL", "{what}: {}", w.env);
            assert_eq!(w.env["error"]["details"]["committed"], json!(true));
        } else {
            assert_eq!(w.code, 0, "{what}: {}", w.env);
        }
        // The old writer's commit is on disk before the migrate starts.
        assert_eq!(root.schema(), 2, "{what}");
        assert_eq!(
            root.revision(),
            rev0 + 1,
            "{what}: the old writer committed"
        );
        let v2 = root.state_doc();
        let uid = share_uid_in(&v2, "early").expect("early in the v2 state");
        let mid = root.files();
        let by_writer = json_lines(&mid.appended_since(&before));
        if pending {
            assert!(by_writer.is_empty(), "{what}: {by_writer:?}");
            assert!(!unconfirmed(&root).is_empty(), "{what}: tail is pending");
        } else {
            assert_eq!(by_writer.len(), 1, "{what}: {by_writer:?}");
            assert_eq!(by_writer[0]["kind"], json!("commit"));
            assert_eq!(by_writer[0]["revision"], json!(rev0 + 1));
            assert_eq!(by_writer[0]["input"]["name"], json!("early"));
        }

        let m = nas(&root.state(), &["migrate"]);
        assert_eq!(m.code, 0, "{what}: {}", m.env);
        assert_eq!(m.env["data"]["schema_version"], json!(3));
        assert_eq!(m.env["data"]["revision"], json!(rev0 + 2));
        let after = root.files();
        let added = after.appended_since(&mid);
        let mut want = Vec::new();
        if pending {
            want.push(("commit".to_owned(), Some(rev0 + 1)));
        }
        want.push(("migrate".to_owned(), Some(rev0 + 2)));
        assert_eq!(kinds_revs(&added), want, "{what}");
        if pending {
            assert_eq!(json_lines(&added)[0]["input"]["name"], json!("early"));
        }
        // Across the whole log: the old writer's line, then the migrate line.
        let lines = root.audit_lines();
        let at_w = lines
            .iter()
            .position(|l| l["kind"] == json!("commit") && l["input"]["name"] == json!("early"))
            .expect("the old writer's line");
        let at_m = lines
            .iter()
            .position(|l| l["kind"] == json!("migrate"))
            .expect("the migrate line");
        assert!(at_w < at_m, "{what}: {at_w} vs {at_m}");
        assert_eq!(migrate_lines(&root), 1, "{what}");
        assert_eq!(root.schema(), CURRENT_SCHEMA);
        assert_eq!(
            share_uid_in(&root.state_doc(), "early"),
            Some(uid),
            "{what}: the share keeps its uid"
        );
        assert_complete(&root, what);
        assert_b2_newer_unchanged(&root, &["share", "create", "late", "--volume", "volume1"]);
    }
}

/// J12, migrate first: the test holds `state.lock`, the migrate queues on it
/// and commits once released; the commit (v3, one `migrate` line) is observed
/// before any batch-2 process starts. Every batch-2 entry then answers the
/// newer-version error (`found = 3`, `supported = 2`) and leaves state, audit
/// and the file list byte-identical, including the redemption of a token the
/// batch-2 approver approved before the migrate.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_writer_after_the_migrate_commit_is_newer_and_changes_no_byte() {
    let root = b2_fresh("x301a-j12post");
    b2_ok(&root, &["share", "create", "docs", "--volume", "volume1"]);
    let tok = b2_issue_approved(&root, "docs");
    let rev0 = root.revision();
    let lock = root.hold_state_lock();
    let mut kids = vec![acc::nas_spawn(&root.state(), &["migrate"])];
    lock.release_after_children_queue(&mut kids, Duration::from_millis(300));
    let mut m = nas_wait(kids.pop().expect("migrate"));
    if m.is_busy() {
        m = nas(&root.state(), &["migrate"]);
    }
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert_eq!(root.revision(), rev0 + 1);
    assert_eq!(migrate_lines(&root), 1);

    let delete = ["share", "delete", "docs", "--confirm-token", tok.as_str()];
    let writes: [&[&str]; 9] = [
        &["share", "create", "late", "--volume", "volume1"],
        &[
            "share",
            "create",
            "late",
            "--volume",
            "volume1",
            "--dry-run",
        ],
        &["user", "create", "bob"],
        &["share", "delete", "media", "--dry-run"],
        &delete,
        &["audit", "repair"],
        &["migrate"],
        &["share", "list"],
        &["audit", "verify"],
    ];
    for args in writes {
        assert_b2_newer_unchanged(&root, args);
    }
    assert_eq!(migrate_lines(&root), 1);
    assert_eq!(root.revision(), rev0 + 1);
    // The candidate still redeems the approved batch-2 token exactly once.
    let r = redeem(&root.state(), "docs", &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_complete(&root, "after the old writer's refusals");
}

/// J12: two `nas migrate` queued on the same lock: both answer v3 at the
/// same revision and exactly one `2 -> 3` line is written.
#[test]
#[ignore = "needs the batch-2 nas (2ccfc3f): run by `cargo xtask accept`"]
fn j12_batch2_profile_two_concurrent_migrates_write_one_2_to_3_line() {
    rounds(1, |_, attempt| {
        j12_double_migrate(&format!("x301a-j12dbl-{attempt}"))
    });
}

fn j12_double_migrate(tag: &str) -> Option<()> {
    let root = b2_fresh(tag);
    let rev0 = root.revision();
    let before = root.files();
    let spec: Spec = (vec!["migrate".to_owned()], vec![]);
    let runs = queued(&root, &[spec.clone(), spec])?;
    for r in &runs {
        assert_eq!(r.code, 0, "{}", r.env);
        assert_eq!(r.env["data"]["schema_version"], json!(3), "{}", r.env);
        assert_eq!(r.env["data"]["revision"], json!(rev0 + 1), "{}", r.env);
    }
    assert_eq!(root.revision(), rev0 + 1, "one commit");
    let added = root.files().appended_since(&before);
    assert_eq!(kinds_revs(&added), [("migrate".to_owned(), Some(rev0 + 1))]);
    let line = &json_lines(&added)[0];
    assert_eq!(
        (line["from"].clone(), line["to"].clone()),
        (json!(2), json!(3))
    );
    assert_complete(&root, "double migrate");
    Some(())
}

/// A fresh v1 `home-4bay` profile written by the batch-1 `nas` (share
/// `media`); returns it with its legacy audit bytes.
fn b1_fresh(tag: &str) -> (Root, Vec<u8>) {
    let root = Root::new(tag);
    let i = b1(&root.state(), &["init", "--seed", "home-4bay"]);
    assert_eq!(i.code, 0, "batch-1 init: {}", i.env);
    let c = b1(
        &root.state(),
        &["share", "create", "media", "--volume", "volume1"],
    );
    assert_eq!(c.code, 0, "batch-1 share create: {}", c.env);
    assert_eq!(root.schema(), 1, "the batch-1 nas writes v1");
    assert!(!root.key_path().exists(), "v1 has no key");
    let legacy = std::fs::read(root.audit()).expect("batch-1 audit");
    (root, legacy)
}

fn key_bytes(root: &Root) -> Option<Vec<u8>> {
    std::fs::read(root.key_path()).ok()
}

/// `E_PARTIAL` with `committed: true` at schema `schema` and `revision`.
fn assert_partial_at(r: &Run, schema: u64, revision: u64, what: &str) {
    assert_eq!(r.err_code(), "E_PARTIAL", "{what}: {}", r.env);
    let d = &r.env["error"]["details"];
    assert_eq!(d["committed"], json!(true), "{what}: {}", r.env);
    assert_eq!(d["schema_version"], json!(schema), "{what}: {}", r.env);
    assert_eq!(d["revision"], json!(revision), "{what}: {}", r.env);
}

/// The audit after a full v1 migrate: the legacy bytes unchanged, then
/// exactly `chain_start` (revision = the v1 revision) and `migrate`
/// (`2 -> 3`, revision + 1), each one whole line.
fn assert_v1_migrated_log(root: &Root, legacy: &[u8], rev: u64, what: &str) {
    let audit = root.files().audit.expect("audit");
    assert!(audit.starts_with(legacy), "{what}: legacy bytes kept");
    let tail = &audit[legacy.len()..];
    let lines = raw_lines(tail);
    assert!(
        lines.iter().all(|l| l.ends_with(b"\n")),
        "{what}: whole lines"
    );
    assert_eq!(
        kinds_revs(tail),
        [
            ("chain_start".to_owned(), Some(rev)),
            ("migrate".to_owned(), Some(rev + 1)),
        ],
        "{what}"
    );
    let m = &json_lines(tail)[1];
    assert_eq!((m["from"].clone(), m["to"].clone()), (json!(2), json!(3)));
}

/// J12 on a real v1 profile (batch-1 `nas`): a fault at each point of the
/// v1->v2 step (before the commit point, the audit append, the flush of the
/// whole line, the key creation) and at the v2->v3 step of the same
/// profile. A failure before a commit point changes no byte; after it
/// `E_PARTIAL` names the schema actually committed (`details.schema_version`
/// 2 or 3, `details.revision`). The audit bytes are captured before and
/// after each re-run and the re-run's exact effect is asserted: which whole
/// lines it appends (none when the faulted run already wrote them), that the
/// key is never created after v2, and one `migrate` line in the end.
#[test]
#[ignore = "needs the batch-1 nas (c653f3e): run by `cargo xtask accept`"]
fn j12_batch1_profile_faults_at_each_step_report_the_committed_version_and_reruns_exactly() {
    // v1->v2, before the commit point.
    let (root, _) = b1_fresh("x301a-j12v1-persist");
    let snap = root.snapshot();
    let r = nas_env(&root.state(), &["migrate"], &[(FAULT, "state_persist")]);
    assert_eq!(r.err_code(), "E_BACKEND", "{}", r.env);
    assert_eq!(r.reason(), "state_persist", "{}", r.env);
    assert!(root.snapshot() == snap, "state_persist on v1 wrote");
    assert_eq!(root.schema(), 1);

    for point in ["audit_append", "audit_flush", "key_create"] {
        let (root, legacy) = b1_fresh(&format!("x301a-j12v1-{point}"));
        let rev = root.revision();
        let r = nas_env(&root.state(), &["migrate"], &[(FAULT, point)]);
        assert_partial_at(&r, 2, rev, point);
        assert_eq!(root.schema(), 2, "{point}: stopped at v2");
        assert_eq!(root.revision(), rev, "{point}: v1->v2 keeps the revision");
        let a1 = root.files();
        let first = a1.audit_bytes();
        assert!(first.starts_with(&legacy), "{point}");
        let written = &first[legacy.len()..];
        match point {
            // Nothing reached the file.
            "audit_append" => assert!(written.is_empty(), "{point}: {written:?}"),
            // The whole `chain_start` line is on disk; only its flush failed.
            _ => {
                assert_eq!(
                    kinds_revs(written),
                    [("chain_start".to_owned(), Some(rev))],
                    "{point}"
                );
                assert!(written.ends_with(b"\n"), "{point}: a whole line");
            }
        }
        assert_eq!(
            key_bytes(&root).is_some(),
            point != "key_create",
            "{point}: key after v1->v2"
        );
        let key1 = key_bytes(&root);

        // Re-run without a fault: capture, run, diff.
        let before = root.files();
        let r = nas(&root.state(), &["migrate"]);
        let after = root.files();
        let appended = after.appended_since(&before);
        match point {
            "key_create" => {
                // §5.2: the second call reaches v3 and reports the key.
                assert_partial_at(&r, 3, rev + 1, point);
                assert_eq!(r.reason(), "key_missing", "{}", r.env);
            }
            _ => {
                assert_eq!(r.code, 0, "{point}: {}", r.env);
                assert_eq!(r.env["data"]["schema_version"], json!(3));
            }
        }
        let want: Vec<(String, Option<u64>)> = match point {
            "audit_append" => vec![
                ("chain_start".to_owned(), Some(rev)),
                ("migrate".to_owned(), Some(rev + 1)),
            ],
            _ => vec![("migrate".to_owned(), Some(rev + 1))],
        };
        assert_eq!(kinds_revs(&appended), want, "{point}: the re-run appends");
        assert_eq!(root.schema(), CURRENT_SCHEMA, "{point}");
        assert_eq!(root.revision(), rev + 1, "{point}");
        assert_eq!(key_bytes(&root), key1, "{point}: no key change after v2");
        assert_v1_migrated_log(&root, &legacy, rev, point);
        if point == "key_create" {
            // §5.3 on v3 without a key: refused, byte for byte, no key.
            let snap = root.snapshot();
            nas(&root.state(), &["migrate"]).assert_refused("E_PRECONDITION", "key_missing");
            assert!(root.snapshot() == snap, "{point}: the third run wrote");
            assert!(!root.key_path().exists());
        } else {
            // A further run changes nothing at all.
            let snap = root.snapshot();
            assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
            assert!(root.snapshot() == snap, "{point}: the third run wrote");
            assert_complete(&root, point);
        }
        assert_eq!(migrate_lines(&root), 1, "{point}");
    }

    // The v2->v3 step of a profile that came from v1: the first run stops at
    // v2 with nothing appended (audit_append), the second faults at step two.
    for point in ["state_persist", "audit_append", "audit_flush"] {
        let (root, legacy) = b1_fresh(&format!("x301a-j12v1s2-{point}"));
        let rev = root.revision();
        let r = nas_env(&root.state(), &["migrate"], &[(FAULT, "audit_append")]);
        assert_partial_at(&r, 2, rev, point);
        let key1 = key_bytes(&root);
        assert!(key1.is_some(), "{point}");
        let snap = root.snapshot();
        let before = root.files();
        let r = nas_env(&root.state(), &["migrate"], &[(FAULT, point)]);
        if point == "state_persist" {
            assert_eq!(r.err_code(), "E_BACKEND", "{}", r.env);
            assert!(
                root.snapshot() == snap,
                "before the v3 commit point: no byte"
            );
            assert_eq!(root.schema(), 2);
        } else {
            assert_partial_at(&r, 3, rev + 1, point);
            assert_eq!(root.schema(), CURRENT_SCHEMA, "{point}");
            assert_eq!(root.revision(), rev + 1, "{point}");
            let written = root.files().appended_since(&before);
            let want: Vec<(String, Option<u64>)> = match point {
                "audit_append" => vec![],
                _ => vec![
                    ("chain_start".to_owned(), Some(rev)),
                    ("migrate".to_owned(), Some(rev + 1)),
                ],
            };
            assert_eq!(kinds_revs(&written), want, "{point}: step two wrote");
        }
        let before = root.files();
        let state_before = before.state.clone();
        let r = nas(&root.state(), &["migrate"]);
        assert_eq!(r.code, 0, "{point}: {}", r.env);
        let after = root.files();
        let appended = after.appended_since(&before);
        let want: Vec<(String, Option<u64>)> = match point {
            "audit_flush" => vec![],
            _ => vec![
                ("chain_start".to_owned(), Some(rev)),
                ("migrate".to_owned(), Some(rev + 1)),
            ],
        };
        assert_eq!(kinds_revs(&appended), want, "{point}: the re-run appends");
        if point != "state_persist" {
            assert_eq!(
                after.state, state_before,
                "{point}: completing the tail only"
            );
        }
        assert_eq!(key_bytes(&root), key1, "{point}");
        assert_v1_migrated_log(&root, &legacy, rev, point);
        assert_eq!(migrate_lines(&root), 1, "{point}");
        assert_complete(&root, point);
    }
}

/// X3-01a: the group is registered in `cargo xtask accept`, both in the
/// regular run and in the old-writer (`--ignored batch`) run.
#[test]
fn xtask_accept_registers_the_x301a_tests() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../xtask/src/accept.rs"),
    )
    .expect("xtask/src/accept.rs");
    assert!(text.contains("&[\"x301a\"]"), "regular run");
    assert!(text.contains("\"--test\", \"x301a\""), "old-writer run");
    assert!(text.contains("\"--test\", \"m31\""), "old-writer run");
    assert!(
        text.contains("\"--ignored\", \"batch\""),
        "old-writer filter"
    );
    // The old-writer run selects `--ignored batch`: every ignored test of
    // these targets must carry `batch` in its name, or accept skips it.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut ignored = 0;
    for target in ["x301a.rs", "m31.rs"] {
        let src = std::fs::read_to_string(dir.join(target)).expect("test source");
        let lines: Vec<&str> = src.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            if !l.trim_start().starts_with("#[ignore") {
                continue;
            }
            let name = lines[i + 1..]
                .iter()
                .find_map(|l| l.trim_start().strip_prefix("fn "))
                .and_then(|r| r.split('(').next())
                .unwrap_or_else(|| panic!("{target}:{}: no fn after #[ignore]", i + 1));
            assert!(
                name.contains("batch"),
                "{target}: ignored test `{name}` is not selected by `--ignored batch`"
            );
            ignored += 1;
        }
    }
    assert!(ignored >= 12, "{ignored} old-writer tests found");
}
