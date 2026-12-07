//! X2-01a, ADR-002 section 10 gates H14 (audit hash chain, partial appends,
//! undetectable cases), H15 (what a request may and may not write) and H17
//! (`nas migrate` of first-batch profiles). Real processes, byte-exact
//! comparisons of `state.json` and `audit.jsonl`.
//!
//! H17 and the "cannot verify" half of H14 run today. The rest needs
//! C2-02 (v2 commit path, `NASONE_MOCK_FAULT`, `audit repair`) and C2-03
//! (`share.delete`), and is ignored with that reason; the step that fails
//! today is the first `Root::v2` write or the first high-risk command.

mod acc;

use acc::high::*;
use acc::{Root, nas, nas_spawn, nas_wait};
use nasone_core::canon;
use serde_json::{Value, json};

/// (label, resulting file, expected first break: code, line, seq)
type Tamper<'a> = (&'a str, Vec<u8>, Option<(&'a str, u64, u64)>);

const CAP: &str = "share.delete";
const FAULT: &str = "NASONE_MOCK_FAULT";

fn fault(state: &std::path::Path, args: &[&str], point: &str) -> acc::Run {
    nas_io(state, args, &[(FAULT, point)], None)
}

/// A child that queued on the lock may time out with `E_BUSY` (retryable, 1 s
/// wait) on a loaded machine; run it again, as a caller would.
fn settled(root: &Root, first: acc::Run, args: &[&str]) -> acc::Run {
    let mut r = first;
    for _ in 0..10 {
        if r.err_code() != "E_BUSY" {
            break;
        }
        r = nas(&root.state(), args);
    }
    r
}

fn dummy() -> acc::Run {
    acc::Run {
        code: 0,
        env: Value::Null,
        stdout: String::new(),
        stderr: String::new(),
    }
}

fn verify(root: &Root) -> acc::Run {
    nas(&root.state(), &["audit", "verify"])
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("{prefix}{i}")).collect()
}

fn chain_root(tag: &str, n: usize) -> Root {
    let shares = names("s", n);
    let refs: Vec<&str> = shares.iter().map(String::as_str).collect();
    Root::current(tag, &refs)
}

fn assert_complete(root: &Root) {
    let v = verify(root);
    assert_eq!(v.code, 0, "{}", v.env);
    let report = verify_report(&v);
    assert_eq!(report["status"], json!("complete"), "{report}");
    assert_eq!(report["complete"], json!(true), "{report}");
}

// ===========================================================================
// H17: migration of first-batch profiles (runs today)
// ===========================================================================

#[derive(Clone, Copy, Debug)]
enum Audit {
    /// The fixture as batch 1 left it.
    Keep,
    /// No audit file at all.
    Missing,
    /// An empty audit file.
    Empty,
    /// The last line without its LF.
    NoFinalLf,
    /// The first line removed: the state is at revision 2, the audit has
    /// revision 2 only.
    DropFirstLine,
}

struct Case {
    tag: &'static str,
    fixture: &'static str,
    audit: Audit,
    /// `pre_chain_gaps.missing_revisions` that `audit verify` must report.
    gaps: Value,
}

fn cases() -> Vec<Case> {
    vec![
        Case {
            tag: "nofile",
            fixture: "init_only",
            audit: Audit::Missing,
            gaps: json!([]),
        },
        Case {
            tag: "empty",
            fixture: "init_only",
            audit: Audit::Empty,
            gaps: json!([]),
        },
        Case {
            tag: "plain",
            fixture: "media",
            audit: Audit::Keep,
            gaps: json!([]),
        },
        Case {
            tag: "nolf",
            fixture: "media",
            audit: Audit::NoFinalLf,
            gaps: json!([]),
        },
        Case {
            tag: "unicode",
            fixture: "unicode",
            audit: Audit::Keep,
            gaps: json!([]),
        },
        Case {
            tag: "gap",
            fixture: "unicode",
            audit: Audit::DropFirstLine,
            gaps: json!([{"from": 1, "to": 1}]),
        },
    ]
}

/// A first-batch profile and the exact legacy audit bytes it holds.
fn legacy_root(c: &Case) -> (Root, Vec<u8>) {
    let root = Root::from_fixture(&format!("h17-{}", c.tag), c.fixture);
    let audit = root.audit();
    let bytes = std::fs::read(&audit).unwrap_or_default();
    let bytes = match c.audit {
        Audit::Keep => bytes,
        Audit::Missing => {
            let _ = std::fs::remove_file(&audit);
            Vec::new()
        }
        Audit::Empty => Vec::new(),
        Audit::NoFinalLf => {
            assert_eq!(bytes.last(), Some(&b'\n'));
            bytes[..bytes.len() - 1].to_vec()
        }
        Audit::DropFirstLine => {
            let first = bytes.iter().position(|b| *b == b'\n').expect("two lines") + 1;
            bytes[first..].to_vec()
        }
    };
    if !matches!(c.audit, Audit::Missing) {
        std::fs::write(&audit, &bytes).expect("write legacy audit");
    }
    (root, bytes)
}

/// What a completed migration must have written for `legacy`.
///
/// ADR-003 §5.2: one `nas migrate` now takes a v1 profile through two
/// commit points. v1→v2 is ADR-002 §7 unchanged (revision kept, legacy bytes
/// kept, `chain_start`, key created); v2→v3 adds `revision + 1` and one
/// `migrate` line (`from: 2`, `to: 3`). §8 lists `schema_version = 3` and the
/// `migrate` line as the allowed differences from the batch-2 gate.
fn assert_migrated(root: &Root, legacy: &[u8], revision: u64, gaps: &Value) {
    assert_eq!(root.schema(), CURRENT_SCHEMA);
    assert_eq!(
        root.revision(),
        revision + 1,
        "v1→v2 keeps the revision, v2→v3 adds one"
    );
    let key = std::fs::read(root.key_path()).expect("migrate creates the key");
    assert_eq!(key.len(), 40);
    assert_eq!(
        u64::from_le_bytes(key[..8].try_into().unwrap()),
        1,
        "generation 1"
    );

    let file = std::fs::read(root.audit()).expect("audit.jsonl");
    assert!(
        file.starts_with(legacy),
        "the legacy bytes are kept verbatim"
    );
    let mut rest = &file[legacy.len()..];
    if !legacy.is_empty() && !legacy.ends_with(b"\n") {
        assert_eq!(rest.first(), Some(&b'\n'), "the missing LF is added");
        rest = &rest[1..];
    }
    assert!(rest.ends_with(b"\n"), "the new lines end with LF");
    let lines = json_lines(rest);
    assert_eq!(lines.len(), 2, "exactly chain_start and migrate: {lines:?}");
    let start = &lines[0];
    assert_eq!(start["kind"], json!("chain_start"), "{start}");
    assert_eq!(start["seq"], json!(1), "{start}");
    assert_eq!(start["revision"], json!(revision), "{start}");
    assert_eq!(start["legacy_bytes"], json!(legacy.len()), "{start}");
    assert_eq!(start["prev"], json!(canon::sha256_hex(legacy)), "{start}");
    let step = &lines[1];
    assert_eq!(step["kind"], json!("migrate"), "{step}");
    assert_eq!(step["seq"], json!(2), "{step}");
    assert_eq!(step["from"], json!(2), "{step}");
    assert_eq!(step["to"], json!(3), "{step}");
    assert_eq!(step["revision"], json!(revision + 1), "{step}");

    let v = verify(root);
    assert_eq!(v.code, 0, "{}", v.env);
    let d = verify_report(&v);
    assert_eq!(d["status"], json!("complete"), "{d}");
    assert_eq!(d["legacy"]["bytes"], json!(legacy.len()), "{d}");
    assert_eq!(d["legacy"]["hash_ok"], json!(true), "{d}");
    // No legacy bytes: there is no pre-chain section to report on.
    let found = if d["pre_chain_gaps"].is_null() {
        assert!(legacy.is_empty(), "{d}");
        json!([])
    } else {
        d["pre_chain_gaps"]["missing_revisions"].clone()
    };
    assert_eq!(found, *gaps, "{d}");
    assert!(
        d["legacy"]["note"]
            .as_str()
            .unwrap_or("")
            .contains("not verified"),
        "{d}"
    );
}

#[test]
fn h17_migrating_every_first_batch_fixture_keeps_history_and_reports_old_gaps() {
    for c in cases() {
        let (root, legacy) = legacy_root(&c);
        let before = root.state_doc();
        assert_eq!(before["schema_version"], json!(1), "{}", c.tag);
        let names_before: Vec<Value> = before["shares"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["name"].clone())
            .collect();
        let revision = root.revision();

        let m = nas(&root.state(), &["migrate"]);
        assert_eq!(m.code, 0, "{}: {}", c.tag, m.env);
        assert_eq!(m.env["capability"], json!("cli.migrate"), "{}", c.tag);
        assert_migrated(&root, &legacy, revision, &c.gaps);

        // The shares are the same, now with uids.
        let after = root.state_doc();
        let shares = after["shares"].as_array().unwrap();
        let names_after: Vec<Value> = shares.iter().map(|s| s["name"].clone()).collect();
        assert_eq!(names_after, names_before, "{}", c.tag);
        let mut uids: Vec<u64> = shares
            .iter()
            .map(|s| s["uid"].as_u64().expect("uid"))
            .collect();
        let n = uids.len();
        uids.sort_unstable();
        uids.dedup();
        assert_eq!(uids.len(), n, "{}: uids are unique", c.tag);

        // (iii) a complete migration re-run changes no byte.
        let snap = root.snapshot();
        let again = nas(&root.state(), &["migrate"]);
        assert_eq!(again.code, 0, "{}: {}", c.tag, again.env);
        assert!(
            root.snapshot() == snap,
            "{}: re-running migrate wrote",
            c.tag
        );
    }
}

#[test]
fn h17_two_migrates_at_once_give_the_result_of_one() {
    for c in cases() {
        let (root, legacy) = legacy_root(&c);
        let revision = root.revision();
        let lock = root.hold_state_lock();
        let mut kids = vec![
            nas_spawn(&root.state(), &["migrate"]),
            nas_spawn(&root.state(), &["migrate"]),
        ];
        lock.release_after_children_queue(&mut kids, std::time::Duration::from_millis(300));
        for k in kids {
            let r = settled(&root, nas_wait(k), &["migrate"]);
            assert_eq!(r.code, 0, "{}: {}", c.tag, r.env);
        }
        assert_migrated(&root, &legacy, revision, &c.gaps);
        // Exactly one chain start.
        assert_eq!(
            root.kinds().iter().filter(|k| *k == "chain_start").count(),
            1,
            "{}",
            c.tag
        );
    }
}

#[test]
fn h17_migrate_racing_a_candidate_writer_is_ordered_by_the_one_lock() {
    for round in 0..3 {
        let (root, legacy) = legacy_root(&Case {
            tag: "race",
            fixture: "media",
            audit: Audit::Keep,
            gaps: json!([]),
        });
        let lock = root.hold_state_lock();
        let create = ["share", "create", "late", "--volume", "volume1"];
        // Alternate which one is spawned first; the lock decides.
        let (mut a, mut b) = (
            nas_spawn(&root.state(), &["migrate"]),
            nas_spawn(&root.state(), &create),
        );
        if round % 2 == 1 {
            std::mem::swap(&mut a, &mut b);
        }
        let mut kids = vec![a, b];
        lock.release_after_children_queue(&mut kids, std::time::Duration::from_millis(300));
        let mut runs: Vec<acc::Run> = kids.into_iter().map(nas_wait).collect();
        let (mi, wi) = if round % 2 == 1 { (1, 0) } else { (0, 1) };
        runs[mi] = settled(
            &root,
            std::mem::replace(&mut runs[mi], dummy()),
            &["migrate"],
        );
        runs[wi] = settled(&root, std::mem::replace(&mut runs[wi], dummy()), &create);
        let (migrate, write) = if round % 2 == 1 {
            (&runs[1], &runs[0])
        } else {
            (&runs[0], &runs[1])
        };
        assert_eq!(migrate.code, 0, "{}", migrate.env);
        // The writer either ran before the migration (a first-batch write)
        // or after it; if the profile was v1 for it, batch 2 refuses with
        // `older`. Whatever the order, the share exists iff the write was
        // reported successful, and the chain is complete.
        let wrote = write.code == 0;
        if !wrote {
            assert_eq!(write.err_code(), "E_STATE_VERSION", "{}", write.env);
        }
        assert_eq!(root.share_names().contains(&"late".to_owned()), wrote);
        assert_eq!(root.schema(), CURRENT_SCHEMA);
        let report = verify_report(&verify(&root));
        assert_eq!(
            report["status"],
            json!("complete"),
            "round {round}: {report}"
        );
        let file = std::fs::read(root.audit()).unwrap();
        assert!(
            file.starts_with(&legacy) || wrote,
            "legacy bytes are a prefix unless the first-batch write came first"
        );
    }
}

// ---------------------------------------------------------------------------
// H17 with the FIRST-BATCH `nas` (main c653f3e) as the writer and the
// candidate as the migrator. `cargo xtask accept` builds the former into a
// cache outside the repository, passes it in `NASONE_ACC_B1_NAS`, runs these
// with `--ignored` and deletes the cache.
// ---------------------------------------------------------------------------

const LATE: [&str; 5] = ["share", "create", "late", "--volume", "volume1"];

fn keep_case(tag: &'static str) -> Case {
    Case {
        tag,
        fixture: "media",
        audit: Audit::Keep,
        gaps: json!([]),
    }
}

fn assert_b1_newer(r: &acc::Run) {
    assert_eq!(r.err_code(), "E_STATE_VERSION", "{}", r.env);
    // ADR-003 §8: the migrated profile is v3 (it was 2 in batch 2).
    assert_eq!(
        r.env["error"]["details"]["found"],
        json!(CURRENT_SCHEMA),
        "{}",
        r.env
    );
    assert_eq!(
        r.env["error"]["details"]["supported"],
        json!(1),
        "{}",
        r.env
    );
    assert_eq!(r.code, 8, "{}", r.env);
}

#[test]
#[ignore = "needs the batch-1 nas (c653f3e): run by `cargo xtask accept`"]
fn h17_batch1_writer_first_then_migrate_keeps_the_legacy_prefix() {
    let (root, before) = legacy_root(&keep_case("b1a"));
    let w = b1(&root.state(), &LATE);
    assert_eq!(w.code, 0, "{}", w.env);
    assert_eq!(
        w.env["api_version"],
        json!("nasone/v1-draft"),
        "really batch 1"
    );
    let legacy = std::fs::read(root.audit()).unwrap();
    assert!(legacy.len() > before.len() && legacy.starts_with(&before));
    let revision = root.revision();
    let m = nas(&root.state(), &["migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    assert_migrated(&root, &legacy, revision, &json!([]));
    assert!(root.share_names().contains(&"late".to_owned()));
}

#[test]
#[ignore = "needs the batch-1 nas (c653f3e): run by `cargo xtask accept`"]
fn h17_migrate_first_then_batch1_writer_and_reader_get_newer() {
    let (root, legacy) = legacy_root(&keep_case("b1b"));
    let revision = root.revision();
    assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
    let snap = root.snapshot();
    assert_b1_newer(&b1(&root.state(), &LATE));
    assert_b1_newer(&b1(&root.state(), &["share", "list"]));
    assert!(root.snapshot() == snap, "a refused v1 process wrote");
    assert_migrated(&root, &legacy, revision, &json!([]));
}

#[test]
#[ignore = "needs the batch-1 nas (c653f3e): run by `cargo xtask accept`"]
fn h17_queued_batch1_writer_and_migrate_share_one_lock_and_never_complete_reversed() {
    for round in 0..6 {
        let (root, before) = legacy_root(&keep_case("b1q"));
        let revision = root.revision();
        let lock = root.hold_state_lock();
        // Both wait on the test's hold of the real state.lock: if the
        // first-batch binary used another lock it would finish and the
        // helper would fail the test.
        let (w, m) = if round % 2 == 0 {
            let w = b1_spawn(&root.state(), &LATE);
            (w, nas_spawn(&root.state(), &["migrate"]))
        } else {
            let m = nas_spawn(&root.state(), &["migrate"]);
            (b1_spawn(&root.state(), &LATE), m)
        };
        let (mut kids, order) = if round % 2 == 0 {
            (vec![w, m], [0, 1])
        } else {
            (vec![m, w], [1, 0])
        };
        lock.release_after_children_queue(&mut kids, std::time::Duration::from_millis(400));
        let mut it = kids.into_iter();
        let first = it.next().unwrap();
        let second = it.next().unwrap();
        let (w, m) = if order[0] == 0 {
            (wait(first), nas_wait(second))
        } else {
            (wait(second), nas_wait(first))
        };
        let m = settled(&root, m, &["migrate"]);
        assert_eq!(m.code, 0, "round {round}: {}", m.env);
        let wrote = if w.code == 0 {
            true
        } else {
            // Queued past its wait (retryable), or ordered after the
            // migration: either way a later attempt is `newer`.
            if w.err_code() != "E_BUSY" {
                assert_b1_newer(&w);
            } else {
                assert_b1_newer(&b1(&root.state(), &LATE));
            }
            false
        };
        assert_eq!(
            root.share_names().contains(&"late".to_owned()),
            wrote,
            "round {round}"
        );
        assert_eq!(root.schema(), CURRENT_SCHEMA);
        let file = std::fs::read(root.audit()).unwrap();
        assert!(file.starts_with(&before), "round {round}: legacy prefix");
        // v2→v3 adds one revision (ADR-003 §5.2) on top of the v1 write.
        if wrote {
            // v1 committed first: its line sits in the legacy section,
            // before chain_start, and its revision is the migrated one.
            let lines = json_lines(&file);
            let start = lines
                .iter()
                .position(|l| l["kind"] == json!("chain_start"))
                .expect("chain_start");
            assert_eq!(start, json_lines(&before).len() + 1, "round {round}");
            assert_eq!(root.revision(), revision + 2);
        } else {
            assert_eq!(root.revision(), revision + 1);
        }
        let v = verify_report(&verify(&root));
        assert_eq!(v["status"], json!("complete"), "round {round}: {v}");
    }
}

/// Waits until `child` exits on its own, at most `limit`; kills it and fails
/// the test otherwise (so a hang cannot stall accept).
fn exit_within(child: &mut std::process::Child, who: &str, limit: std::time::Duration) {
    let end = std::time::Instant::now() + limit;
    loop {
        if child.try_wait().expect("try_wait").is_some() {
            return;
        }
        if std::time::Instant::now() >= end {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{who} did not give up on state.lock within {limit:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

#[test]
#[ignore = "needs the batch-1 nas (c653f3e): run by `cargo xtask accept`"]
fn h17_batch1_writer_and_migrate_wait_on_the_held_lock_until_e_busy_unchanged() {
    // Positive evidence for "one OS lock": while the test holds the real
    // state.lock, the first-batch writer and the candidate's migrate each
    // wait their ~1 s and answer the retryable E_BUSY. A version using a
    // different lock would complete instead.
    let (root, _legacy) = legacy_root(&keep_case("b1busy"));
    let lock = root.hold_state_lock();
    let before = root.snapshot();
    assert!(!root.key_path().exists());
    let limit = std::time::Duration::from_secs(30);
    let started = std::time::Instant::now();
    let mut w = b1_spawn(&root.state(), &LATE);
    let mut m = nas_spawn(&root.state(), &["migrate"]);
    exit_within(&mut w, "the batch-1 writer", limit);
    exit_within(&mut m, "migrate", limit);
    let waited = started.elapsed();
    let w = wait(w);
    let m = nas_wait(m);
    for (who, r) in [("batch-1 writer", &w), ("migrate", &m)] {
        assert_eq!(r.code, 9, "{who}: {}", r.env);
        assert_eq!(r.err_code(), "E_BUSY", "{who}: {}", r.env);
        assert!(r.is_busy(), "{who}: {}", r.env);
    }
    // They really waited for the lock (about 1 s), not failed at once.
    assert!(
        waited >= std::time::Duration::from_millis(500),
        "gave up after only {waited:?}"
    );
    // The fixture (state.json, audit.jsonl, everything) is byte-identical
    // and no key was created, with the lock still held.
    assert!(root.snapshot() == before, "a lock-blocked process wrote");
    assert!(!root.key_path().exists());
    drop(lock);
    // Once released, the same commands succeed: nothing was left half done.
    assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
    assert_b1_newer(&b1(&root.state(), &LATE));
}

#[test]
fn h17_i_a_failure_before_the_commit_point_leaves_v1_bytes_and_no_key() {
    for c in cases() {
        let (root, _) = legacy_root(&c);
        let snap = root.snapshot();
        let r = fault(&root.state(), &["migrate"], "state_persist");
        assert_ne!(r.code, 0, "{}: {}", c.tag, r.env);
        assert_ne!(r.err_code(), "E_PARTIAL", "{}: {}", c.tag, r.env);
        assert!(
            root.snapshot() == snap,
            "{}: v1 bytes must not change",
            c.tag
        );
        assert!(!root.key_path().exists());
        // And it is retryable.
        assert_eq!(nas(&root.state(), &["migrate"]).code, 0, "{}", c.tag);
    }
}

#[test]
fn h17_ii_a_audit_append_failure_after_commit_is_partial_and_the_rerun_appends_only_stored_bytes() {
    for c in cases() {
        let (root, legacy) = legacy_root(&c);
        let revision = root.revision();
        let r = fault(&root.state(), &["migrate"], "audit_append");
        assert_eq!(r.err_code(), "E_PARTIAL", "{}: {}", c.tag, r.env);
        assert_eq!(
            r.env["error"]["details"]["committed"],
            json!(true),
            "{}",
            r.env
        );
        // ADR-003 §5.2: the failing v1→v2 step stops the call at v2.
        assert_eq!(root.schema(), 2, "v2 is in effect");
        assert_eq!(
            r.env["error"]["details"]["schema_version"],
            json!(2),
            "{}",
            r.env
        );
        let stored = unconfirmed(&root);
        assert!(
            !stored.is_empty(),
            "{}: the chain start is kept in the state",
            c.tag
        );
        let file_before = root.files();
        assert!(
            file_before.audit_bytes().len() <= legacy.len() + 1,
            "{}: nothing appended",
            c.tag
        );
        let state_before = file_before.state.clone();

        // The re-run completes the v1→v2 step with the stored bytes only,
        // then takes the v2→v3 step (its own commit point, one `migrate`
        // line). Batch 2 stopped there with no state byte changed; the
        // v2→v3 commit is the §8 difference.
        let m = nas(&root.state(), &["migrate"]);
        assert_eq!(m.code, 0, "{}: {}", c.tag, m.env);
        let after = root.files();
        assert_ne!(after.state, state_before, "{}: the v2→v3 commit", c.tag);
        let appended = after.appended_since(&file_before);
        let body = &appended[..appended.len() - 1];
        let cut = body.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        let (replayed, step) = appended.split_at(cut);
        assert!(
            !replayed.is_empty() && stored.ends_with(replayed),
            "{}: only bytes saved in the state are replayed: {replayed:?} of {stored:?}",
            c.tag
        );
        let step = json_lines(step);
        assert_eq!(step.len(), 1, "{}", c.tag);
        assert_eq!(step[0]["kind"], json!("migrate"), "{}", c.tag);
        assert_migrated(&root, &legacy, revision, &c.gaps);
    }
}

#[test]
fn h17_ii_b_a_key_failure_after_commit_needs_rotate_and_migrate_never_makes_a_key() {
    for c in cases() {
        let (root, _) = legacy_root(&c);
        root.config(ADMIN);
        let r = fault(&root.state(), &["migrate"], "key_create");
        assert_eq!(r.err_code(), "E_PARTIAL", "{}: {}", c.tag, r.env);
        // ADR-003 §5.2: the call stops at the v2 it committed.
        assert_eq!(root.schema(), 2);
        assert!(
            !root.key_path().exists(),
            "no key file, and none with secrets left behind"
        );
        let leftovers: Vec<_> = std::fs::read_dir(root.profile_dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.contains("key"))
            .collect();
        assert!(leftovers.is_empty(), "{}: {leftovers:?}", c.tag);

        // ADR-003 §5.2: the second call takes the v2→v3 step (a commit) and
        // then finds the key missing: `E_PARTIAL`, `key_missing`, no key.
        let m = nas(&root.state(), &["migrate"]);
        assert_eq!(m.err_code(), "E_PARTIAL", "{}: {}", c.tag, m.env);
        assert_eq!(m.reason(), "key_missing", "{}: {}", c.tag, m.env);
        assert_eq!(
            m.env["error"]["details"]["schema_version"],
            json!(3),
            "{}",
            m.env
        );
        assert_eq!(root.schema(), CURRENT_SCHEMA);
        assert!(!root.key_path().exists(), "{}: migrate made a key", c.tag);
        // §5.3: a re-run on v3 is the batch-2 answer and creates nothing.
        let snap = root.snapshot();
        let m = nas(&root.state(), &["migrate"]);
        m.assert_refused("E_PRECONDITION", "key_missing");
        assert!(
            root.snapshot() == snap,
            "{}: the re-run creates nothing",
            c.tag
        );
        let d = delete_dry_run(&root.state(), "media");
        d.assert_refused("E_PRECONDITION", "key_missing");

        let c2 = acc::pty::run_nas(
            &root.state(),
            &["key", "rotate"],
            acc::pty::STDIN_PIPE,
            b"",
            Some("default"),
            &[],
        );
        assert_eq!(c2.code, Some(0), "{}: {:?}", c.tag, c2.screen);
        assert!(root.key_path().is_file());
        if c.fixture == "media" {
            let tok = ready_token(&root.state(), "media");
            assert_eq!(redeem(&root.state(), "media", &tok).code, 0, "{}", c.tag);
        }
    }
}

// ===========================================================================
// Cannot verify, so never "complete" (runs today)
// ===========================================================================

fn migrated(tag: &str) -> Root {
    let root = Root::new(tag);
    root.init();
    if root.schema() == 1 {
        assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
    }
    root
}

fn never_complete(r: &acc::Run, what: &str) {
    assert_ne!(r.code, 0, "{what}: {}", r.env);
    assert_eq!(r.env["ok"], json!(false), "{what}: {}", r.env);
    assert!(
        !r.stdout.contains("\"complete\":true") && !r.stdout.contains("\"status\":\"complete\""),
        "{what} must not report complete: {}",
        r.stdout
    );
}

#[test]
fn h14_verify_without_a_lock_or_with_an_unreadable_file_never_says_complete() {
    // No lock file: no consistent snapshot is possible.
    let root = migrated("h14nl");
    std::fs::remove_file(root.profile_dir().join("state.lock")).unwrap();
    let r = verify(&root);
    never_complete(&r, "no state.lock");

    // The lock is held exclusively by someone else.
    let root = migrated("h14bl");
    let lock = root.hold_state_lock();
    let r = verify(&root);
    never_complete(&r, "lock held");
    assert_eq!(r.err_code(), "E_BUSY", "{}", r.env);
    drop(lock);
    assert_complete(&root);

    // audit.jsonl cannot be read (it is a directory).
    let root = migrated("h14ur");
    std::fs::remove_file(root.audit()).unwrap();
    std::fs::create_dir(root.audit()).unwrap();
    never_complete(&verify(&root), "audit.jsonl unreadable");

    // audit.jsonl is gone.
    let root = migrated("h14ga");
    std::fs::remove_file(root.audit()).unwrap();
    never_complete(&verify(&root), "audit.jsonl missing");

    // state.json unreadable or not a v2 state.
    let root = migrated("h14sc");
    std::fs::write(root.state_json(), b"{ not json").unwrap();
    never_complete(&verify(&root), "state.json corrupt");
    let root = Root::from_fixture("h14v1", "media");
    let r = verify(&root);
    never_complete(&r, "v1 state");
    assert_eq!(r.err_code(), "E_STATE_VERSION");
}

// ===========================================================================
// H14: what verify can and cannot see
// ===========================================================================

#[test]
fn h14_tampering_with_anchored_history_names_the_right_line() {
    let root = chain_root("h14t", 5); // chain_start + 5 commits = seq 1..6
    let original = std::fs::read(root.audit()).unwrap();
    let lines = raw_lines(&original);
    assert_eq!(lines.len(), 6);
    let join = |idx: &[usize]| {
        idx.iter()
            .flat_map(|i| lines[*i].clone())
            .collect::<Vec<u8>>()
    };
    let modified = {
        let mut l = lines.clone();
        let text = String::from_utf8(l[2].clone()).unwrap();
        assert!(text.contains("\"revision\":2"), "{text}");
        l[2] = text
            .replacen("\"revision\":2", "\"revision\":9", 1)
            .into_bytes();
        l.concat()
    };
    // (label, file, expected first break: (code, line, seq))
    let cases: Vec<Tamper> = vec![
        (
            "modified line seq 3 is found at its successor",
            modified,
            Some(("prev_mismatch", 4, 4)),
        ),
        (
            "deleted line seq 3",
            join(&[0, 1, 3, 4, 5]),
            Some(("seq_discontinuity", 3, 4)),
        ),
        (
            "swapped lines 2 and 3",
            join(&[0, 2, 1, 3, 4, 5]),
            Some(("seq_discontinuity", 2, 3)),
        ),
        ("duplicated line 2", join(&[0, 1, 1, 2, 3, 4, 5]), None),
        // The newest line is `unconfirmed` (kept in the state), so losing only
        // that one is a pending tail (tested separately); two lines are not.
        ("anchored tail cut off", join(&[0, 1, 2, 3]), None),
        ("everything cut off", Vec::new(), None),
    ];
    for (what, bytes, expect) in cases {
        std::fs::write(root.audit(), &bytes).unwrap();
        let before = root.files();
        let v = verify(&root);
        assert_eq!(v.code, 7, "{what}: {}", v.env);
        assert_eq!(v.err_code(), "E_PRECONDITION", "{what}");
        assert_eq!(v.reason(), "audit_chain_broken", "{what}: {}", v.env);
        let report = verify_report(&v);
        assert_eq!(report["status"], json!("broken"), "{what}: {report}");
        assert_eq!(report["complete"], json!(false), "{what}");
        if let Some((code, line, seq)) = expect {
            let b = &report["first_break"];
            assert_eq!(b["code"], json!(code), "{what}: {report}");
            assert_eq!(b["line"], json!(line), "{what}: {report}");
            assert_eq!(b["seq"], json!(seq), "{what}: {report}");
            assert_eq!(v.env["error"]["details"]["seq"], json!(seq), "{what}");
        } else {
            let codes: Vec<&Value> = report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| &f["code"])
                .collect();
            assert!(!codes.is_empty(), "{what}: {report}");
        }
        if what.contains("duplicated") {
            assert_eq!(report["first_break"]["line"], json!(3), "{report}");
        }
        if what.contains("cut off") {
            let codes: Vec<&Value> = report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| &f["code"])
                .collect();
            assert!(codes.contains(&&json!("tail_broken")), "{what}: {report}");
        }
        // Verify never writes; writes are closed, reads still work.
        assert_eq!(root.files(), before, "{what}: verify wrote");
        // Writes close only when the TAIL no longer matches the anchor (ADR
        // 4.4 step 0 reads the tail, not every line); reads always work.
        if what.contains("cut off") {
            let w = nas(
                &root.state(),
                &["share", "create", "zz", "--volume", "volume1"],
            );
            w.assert_refused("E_PRECONDITION", "audit_chain_broken");
            assert_eq!(root.files(), before, "{what}: a refused write wrote");
        }
        assert_eq!(
            nas(&root.state(), &["share", "list"]).code,
            0,
            "{what}: reads work"
        );
    }
    std::fs::write(root.audit(), &original).unwrap();
    assert_complete(&root);
}

#[test]
fn h14_reanchor_acknowledges_a_break_and_reopens_writes() {
    let root = chain_root("h14r", 3);
    let original = std::fs::read(root.audit()).unwrap();
    let lines = raw_lines(&original);
    let cut: Vec<u8> = [0usize, 2, 3]
        .iter()
        .flat_map(|i| lines[*i].clone())
        .collect();
    std::fs::write(root.audit(), &cut).unwrap();
    assert_eq!(verify(&root).code, 7);

    // Needs a terminal.
    let before = root.files();
    let r = nas(&root.state(), &["audit", "reanchor"]);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(root.files(), before);
    let c = acc::pty::run_nas(
        &root.state(),
        &["audit", "reanchor"],
        acc::pty::STDIN_PIPE,
        b"",
        Some("default"),
        &[],
    );
    assert_eq!(c.code, Some(0), "{:?}", c.screen);
    let last = root.audit_lines().pop().unwrap();
    assert_eq!(last["kind"], json!("reanchor"), "{last}");
    assert_eq!(
        nas(
            &root.state(),
            &["share", "create", "after", "--volume", "volume1"]
        )
        .code,
        0
    );
}

/// The three situations ADR 6.3 says cannot be detected, each shown to
/// verify as complete.
#[test]
fn h14_undetectable_cases_are_not_detected() {
    // 1. Refusal lines cut off after the anchor.
    let root = chain_root("h14u1", 2);
    let anchored = root.files();
    for _ in 0..2 {
        let r = nas(&root.state(), &["share", "delete", "s1"]);
        r.assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    }
    let with_refusals = root.files();
    assert_eq!(
        json_lines(&with_refusals.appended_since(&anchored)).len(),
        2
    );
    assert_complete(&root);
    std::fs::write(root.audit(), anchored.audit_bytes()).unwrap();
    assert_complete(&root);
    // ... also one of the two.
    let first_only = {
        let added = raw_lines(&with_refusals.appended_since(&anchored));
        [anchored.audit_bytes().to_vec(), added[0].clone()].concat()
    };
    std::fs::write(root.audit(), first_only).unwrap();
    assert_complete(&root);

    // 2. State and audit restored together to an older snapshot.
    let root = chain_root("h14u2", 1);
    let old_dir = root.state().join("..").join("snapshot");
    copy_profile(&root, &old_dir);
    assert_eq!(
        nas(
            &root.state(),
            &["share", "create", "newer", "--volume", "volume1"]
        )
        .code,
        0
    );
    for f in ["state.json", "audit.jsonl"] {
        std::fs::copy(old_dir.join(f), root.profile_dir().join(f)).unwrap();
    }
    assert_complete(&root);
    assert!(
        !root.share_names().contains(&"newer".to_owned()),
        "the rollback took effect unseen"
    );

    // 3. Someone who can write state.json rewrites the last line and the
    // anchor to match.
    let root = chain_root("h14u3", 2);
    let file = std::fs::read(root.audit()).unwrap();
    let lines = raw_lines(&file);
    let last = String::from_utf8(lines.last().unwrap().clone()).unwrap();
    let forged_line = last
        .trim_end()
        .replacen("\"risk\":\"write\"", "\"risk\":\"read\"", 1);
    assert_ne!(forged_line, last.trim_end());
    let mut forged = lines[..lines.len() - 1].concat();
    forged.extend_from_slice(forged_line.as_bytes());
    forged.push(b'\n');
    std::fs::write(root.audit(), forged).unwrap();
    assert_eq!(
        verify(&root).code,
        7,
        "without the matching anchor it is detected"
    );
    let mut doc = root.state_doc();
    doc["audit_head"]["hash"] = json!(canon::sha256_hex(forged_line.as_bytes()));
    doc["audit_head"]["unconfirmed"] = json!(format!("{forged_line}\n"));
    std::fs::write(root.state_json(), serde_json::to_vec_pretty(&doc).unwrap()).unwrap();
    assert_complete(&root);
}

// ---------------------------------------------------------------------------
// Partial appends and their repair
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Tear {
    /// The audit append failed before writing anything.
    MissingTail,
    /// The audit file ends in the middle of the last line.
    HalfLine,
    /// The line is whole but the flush reported an error.
    FlushError,
}

/// A profile whose newest commit tore the audit tail in the given way.
fn torn_root(tag: &str, tear: Tear) -> Root {
    let root = chain_root(tag, 2);
    let create = ["share", "create", "torn", "--volume", "volume1"];
    match tear {
        Tear::MissingTail => {
            let r = fault(&root.state(), &create, "audit_append");
            assert_eq!(r.code, 10, "{}", r.env);
            assert_eq!(r.err_code(), "E_PARTIAL");
            assert_eq!(
                r.env["error"]["details"]["committed"],
                json!(true),
                "{}",
                r.env
            );
        }
        Tear::HalfLine => {
            assert_eq!(nas(&root.state(), &create).code, 0);
            let bytes = std::fs::read(root.audit()).unwrap();
            let start = bytes[..bytes.len() - 1]
                .iter()
                .rposition(|b| *b == b'\n')
                .unwrap()
                + 1;
            std::fs::write(root.audit(), &bytes[..start + (bytes.len() - start) / 2]).unwrap();
        }
        Tear::FlushError => {
            let r = fault(&root.state(), &create, "audit_flush");
            assert_eq!(r.err_code(), "E_PARTIAL", "{}", r.env);
        }
    }
    root
}

#[test]
fn h14_pending_tails_are_reported_never_complete_and_repair_only_replays_committed_bytes() {
    for tear in [Tear::MissingTail, Tear::HalfLine, Tear::FlushError] {
        let root = torn_root(&format!("h14p-{tear:?}"), tear);
        let before = root.files();
        let missing = unconfirmed(&root);

        // Restart: a fresh process (and a fresh MCP server) sees the same.
        let v = verify(&root);
        let mut p = root.mcp(&[]);
        let m = acc::mcp_call(&mut p, "nas_audit_verify", json!({}));
        acc::mcp_finish(p);
        for (who, report) in [("cli", verify_report(&v)), ("mcp", verify_report_env(&m))] {
            if matches!(tear, Tear::FlushError) {
                // Whole line present: nothing is missing.
                assert_eq!(
                    report["status"],
                    json!("complete"),
                    "{tear:?} {who}: {report}"
                );
            } else {
                assert_eq!(
                    report["status"],
                    json!("pending_tail"),
                    "{tear:?} {who}: {report}"
                );
                assert_eq!(report["complete"], json!(false), "{tear:?} {who}");
                assert!(
                    report["hint"]
                        .as_str()
                        .unwrap_or("")
                        .contains("nas audit repair"),
                    "{tear:?} {who}: {report}"
                );
            }
        }
        assert_eq!(root.files(), before, "{tear:?}: verify wrote");

        // repair appends exactly the missing committed bytes.
        let r = nas(&root.state(), &["audit", "repair"]);
        assert_eq!(r.code, 0, "{tear:?}: {}", r.env);
        let after = root.files();
        assert_eq!(
            after.state, before.state,
            "{tear:?}: repair does not touch the state"
        );
        let appended = after.appended_since(&before);
        if matches!(tear, Tear::FlushError) {
            assert!(appended.is_empty(), "{tear:?}: nothing to repair");
        } else {
            assert!(
                !appended.is_empty() && missing.ends_with(&appended),
                "{tear:?}: {appended:?} vs {missing:?}"
            );
            assert_eq!(after.audit_bytes().last(), Some(&b'\n'));
        }
        assert_complete(&root);
        // At `valid`, repair writes nothing.
        let valid = root.files();
        let again = nas(&root.state(), &["audit", "repair"]);
        assert_eq!(again.code, 0, "{}", again.env);
        assert_eq!(
            root.files(),
            valid,
            "{tear:?}: repair on a valid tail wrote"
        );
        // And the next write chains on.
        assert_eq!(
            nas(
                &root.state(),
                &["share", "create", "next", "--volume", "volume1"]
            )
            .code,
            0
        );
        assert_complete(&root);
    }
}

fn verify_report_env(env: &Value) -> Value {
    if env["ok"] == json!(true) {
        env["data"].clone()
    } else {
        env["error"]["details"]["report"].clone()
    }
}

#[test]
fn h14_the_next_legal_write_completes_a_pending_tail_with_the_committed_bytes() {
    for tear in [Tear::MissingTail, Tear::HalfLine] {
        let root = torn_root(&format!("h14n-{tear:?}"), tear);
        let before = root.files();
        let missing = unconfirmed(&root);
        let w = nas(
            &root.state(),
            &["share", "create", "next", "--volume", "volume1"],
        );
        assert_eq!(w.code, 0, "{tear:?}: {}", w.env);
        let after = root.files();
        let appended = after.appended_since(&before);
        // The missing committed bytes first, then exactly one new line.
        let new_unconfirmed = unconfirmed(&root);
        let all = raw_lines(&after.audit_bytes()[after.audit_bytes().len() - appended.len()..]);
        let new_line = all.last().expect("the new line").clone();
        let replayed = &appended[..appended.len() - new_line.len()];
        assert!(
            !replayed.is_empty(),
            "{tear:?}: the old committed bytes come first"
        );
        assert!(
            missing.ends_with(replayed),
            "{tear:?}: and they are the saved ones"
        );
        assert_eq!(
            new_unconfirmed,
            [missing.clone(), new_line].concat(),
            "{tear:?}: the state keeps the old line plus the new one"
        );
        assert_complete(&root);
    }
}

/// The ordered list of requests of H14/H15 that must leave every byte of
/// `state.json` and `audit.jsonl` alone while the tail is pending.
#[test]
fn h14_h15_while_the_tail_is_pending_four_kinds_of_request_change_no_byte() {
    for resolve_with_repair in [false, true] {
        let root = chain_root("h14q", 0);
        for n in ["media", "keep", "extra"] {
            let c = nas(
                &root.state(),
                &["share", "create", n, "--volume", "volume1"],
            );
            assert_eq!(c.code, 0, "{}", c.env);
        }
        // Tokens prepared while the chain is healthy (approvals are commits).
        let spent = ready_token(&root.state(), "media");
        let kept = ready_token(&root.state(), "keep");
        // A committed delete whose audit append fails: nonce consumed, tail pending.
        let r = nas_io(
            &root.state(),
            &["share", "delete", "media", "--confirm-token", &spent],
            &[(FAULT, "audit_append")],
            None,
        );
        assert_eq!(r.err_code(), "E_PARTIAL", "{}", r.env);
        let pending = root.files();
        let missing = unconfirmed(&root);
        assert!(!missing.is_empty());
        let same = |what: &str| {
            assert_eq!(
                root.files(),
                pending,
                "{what} changed a byte of a pending tail"
            )
        };

        // 1. high-risk dry-run: plan with a warning.
        let d = delete_dry_run(&root.state(), "extra");
        assert_eq!(d.code, 0, "{}", d.env);
        assert!(
            warning_codes(&d.env).contains(&"W_AUDIT_TAIL_PENDING".to_owned()),
            "{}",
            d.env
        );
        let unapproved = d.token();
        same("a high-risk dry-run");

        // 2. the same token again: replayed, refusal not recorded.
        let r = redeem(&root.state(), "media", &spent);
        r.assert_refused("E_PLAN_INVALID", "replayed");
        let w = warning_message(&r.env, "W_REFUSAL_NOT_RECORDED").expect("warning");
        assert!(w.starts_with("audit_tail_pending"), "{w}");
        same("a replayed token");

        // 3. refused high-risk requests: no token, unapproved token.
        for args in [
            vec!["share", "delete", "extra"],
            vec!["share", "delete", "extra", "--confirm-token", &unapproved],
        ] {
            let r = nas(&root.state(), &args);
            assert_eq!(r.err_code(), "E_CONFIRMATION_REQUIRED", "{}", r.env);
            let w = warning_message(&r.env, "W_REFUSAL_NOT_RECORDED").expect("warning");
            assert!(w.starts_with("audit_tail_pending"), "{w}");
        }
        same("a refused high-risk request");

        // 4. writes that fail before the commit point.
        for args in [
            vec!["share", "create", "q", "--volume", "volume1"],
            vec!["share", "delete", "keep", "--confirm-token", &kept],
        ] {
            let r = nas_io(&root.state(), &args, &[(FAULT, "state_persist")], None);
            assert_ne!(r.code, 0, "{}", r.env);
            assert_ne!(r.err_code(), "E_PARTIAL", "{}", r.env);
            same("a write failing before its commit point");
        }

        // Resolve.
        if resolve_with_repair {
            let r = nas(&root.state(), &["audit", "repair"]);
            assert_eq!(r.code, 0, "{}", r.env);
            let after = root.files();
            assert_eq!(after.state, pending.state);
            assert_eq!(
                after.appended_since(&pending),
                missing,
                "repair appends exactly the stored bytes"
            );
        } else {
            let r = redeem(&root.state(), "keep", &kept);
            assert_eq!(
                r.code, 0,
                "the approved token was not consumed by the failed attempt: {}",
                r.env
            );
            let after = root.files();
            let appended = after.appended_since(&pending);
            assert!(appended.starts_with(&missing), "committed bytes first");
            assert_eq!(
                json_lines(&appended[missing.len()..]).len(),
                1,
                "then one new line"
            );
        }
        assert_complete(&root);
    }
}

// ===========================================================================
// H15: what a request may write
// ===========================================================================

#[test]
fn h15_a_high_risk_dry_run_changes_no_byte() {
    let root = Root::current("h15d", &["media"]);
    let snap = root.snapshot();
    let d = delete_dry_run(&root.state(), "media");
    assert_eq!(d.code, 0, "{}", d.env);
    let mut p = mcp_destructive(&root);
    let e = mcp_dry_run(&mut p, "media");
    acc::mcp_finish(p);
    assert_eq!(e["ok"], json!(true), "{e}");
    assert!(root.snapshot() == snap, "dry-runs wrote");
}

/// G9: a `read` process limit refuses a direct write call; nothing changes.
/// Runs today on a migrated v2 profile.
#[test]
fn h15_g9_read_limit_refusing_a_write_changes_no_byte_on_v2() {
    let root = migrated("h15g9");
    let snap = root.snapshot();
    let mut p = root.mcp(&["--max-risk", "read"]);
    let tools = acc::tool_names(&mut p);
    assert!(!tools.iter().any(|t| t == "nas_share_create"), "{tools:?}");
    let e = acc::mcp_create(&mut p, "x");
    acc::mcp_finish(p);
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    assert_eq!(
        e["error"]["details"]["rule"],
        json!("process.max_risk"),
        "{e}"
    );
    assert!(root.snapshot() == snap, "a refused write changed bytes");
}

#[test]
fn h15_a_refused_high_risk_request_adds_one_refusal_line_on_a_valid_tail() {
    let root = Root::current("h15v", &["media"]);
    // (a) no token, (b) permission denied by policy.
    let before = root.files();
    let r = nas(&root.state(), &["share", "delete", "media"]);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_CONFIRMATION_REQUIRED",
        "token_missing",
        "",
    );

    root.config("[profiles.default]\nmax_risk = \"write\"\n");
    let before = root.files();
    let r = nas(&root.state(), &["share", "delete", "media"]);
    assert_eq!(r.err_code(), "E_PERMISSION_DENIED", "{}", r.env);
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PERMISSION_DENIED",
        "profile.max_risk",
        "",
    );

    // Read and write level failures and validation errors add nothing.
    let snap = root.snapshot();
    for args in [
        vec!["share", "create", "x", "--volume", "no-such-volume"],
        vec!["share", "delete", "bad/name"],
        vec!["share", "list", "--bogus"],
    ] {
        let r = nas(&root.state(), &args);
        assert_ne!(r.code, 0, "{}", r.env);
    }
    assert!(root.snapshot() == snap, "failures below high-risk wrote");
}

#[test]
fn h15_a_refused_request_on_a_pending_tail_is_not_recorded_and_says_so() {
    let root = chain_root("h15p", 1);
    let r = fault(
        &root.state(),
        &["share", "create", "torn", "--volume", "volume1"],
        "audit_append",
    );
    assert_eq!(r.err_code(), "E_PARTIAL", "{}", r.env);
    let pending = root.files();
    let r = nas(&root.state(), &["share", "delete", "s1"]);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    let w = warning_message(&r.env, "W_REFUSAL_NOT_RECORDED").expect("W_REFUSAL_NOT_RECORDED");
    assert!(w.starts_with("audit_tail_pending"), "{w}");
    assert_eq!(root.files(), pending);
}

#[test]
fn h15_a_refused_request_without_an_audit_file_creates_none_and_warns() {
    let root = Root::current("h15a", &["media"]);
    std::fs::remove_file(root.audit()).unwrap();
    let state_before = std::fs::read(root.state_json()).unwrap();
    // A malformed token is refused before any lock; the refusal cannot be
    // appended to a chain whose file is gone.
    let r = nas(
        &root.state(),
        &["share", "delete", "media", "--confirm-token", "nt1.garbage"],
    );
    assert_eq!(r.err_code(), "E_PLAN_INVALID", "{}", r.env);
    assert_eq!(r.reason(), "malformed", "{}", r.env);
    assert!(
        warning_codes(&r.env).contains(&"W_REFUSAL_NOT_RECORDED".to_owned()),
        "{}",
        r.env
    );
    assert!(
        !root.audit().exists(),
        "the refusal must not create audit.jsonl"
    );
    assert_eq!(std::fs::read(root.state_json()).unwrap(), state_before);
}
