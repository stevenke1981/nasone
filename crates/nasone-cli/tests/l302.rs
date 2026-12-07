//! L3-02 in process: the ordered `summary.facts` of the verified token on
//! the controlled terminal and in `nas approve` (ADR-003 §7.2, gate J10),
//! `nas migrate` through v3 (§5.2), the v2 `reanchor` preview (§5.1), the
//! seeds and `nas job wait` in help and parsing, against the in-memory v2
//! backend (the basis capability is a test fixture, not a product one).

mod support;

use nasone_core::backend::{MigrationError, WriteError};
use nasone_core::canon::sha256_hex;
use nasone_core::error::{NasError, reason};
use support::v2::WIPE_NOTE;
use support::{Harness, Out};

const WIPE: [&str; 4] = ["storage", "fixture", "wipe", "media"];

/// The fact lines the prompt showed: from the `details (` header through
/// the last numbered line.
fn details_block(shown: &str) -> Vec<String> {
    let mut lines = shown.lines().skip_while(|l| !l.contains("details ("));
    let mut block = Vec::new();
    if let Some(head) = lines.next() {
        block.push(head.to_owned());
    }
    for l in lines {
        let t = l.trim_start();
        if l.starts_with("    ")
            && t.split_once(". ")
                .is_some_and(|(n, _)| n.chars().all(|c| c.is_ascii_digit()))
        {
            block.push(l.to_owned());
        } else {
            break;
        }
    }
    block
}

fn dry_run_token(h: &Harness) -> String {
    let mut args = WIPE.to_vec();
    args.extend(["--dry-run", "--json"]);
    let o = h.run(&args);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let plan = &o.json()["plan"];
    assert!(plan.get("facts").is_none(), "no public `facts` key: {plan}");
    plan["confirmation"]["token"]
        .as_str()
        .expect("token")
        .to_owned()
}

fn expected_facts(shares: &[&str]) -> Vec<String> {
    let esc = WIPE_NOTE.replace('\u{1b}', "\\u{1b}").replace('\n', "\\n");
    let mut facts = vec!["target.name: media".to_owned()];
    facts.extend(
        shares
            .iter()
            .map(|s| format!("dependents.shares.name: {s}")),
    );
    facts.push(format!("semantics.note: {esc}"));
    facts
}

/// `"<n>. k: v"` of a numbered line without the indentation.
fn numbered(block: &[String]) -> Vec<String> {
    block[1..]
        .iter()
        .map(|l| {
            l.trim_start()
                .split_once(". ")
                .expect("number")
                .1
                .to_owned()
        })
        .collect()
}

// ---------------------------------------------------------------------------
// facts: terminal prompt and `nas approve`
// ---------------------------------------------------------------------------

#[test]
fn the_terminal_prompt_shows_every_fact_of_the_token_in_order_with_controls_escaped() {
    let h = Harness::v2_wipe("facts-prompt").interactive(&["media"]);
    h.mem().seed_share("zeta", Vec::new());
    h.mem().seed_share("alpha", Vec::new());
    let o = h.run(&WIPE);
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    let shown = h.transcript();
    let block = details_block(&shown);
    assert!(block[0].contains("(5 facts"), "{block:?}");
    assert_eq!(
        numbered(&block),
        expected_facts(&["media", "zeta", "alpha"])
    );
    // A stored string cannot drive the terminal.
    assert!(!shown.contains('\u{1b}'), "raw ESC reached the terminal");
    assert!(
        !shown.contains("lost\nsecond"),
        "a line break inside a fact must be escaped"
    );
    // The share is gone: the confirmation ran the plan.
    assert!(
        !h.mem()
            .state()
            .shares
            .iter()
            .any(|s| s.name.as_str() == "media")
    );
}

#[test]
fn a_list_of_more_than_twenty_facts_is_shown_whole_with_its_last_item() {
    let h = Harness::v2_wipe("facts-long").interactive(&["media"]);
    let names: Vec<String> = (0..30).map(|i| format!("share{i:02}")).collect();
    for n in &names {
        h.mem().seed_share(n, Vec::new());
    }
    let o = h.run(&WIPE);
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    let block = details_block(&h.transcript());
    // target + (media + 30) + note.
    assert_eq!(block.len() - 1, 33, "{block:?}");
    assert!(block[0].contains("(33 facts"), "{block:?}");
    let mut all = vec!["media"];
    all.extend(names.iter().map(String::as_str));
    assert_eq!(numbered(&block), expected_facts(&all));
    // The last item stays visible and is numbered.
    assert!(block.last().unwrap().contains("33. semantics.note"));
}

#[test]
fn nas_approve_shows_the_same_facts_as_the_terminal_prompt() {
    let prompt = {
        let h = Harness::v2_wipe("facts-same-a").interactive(&["media"]);
        h.mem().seed_share("zeta", Vec::new());
        let o = h.run(&WIPE);
        assert_eq!(o.code, 0, "{}", o.stdout);
        details_block(&h.transcript())
    };
    let h = Harness::v2_wipe("facts-same-b");
    h.mem().seed_share("zeta", Vec::new());
    let token = dry_run_token(&h);
    let mut h = h.interactive(&["media"]);
    let o = h.run(&["approve", &token]);
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    let approve = details_block(&h.transcript());
    assert!(!prompt.is_empty());
    assert_eq!(approve, prompt, "same lines, bit for bit");
    // The result carries the verified facts too.
    assert!(o.stdout.contains("semantics.note"), "{}", o.stdout);
    h.tty = false;
    // Redeeming the approved token: nobody is asked again.
    let before = h.transcript().len();
    let mut args = WIPE.to_vec();
    args.extend(["--confirm-token", &token]);
    let o = h.run(&args);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(h.transcript().len(), before);
}

#[test]
fn a_capability_without_a_basis_keeps_the_old_prompt() {
    let h = Harness::v2("facts-none").interactive(&["media"]);
    let o = h.run(&["share", "delete", "media"]);
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    let shown = h.transcript();
    assert!(shown.contains("data_loss:"), "{shown}");
    assert!(!shown.contains("details ("), "{shown}");
}

#[test]
fn an_unusable_token_is_answered_without_asking_anyone() {
    let h = Harness::v2_wipe("facts-bad");
    let token = dry_run_token(&h);
    // A token for a state that has changed since: stale.
    h.mem().seed_share("late", Vec::new());
    let h = h.interactive(&["media"]);
    let mut args = WIPE.to_vec();
    args.extend(["--confirm-token", &token]);
    let o = h.run(&args);
    assert!(
        format!("{}{}", o.stdout, o.stderr).contains("E_PLAN_STALE"),
        "{}{}",
        o.stdout,
        o.stderr
    );
    assert!(h.transcript().is_empty(), "no prompt: {}", h.transcript());
    // A token whose payload was altered: the MAC fails before anything is
    // shown, so its facts are never displayed.
    let (head, mac) = token.rsplit_once('.').unwrap();
    let mut forged = head.to_owned();
    let last = forged.pop().unwrap();
    forged.push(if last == 'A' { 'B' } else { 'A' });
    let forged = format!("{forged}.{mac}");
    let mut args = WIPE.to_vec();
    args.extend(["--confirm-token", &forged]);
    let o = h.run(&args);
    assert!(
        format!("{}{}", o.stdout, o.stderr).contains("E_PLAN_INVALID"),
        "{}{}",
        o.stdout,
        o.stderr
    );
    assert!(h.transcript().is_empty(), "no prompt: {}", h.transcript());
    // Nothing was deleted by either.
    assert!(
        h.mem()
            .state()
            .shares
            .iter()
            .any(|s| s.name.as_str() == "media")
    );
}

#[test]
fn a_wrong_answer_executes_nothing_and_shows_the_facts_first() {
    let h = Harness::v2_wipe("facts-wrong").interactive(&["nope"]);
    let o = h.run(&WIPE);
    assert_eq!(o.code, 6, "{}", o.stdout);
    assert!(h.transcript().contains("details (3 facts"));
    assert!(
        h.mem()
            .state()
            .shares
            .iter()
            .any(|s| s.name.as_str() == "media")
    );
}

// ---------------------------------------------------------------------------
// migrate (ADR-003 §5.2, §5.3)
// ---------------------------------------------------------------------------

fn code_reason(o: &Out) -> (String, String) {
    (
        o.code_str(),
        o.json()["error"]["details"]["reason"]
            .as_str()
            .unwrap_or("")
            .to_owned(),
    )
}

#[test]
fn migrate_reports_v3_when_every_step_committed() {
    let h = Harness::v2("mig-ok");
    h.maint().v3.lock().unwrap().push_back(Ok(9));
    let o = h.run(&["migrate"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(o.json()["data"]["schema_version"], 3);
    assert_eq!(o.json()["data"]["revision"], 9);
    assert_eq!(o.json()["meta"]["revision"], 9);
    assert_eq!(h.maint().calls(), ["migrate_v3"]);
}

#[test]
fn migrate_partial_stops_at_the_committed_version() {
    let h = Harness::v2("mig-partial");
    // v1 -> v2 committed, the audit append then failed: stop at v2.
    h.maint()
        .v3
        .lock()
        .unwrap()
        .push_back(Err(MigrationError::Committed {
            schema_version: 2,
            revision: 3,
            source: NasError::backend("audit_append (injected)"),
        }));
    let o = h.run(&["migrate"]);
    assert_eq!(o.code_str(), "E_PARTIAL", "{}", o.stdout);
    let d = &o.json()["error"]["details"];
    assert_eq!(d["schema_version"], 2);
    assert_eq!(d["revision"], 3);
    assert_eq!(d["committed"], true);
    assert!(
        o.json()["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("nas migrate"),
        "{}",
        o.stdout
    );
    // v2 -> v3 committed, the key is missing: v3, `key_missing`, a person
    // rotates it; nothing creates the key.
    h.maint()
        .v3
        .lock()
        .unwrap()
        .push_back(Err(MigrationError::Committed {
            schema_version: 3,
            revision: 4,
            source: NasError::precondition("token.key is missing").with_reason(reason::KEY_MISSING),
        }));
    let o = h.run(&["migrate"]);
    assert_eq!(code_reason(&o), ("E_PARTIAL".into(), "key_missing".into()));
    let d = &o.json()["error"]["details"];
    assert_eq!(
        (&d["schema_version"], &d["revision"]),
        (&3.into(), &4.into())
    );
    assert!(
        o.json()["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("nas key rotate")
    );
    assert_eq!(h.maint().calls(), ["migrate_v3", "migrate_v3"]);
}

#[test]
fn migrate_errors_before_any_commit_pass_through_unchanged() {
    let h = Harness::v2("mig-pre");
    for (error, want) in [
        (
            NasError::precondition("odd volumes").with_reason(reason::UNKNOWN_VOLUME_LAYOUT),
            ("E_PRECONDITION", "unknown_volume_layout"),
        ),
        (
            NasError::precondition("chain broken").with_reason(reason::AUDIT_CHAIN_BROKEN),
            ("E_PRECONDITION", "audit_chain_broken"),
        ),
        // 5.3: a v3 profile whose key is missing is a precondition, not a
        // partial write.
        (
            NasError::precondition("token.key is missing").with_reason(reason::KEY_MISSING),
            ("E_PRECONDITION", "key_missing"),
        ),
    ] {
        h.maint()
            .v3
            .lock()
            .unwrap()
            .push_back(Err(MigrationError::Uncommitted(error)));
        let o = h.run(&["migrate"]);
        assert_eq!(
            code_reason(&o),
            (want.0.to_owned(), want.1.to_owned()),
            "{}",
            o.stdout
        );
    }
}

#[test]
fn migrate_falls_back_to_the_v2_step_on_a_backend_without_v3() {
    let h = Harness::v2("mig-legacy");
    let o = h.run(&["migrate"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(o.json()["data"]["schema_version"], 2);
    assert_eq!(h.maint().calls(), ["migrate"]);
}

// ---------------------------------------------------------------------------
// reanchor of a broken v2 chain (ADR-003 §5.1)
// ---------------------------------------------------------------------------

#[test]
fn reanchor_hands_the_confirmed_snapshot_to_the_backend() {
    let h = Harness::v2("reanchor-checked").interactive(&["default"]);
    h.maint()
        .checked
        .store(true, std::sync::atomic::Ordering::SeqCst);
    h.mem().edit_audit(|a, _| {
        let pos = a.iter().position(|b| *b == b'"').unwrap();
        a[pos + 1] ^= 1;
    });
    let (_, file) = h.mem().files();
    let head = h.mem().state().audit_head;
    let o = h.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    let previews = h.maint().previews.lock().unwrap().clone();
    assert_eq!(previews.len(), 1);
    let p = &previews[0];
    assert_eq!(p.schema_version, 2, "a v2 chain stays v2");
    assert_eq!(
        (p.anchor_seq, p.anchor_hash.as_str()),
        (head.seq, head.hash.as_str())
    );
    assert_eq!(p.audit_digest, Some(sha256_hex(&file)));
    // No second, unchecked call after the checked one.
    assert_eq!(h.maint().calls(), ["reanchor_audit"]);
}

// ---------------------------------------------------------------------------
// init seeds
// ---------------------------------------------------------------------------

#[test]
fn init_creates_v3_when_the_backend_can_and_v2_otherwise() {
    let h = Harness::v2("init-v3");
    for seed in ["empty", "bare-4bay", "home-4bay", "home-4bay-degraded"] {
        h.maint().init_v3.lock().unwrap().push_back(Ok(0));
        let o = h.run(&["init", "--seed", seed]);
        assert_eq!(o.code, 0, "{seed}: {}", o.stdout);
        assert_eq!(o.json()["data"]["seed"], seed);
    }
    // A v3 backend's committed failure after the state replacement.
    h.maint()
        .init_v3
        .lock()
        .unwrap()
        .push_back(Err(WriteError::Committed {
            revision: 0,
            source: NasError::backend("key_create (injected)"),
        }));
    let o = h.run(&["init", "--seed", "bare-4bay"]);
    assert_eq!(o.code_str(), "E_PARTIAL", "{}", o.stdout);
    // No v3 contract left in the script: the v2 initializer is asked.
    let before = h.maint().calls().len();
    let _ = h.run(&["init", "--seed", "empty"]);
    let calls = h.maint().calls();
    assert_eq!(calls[before..], ["init_v2"]);
    // An unknown seed never reaches the backend.
    let o = h.run(&["init", "--seed", "nas-9"]);
    assert_eq!(o.code_str(), "E_VALIDATION", "{}", o.stdout);
}

// ---------------------------------------------------------------------------
// help
// ---------------------------------------------------------------------------

#[test]
fn help_describes_the_seeds_and_the_job_wait_command() {
    let mut h = Harness::v2("help-l302");
    h.tty = true;
    let o = h.run(&["help", "init"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    for s in [
        "bare-4bay (4 unused disks, no pool)",
        "home-4bay-degraded (like home-4bay, but disk2 has failed",
        "92% used",
        "home-4bay (4 disks; healthy raid5",
        "empty (no disks)",
    ] {
        assert!(o.stdout.contains(s), "{s}\n{}", o.stdout);
    }
    let o = h.run(&["help"]);
    assert!(o.stdout.contains("nas job wait"), "{}", o.stdout);
    let o = h.run(&["help", "job", "wait"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.contains("--timeout"), "{}", o.stdout);
    assert!(o.stdout.contains("3600"), "{}", o.stdout);
    let o = h.run(&["job", "wait", "--help"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.contains("E_TIMEOUT"), "{}", o.stdout);
    let o = h.run(&["help", "job"]);
    assert!(o.stdout.contains("nas job wait"), "{}", o.stdout);
    let o = h.run(&["help", "migrate"]);
    assert!(o.stdout.contains("v3"), "{}", o.stdout);
}

#[test]
fn job_wait_parses_its_arguments_and_refuses_what_it_does_not_take() {
    let h = Harness::v2("wait-args");
    // No job capabilities in this composition: the poll's own answer.
    let o = h.run(&["job", "wait", "5"]);
    assert_ne!(o.code, 0, "{}", o.stdout);
    assert_eq!(o.json()["capability"], "job.get", "{}", o.stdout);
    assert_eq!(o.json()["ok"], false);
    for bad in [
        &["job", "wait"][..],
        &["job", "wait", "x"],
        &["job", "wait", "5", "--timeout", "0"],
        &["job", "wait", "5", "--timeout", "3601"],
        &["job", "wait", "5", "--timeout", "soon"],
    ] {
        let o = h.run(bad);
        assert!(
            ["E_USAGE", "E_VALIDATION"].contains(&o.code_str().as_str()),
            "{bad:?}: {}",
            o.stdout
        );
    }
    let o = h.run(&["job", "wait", "5", "--dry-run"]);
    assert_eq!(o.code_str(), "E_VALIDATION", "{}", o.stdout);
    let o = h.run(&["job", "wait", "5", "--input", "{}"]);
    assert_eq!(o.code_str(), "E_USAGE", "{}", o.stdout);
    // The bounds themselves are accepted.
    for t in ["1", "3600"] {
        let o = h.run(&["job", "wait", "5", "--timeout", t]);
        assert_eq!(o.json()["capability"], "job.get", "{t}: {}", o.stdout);
    }
}

#[test]
fn job_wait_on_a_read_only_profile_is_refused_without_a_poll() {
    let h = Harness::v2("wait-ro");
    std::fs::write(
        h.state_dir.join("config.toml"),
        "[profiles.default]\nmax_risk = \"read\"\n",
    )
    .unwrap();
    let o = h.run(&["job", "wait", "5"]);
    assert_eq!(o.code_str(), "E_PERMISSION_DENIED", "{}", o.stdout);
    assert_eq!(o.json()["capability"], "cli.job.wait");
}
