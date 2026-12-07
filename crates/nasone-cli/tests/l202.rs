//! L2-02 in process: `--confirm-token`, the controlled-terminal confirmation
//! (ADR-002 §4.5(a)), `nas approve` (§4.5(b)), `nas migrate` (§7),
//! `nas key rotate` (§5), `nas audit verify/repair/reanchor` (§6.2, §6.3)
//! and the §1 limits in help, against the in-memory v2 backend with a
//! scripted controlled terminal.

mod support;

use nasone_core::backend::WriteError;
use nasone_core::error::NasError;
use serde_json::Value;
use support::v2::mem_v2::AppendFault;
use support::{Harness, Out};

fn reason(o: &Out) -> String {
    o.json()["error"]["details"]["reason"]
        .as_str()
        .unwrap_or("")
        .to_owned()
}

fn share_names(h: &Harness) -> Vec<String> {
    h.mem()
        .state()
        .shares
        .iter()
        .map(|s| s.name.to_string())
        .collect()
}

fn kinds(h: &Harness) -> Vec<String> {
    h.mem()
        .audit_lines()
        .iter()
        .map(|l| l["kind"].as_str().unwrap_or("").to_owned())
        .collect()
}

/// `share delete media --dry-run --json`: the token.
fn issue(h: &Harness) -> String {
    let o = h.run(&["share", "delete", "media", "--dry-run", "--json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    o.json()["plan"]["confirmation"]["token"]
        .as_str()
        .expect("token")
        .to_owned()
}

// ---------------------------------------------------------------------------
// dry-run and --confirm-token
// ---------------------------------------------------------------------------

#[test]
fn dry_run_shows_the_confirmation_and_the_approve_command() {
    let h = Harness::v2("dry");
    let o = h.run(&["share", "delete", "media", "--dry-run", "--json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let c = &o.json()["plan"]["confirmation"];
    let token = c["token"].as_str().expect("token");
    assert!(token.starts_with("nt1."));
    assert_eq!(c["approve_command"], format!("nas approve {token}"));
    assert!(c["expires_at"].as_str().is_some());
    // Human rendering names the token and the approve command.
    let mut t = Harness::v2("dry-human");
    t.tty = true;
    let o = t.run(&["share", "delete", "media", "--dry-run"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stdout.contains("confirmation (plan.confirmation):"),
        "{}",
        o.stdout
    );
    assert!(
        o.stdout.contains("approve:     nas approve nt1."),
        "{}",
        o.stdout
    );
    assert!(o.stdout.contains("--confirm-token"), "{}", o.stdout);
    // A dry-run never prompts, even at a terminal.
    let t = Harness::v2("dry-tty").interactive(&["media"]);
    let o = t.run(&["share", "delete", "media", "--dry-run"]);
    assert_eq!(o.code, 0);
    assert!(t.transcript().is_empty());
    assert_eq!(share_names(&t), ["media"]);
}

#[test]
fn without_a_terminal_a_token_is_missing_or_awaits_approval() {
    let h = Harness::v2("noterm");
    let before = h.mem().files().0;
    let o = h.run(&["share", "delete", "media"]);
    assert_eq!(
        (o.code, o.code_str().as_str()),
        (6, "E_CONFIRMATION_REQUIRED")
    );
    assert_eq!(reason(&o), "token_missing");
    let token = issue(&h);
    let o = h.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!((o.code, reason(&o).as_str()), (6, "approval_pending"));
    // Both refusals are audited; state bytes are unchanged.
    assert_eq!(h.mem().files().0, before);
    assert_eq!(kinds(&h), ["chain_start", "refusal", "refusal"]);
    assert_eq!(share_names(&h), ["media"]);
    // `--confirm-token` exists only on high-risk commands.
    let o = h.run(&["share", "list", "--confirm-token", &token]);
    assert_ne!(o.code, 0);
}

#[test]
fn yes_env_and_stdin_never_approve() {
    let mut h = Harness::v2("yes");
    h.env.push(("NASONE_YES".into(), "1".into()));
    h.stdin = b"media\nyes\n".to_vec();
    let o = h.run(&["share", "delete", "media", "--yes"]);
    assert_eq!((o.code, reason(&o).as_str()), (6, "token_missing"));
    let token = issue(&h);
    let o = h.run(&[
        "share",
        "delete",
        "media",
        "--yes",
        "--confirm-token",
        &token,
    ]);
    assert_eq!((o.code, reason(&o).as_str()), (6, "approval_pending"));
    for field in ["approval", "actor"] {
        let input = format!(r#"{{"name":"media","{field}":"terminal"}}"#);
        let o = h.run(&["share", "delete", "--input", &input]);
        assert_eq!(o.code_str(), "E_VALIDATION", "{field}");
    }
    assert_eq!(share_names(&h), ["media"]);
}

// ---------------------------------------------------------------------------
// controlled-terminal confirmation (§4.5(a))
// ---------------------------------------------------------------------------

#[test]
fn terminal_confirmation_with_the_exact_name_runs_the_plan() {
    let h = Harness::v2("tty-ok").interactive(&["media"]);
    let o = h.run(&["share", "delete", "media"]);
    assert_eq!(o.code, 0, "{} {}", o.stdout, o.stderr);
    assert_eq!(share_names(&h), Vec::<String>::new());
    let t = h.transcript();
    assert!(
        t.contains("`share.delete` (destructive) needs your confirmation"),
        "{t}"
    );
    assert!(t.contains("1. delete share media"), "{t}");
    assert!(t.contains("affected:      share media"), "{t}");
    assert!(t.contains("data_loss:     certain"), "{t}");
    assert!(t.contains("Type the name `media` to run it"), "{t}");
    let lines = h.mem().audit_lines();
    let commit = lines.last().expect("commit");
    assert_eq!(commit["kind"], "commit");
    assert_eq!(commit["approval"]["source"], "terminal");
    assert_eq!(h.mem().state().revision, 1);
}

#[test]
fn terminal_confirmation_with_a_wrong_name_or_no_answer_changes_nothing() {
    for (answers, why) in [(&["Media"][..], "mismatch"), (&[][..], "no_answer")] {
        let h = Harness::v2("tty-bad").interactive(answers);
        let before = h.mem().files().0;
        let o = h.run(&["share", "delete", "media", "--json"]);
        // `--json` turns prompting off: token_missing, nothing shown.
        assert_eq!((o.code, reason(&o).as_str()), (6, "token_missing"));
        assert!(h.transcript().is_empty());
        let o = h.run(&["share", "delete", "media"]);
        assert_eq!(o.code, 6, "{}", o.stderr);
        assert!(o.stderr.contains("E_CONFIRMATION_REQUIRED"), "{}", o.stderr);
        assert!(o.stderr.contains(why), "{}", o.stderr);
        assert!(h.transcript().contains("not confirmed"));
        assert_eq!(share_names(&h), ["media"]);
        assert_eq!(h.mem().files().0, before, "state bytes unchanged");
        assert_eq!(kinds(&h), ["chain_start", "refusal", "refusal"]);
        let refusal = h.mem().audit_lines().pop().expect("line");
        assert_eq!(refusal["reason"], "approval_pending");
    }
}

#[test]
fn prompting_needs_stderr_and_stdout_terminals() {
    // stderr redirected
    let mut h = Harness::v2("tty-stderr").interactive(&["media"]);
    h.stderr_tty = false;
    let o = h.run(&["share", "delete", "media"]);
    assert_eq!(o.code, 6);
    assert!(h.transcript().is_empty());
    // stdout redirected (JSON mode)
    let mut h = Harness::v2("tty-stdout").interactive(&["media"]);
    h.tty = false;
    let o = h.run(&["share", "delete", "media"]);
    assert_eq!((o.code, reason(&o).as_str()), (6, "token_missing"));
    assert!(h.transcript().is_empty());
    assert_eq!(share_names(&h), ["media"]);
}

#[test]
fn terminal_confirmation_redeems_a_given_token() {
    let h = Harness::v2("tty-token").interactive(&["media"]);
    let token = issue(&h);
    let o = h.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(share_names(&h).is_empty());
    // The given token is the one consumed: it cannot be used again.
    let mut h2 = h;
    h2.terminal = None;
    h2.tty = false;
    let o = h2.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(
        (o.code, reason(&o).as_str()),
        (6, "replayed"),
        "{}",
        o.stdout
    );
}

#[test]
fn terminal_confirmation_works_with_secret_stdin() {
    let mut h = Harness::v2("tty-secret").interactive(&["admin"]);
    h.stdin = b"pw-1\n".to_vec();
    let o = h.run(&["account", "password", "set", "admin", "--password-stdin"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(share_names(&h).contains(&"pw-admin".to_owned()));
    let t = h.transcript();
    assert!(t.contains("Type the name `admin`"), "{t}");
    assert!(!t.contains("pw-1"), "the secret is never shown");
    let lines = h.mem().audit_lines();
    let text = serde_json::to_string(&lines).unwrap();
    assert!(!text.contains("pw-1"));
}

#[test]
fn a_failed_plan_is_reported_without_prompting() {
    let h = Harness::v2("tty-missing").interactive(&["nope"]);
    let o = h.run(&["share", "delete", "nope", "--json"]);
    assert_eq!(o.code_str(), "E_CONFIRMATION_REQUIRED");
    let o = h.run(&["share", "delete", "nope"]);
    assert_eq!(o.code, 3, "{}", o.stderr);
    assert!(o.stderr.contains("E_NOT_FOUND"));
    assert!(h.transcript().is_empty());
}

// ---------------------------------------------------------------------------
// nas approve (§4.5(b))
// ---------------------------------------------------------------------------

#[test]
fn approve_needs_a_terminal() {
    let h = Harness::v2("approve-noterm");
    let token = issue(&h);
    let o = h.run(&["approve", &token]);
    assert_eq!(
        (o.code, o.code_str().as_str()),
        (6, "E_CONFIRMATION_REQUIRED")
    );
    assert_eq!(
        o.json()["error"]["details"]["terminal"],
        "no_controlled_terminal"
    );
    assert_eq!(o.json()["capability"], "cli.approve");
    // A terminal but JSON mode or stderr redirected: still refused.
    let mut h = h.interactive(&["media"]);
    let o = h.run(&["approve", &token, "--json"]);
    assert_eq!(o.json()["error"]["details"]["terminal"], "json_mode");
    h.stderr_tty = false;
    h.tty = false;
    let o = h.run(&["approve", &token]);
    assert_eq!(
        o.json()["error"]["details"]["terminal"],
        "stderr_not_terminal"
    );
    assert!(h.mem().state().approvals.is_empty());
    assert!(h.transcript().is_empty());
}

#[test]
fn ledger_approval_then_redeem_without_a_terminal() {
    let mut h = Harness::v2("ledger");
    let token = issue(&h);
    h = h.interactive(&["media"]);
    let o = h.run(&["--json", "approve", &token]);
    assert_eq!(o.code, 6, "--json is never interactive");
    let o = h.run(&["approve", &token]);
    assert_eq!(o.code, 0, "{} {}", o.stdout, o.stderr);
    let t = h.transcript();
    assert!(
        t.contains("Approve a plan for `share.delete` in profile `default`"),
        "{t}"
    );
    assert!(t.contains("requested by:"), "{t}");
    assert!(t.contains("Type the name `media` to approve"), "{t}");
    assert_eq!(h.mem().state().revision, 1);
    assert_eq!(h.mem().state().approvals.len(), 1);
    assert_eq!(kinds(&h), ["chain_start", "approval"]);
    let line = h.mem().audit_lines().pop().unwrap();
    assert!(
        !serde_json::to_string(&line).unwrap().contains(&token),
        "no token in audit"
    );
    // Approving the same token again: the existing result, no prompt, no write.
    let files = h.mem().files();
    h.answer(&[]);
    let mut j = h;
    j.tty = true;
    let o = j.run(&["approve", &token]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("already_approved"), "{}", o.stdout);
    assert!(o.stdout.contains("true"));
    assert_eq!(j.mem().files(), files);
    // An agent (no terminal) redeems it from the ledger.
    j.terminal = None;
    j.tty = false;
    j.stderr_tty = false;
    let o = j.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(share_names(&j).is_empty());
    let commit = j.mem().audit_lines().pop().unwrap();
    assert_eq!(commit["approval"]["source"], "ledger");
    assert_eq!(j.mem().state().revision, 2);
    assert!(
        j.mem().state().approvals.is_empty(),
        "consumed with the nonce"
    );
    // Approve or redeem a consumed token: replayed.
    let o = j.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(reason(&o), "replayed");
    j.answer(&["media"]);
    j.tty = true;
    j.stderr_tty = true;
    let o = j.run(&["approve", &token]);
    assert_eq!(o.code, 6, "{}", o.stderr);
    assert!(o.stderr.contains("replayed"), "{}", o.stderr);
}

// ---------------------------------------------------------------------------
// Plans that change nothing (Astra C): `affected = []`
// ---------------------------------------------------------------------------

/// `docs` with user 1000 at `ro`; `media` has no entries.
fn no_change_world(tag: &str) -> Harness {
    use nasone_core::domain::{AclAccess, AclEntry, Principal};
    let h = Harness::v2(tag);
    h.mem().seed_share(
        "docs",
        vec![AclEntry {
            principal: Principal::User(1000),
            access: AclAccess::Ro,
        }],
    );
    h
}

/// The same access again, and removing an entry that does not exist.
const NO_CHANGE: [[&str; 9]; 2] = [
    [
        "share",
        "permission",
        "set",
        "docs",
        "--uid",
        "1000",
        "--access",
        "ro",
        "--json",
    ],
    [
        "share",
        "permission",
        "set",
        "media",
        "--uid",
        "2000",
        "--access",
        "none",
        "--json",
    ],
];

#[test]
fn no_change_plan_is_confirmed_at_the_terminal_with_the_capability_id() {
    for (i, args) in NO_CHANGE.iter().enumerate() {
        let h = no_change_world(&format!("nochg-tty{i}"));
        let dry: Vec<&str> = args.iter().copied().chain(["--dry-run"]).collect();
        let o = h.run(&dry);
        assert_eq!(o.code, 0, "{}", o.stdout);
        assert_eq!(o.json()["plan"]["affected"], serde_json::json!([]));
        let files = h.mem().files();
        // A wrong answer still changes nothing and does not run the plan.
        let mut w = h.interactive(&["docs"]);
        let o = w.run(&args[..8]);
        assert_eq!(o.code, 6, "{} {}", o.stdout, o.stderr);
        w.answer(&["share.permission.set"]);
        let o = w.run(&args[..8]);
        assert_eq!(o.code, 0, "{i}: {} {}", o.stdout, o.stderr);
        let t = w.transcript();
        assert!(t.contains("affected:      (none)"), "{t}");
        assert!(t.contains("no change:"), "{t}");
        assert!(
            t.contains("Type the name `share.permission.set` to run it"),
            "{t}"
        );
        assert!(
            o.stdout
                .lines()
                .any(|l| l.starts_with("changed") && l.ends_with("false")),
            "{}",
            o.stdout
        );
        // Redeemed with `changed: false`, but the token is spent: the
        // commit consumes its nonce (ADR-002 §4.4 step 8), so the revision
        // advances and one `commit` line follows the mismatch's refusal.
        assert_eq!(w.mem().state().revision, 1);
        assert_eq!(w.mem().state().consumed_nonces.len(), 1);
        assert_eq!(kinds(&w), ["chain_start", "refusal", "commit"]);
        assert_ne!(w.mem().files().0, files.0, "the nonce is recorded");
    }
}

#[test]
fn no_change_plan_is_approved_and_redeemed_as_unchanged() {
    for (i, args) in NO_CHANGE.iter().enumerate() {
        let mut h = no_change_world(&format!("nochg-ap{i}"));
        let dry: Vec<&str> = args.iter().copied().chain(["--dry-run"]).collect();
        let o = h.run(&dry);
        assert_eq!(o.code, 0, "{}", o.stdout);
        let token = o.json()["plan"]["confirmation"]["token"]
            .as_str()
            .expect("token")
            .to_owned();
        h = h.interactive(&["share.permission.set"]);
        let o = h.run(&["approve", &token]);
        assert_eq!(o.code, 0, "{i}: {} {}", o.stdout, o.stderr);
        let t = h.transcript();
        assert!(t.contains("no change:"), "{t}");
        assert!(
            t.contains("Type the name `share.permission.set` to approve"),
            "{t}"
        );
        assert_eq!(h.mem().state().approvals.len(), 1);
        assert_eq!(kinds(&h), ["chain_start", "approval"]);
        let revision = h.mem().state().revision;
        // An agent (no terminal) redeems it: `changed: false`, and the
        // commit spends the token (ADR-002 §4.4 step 8).
        h.terminal = None;
        h.tty = false;
        h.stderr_tty = false;
        let mut redeem: Vec<&str> = args.to_vec();
        redeem.extend(["--confirm-token", &token]);
        let o = h.run(&redeem);
        assert_eq!(o.code, 0, "{i}: {}", o.stdout);
        assert_eq!(o.json()["data"]["changed"], false);
        assert_eq!(h.mem().state().revision, revision + 1, "nonce committed");
        assert!(
            h.mem().state().approvals.is_empty(),
            "ledger record removed"
        );
        assert_eq!(kinds(&h), ["chain_start", "approval", "commit"]);
        // The same token again is replayed (step 5), not a second success.
        let o = h.run(&redeem);
        assert_eq!(o.code, 6, "{i}: {}", o.stdout);
        assert_eq!(o.json()["error"]["code"], "E_PLAN_INVALID");
        assert_eq!(o.json()["error"]["details"]["reason"], "replayed");
        assert_eq!(h.mem().state().revision, revision + 1);
        assert_eq!(kinds(&h), ["chain_start", "approval", "commit", "refusal"]);
    }
}

#[test]
fn approve_with_a_wrong_name_records_nothing() {
    let h = Harness::v2("approve-wrong");
    let token = issue(&h);
    let h = h.interactive(&["medias"]);
    let files = h.mem().files();
    let o = h.run(&["approve", &token]);
    assert_eq!(o.code, 6);
    assert!(o.stderr.contains("not confirmed"), "{}", o.stderr);
    assert_eq!(h.mem().files(), files);
}

#[test]
fn approve_rejects_bad_tokens_before_prompting() {
    let h = Harness::v2("approve-bad").interactive(&["media"]);
    let o = h.run(&["approve", "nt1.garbage"]);
    assert_eq!(o.code, 6, "{}", o.stderr);
    assert!(o.stderr.contains("malformed"), "{}", o.stderr);
    let token = issue(&h);
    let mut flipped = token.clone();
    let last = flipped.pop().unwrap();
    flipped.push(if last == 'A' { 'B' } else { 'A' });
    let o = h.run(&["approve", &flipped]);
    assert_eq!(o.code, 6);
    assert!(
        o.stderr.contains("signature") || o.stderr.contains("malformed"),
        "{}",
        o.stderr
    );
    assert!(h.transcript().is_empty());
    assert!(h.mem().state().approvals.is_empty());
}

#[test]
fn approve_command_from_the_plan_parses_as_given() {
    let h = Harness::v2("approve-cmd");
    let o = h.run(&["share", "delete", "media", "--dry-run", "--json"]);
    let cmd = o.json()["plan"]["confirmation"]["approve_command"]
        .as_str()
        .unwrap()
        .to_owned();
    let h = h.interactive(&["media", "media"]);
    let argv: Vec<&str> = cmd.split(' ').skip(1).collect();
    let o = h.run(&argv);
    assert_eq!(o.code, 0, "{cmd}: {}", o.stderr);
    // `nas --profile <P> approve <token>` is accepted too.
    let token = argv.last().unwrap();
    let o = h.run(&["--profile", "default", "approve", token]);
    assert_eq!(o.code, 0, "{}", o.stderr);
}

#[test]
fn approve_refuses_when_policy_no_longer_allows_the_capability() {
    let h = Harness::v2("approve-policy");
    let token = issue(&h);
    std::fs::write(
        h.state_dir.join("config.toml"),
        "[profiles.default]\nmax_risk = \"write\"\n",
    )
    .unwrap();
    let h = h.interactive(&["media"]);
    let o = h.run(&["approve", &token]);
    assert_eq!(o.code, 5, "{}", o.stderr);
    assert!(o.stderr.contains("E_PERMISSION_DENIED"), "{}", o.stderr);
    assert!(h.mem().state().approvals.is_empty());
}

// ---------------------------------------------------------------------------
// maintenance commands
// ---------------------------------------------------------------------------

#[test]
fn migrate_needs_no_terminal_and_passes_the_request_identity() {
    let h = Harness::v2("migrate");
    let o = h.run(&["migrate"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let env = o.json();
    assert_eq!(env["capability"], "cli.migrate");
    assert_eq!(env["data"]["schema_version"], 2);
    let calls = h.maint().calls.lock().unwrap().clone();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "migrate");
    assert_eq!(calls[0].1.request_id, env["request_id"].as_str().unwrap());
    assert_eq!(
        serde_json::to_value(calls[0].1.actor.via).unwrap(),
        Value::from("cli")
    );
    // A failure after the commit point is E_PARTIAL.
    h.maint().fail_next(WriteError::Committed {
        revision: 0,
        source: NasError::backend("key_create (injected)"),
    });
    let o = h.run(&["migrate"]);
    assert_eq!(o.code_str(), "E_PARTIAL", "{}", o.stdout);
    assert!(
        o.json()["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("nas key rotate")
    );
    // Flags it does not take.
    assert_eq!(h.run(&["migrate", "--dry-run"]).code_str(), "E_VALIDATION");
    assert_eq!(h.run(&["migrate", "--input", "{}"]).code_str(), "E_USAGE");
}

#[test]
fn maintenance_needs_a_writable_profile() {
    let h = Harness::v2("ro");
    std::fs::write(
        h.state_dir.join("config.toml"),
        "[profiles.default]\nmax_risk = \"read\"\n",
    )
    .unwrap();
    for cmd in [&["migrate"][..], &["audit", "repair"], &["key", "rotate"]] {
        let o = h.run(cmd);
        assert_eq!(o.code_str(), "E_PERMISSION_DENIED", "{cmd:?}");
    }
    assert!(h.maint().calls().is_empty());
}

#[test]
fn key_rotate_needs_a_terminal_and_the_profile_name() {
    let h = Harness::v2("rotate");
    let token = issue(&h);
    let o = h.run(&["key", "rotate"]);
    assert_eq!(
        (o.code, o.code_str().as_str()),
        (6, "E_CONFIRMATION_REQUIRED")
    );
    let h = h.interactive(&["Default", "default"]);
    let o = h.run(&["key", "rotate"]);
    assert_eq!(o.code, 6, "case matters");
    assert!(h.maint().calls().is_empty());
    let o = h.run(&["key", "rotate"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        h.transcript().contains("generation 1 -> 2"),
        "{}",
        h.transcript()
    );
    assert!(h.transcript().contains("Type the profile name `default`"));
    assert_eq!(h.maint().calls(), ["rotate_key"]);
    // The old token no longer verifies.
    let mut j = h;
    j.answer(&["media"]);
    let o = j.run(&["approve", &token]);
    assert_eq!(o.code, 6, "{}", o.stderr);
    assert!(o.stderr.contains("signature"), "{}", o.stderr);
}

#[test]
fn audit_repair_completes_a_pending_tail_only() {
    let h = Harness::v2("repair");
    // Valid tail: nothing to do.
    let o = h.run(&["audit", "repair"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(o.json()["data"]["repaired"], false);
    // A committed write whose append was cut short leaves a pending tail.
    let token = issue(&h);
    let mut i = h.interactive(&["media"]);
    i.mem()
        .faults(|f| f.audit_append = Some(AppendFault::Prefix(10)));
    let o = i.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(o.code, 10, "{}", o.stderr);
    assert!(o.stderr.contains("E_PARTIAL"), "{}", o.stderr);
    i.terminal = None;
    i.tty = false;
    let o = i.run(&["audit", "verify"]);
    assert_eq!(o.code, 0, "pending is not a break: {}", o.stdout);
    assert_eq!(o.json()["data"]["status"], "pending_tail");
    let o = i.run(&["audit", "repair"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(o.json()["data"]["repaired"], true);
    assert!(o.json()["data"]["appended_bytes"].as_u64().unwrap() > 0);
    let o = i.run(&["audit", "verify"]);
    assert_eq!(o.json()["data"]["status"], "complete");
}

#[test]
fn audit_verify_exits_7_on_a_break_and_reanchor_needs_the_terminal() {
    let h = Harness::v2("verify");
    let o = h.run(&["audit", "verify"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(o.json()["data"]["status"], "complete");
    // Reanchoring a healthy chain does nothing.
    let mut i = h.interactive(&["default"]);
    let o = i.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("reanchored"), "{}", o.stdout);
    assert!(i.maint().calls().is_empty());
    // Break an anchored line.
    i.mem().edit_audit(|a, _| {
        let pos = a.iter().position(|b| *b == b'"').unwrap();
        a[pos + 1] ^= 1;
    });
    i.tty = false;
    let o = i.run(&["audit", "verify"]);
    assert_eq!(
        (o.code, o.code_str().as_str()),
        (7, "E_PRECONDITION"),
        "{}",
        o.stdout
    );
    let d = &o.json()["error"]["details"];
    assert_eq!(d["reason"], "audit_chain_broken");
    assert!(d["break"].is_string() && d["offset"].is_u64(), "{d}");
    assert_eq!(d["report"]["status"], "broken");
    // Repair refuses a broken chain.
    let o = i.run(&["audit", "repair"]);
    assert_eq!(o.code_str(), "E_PRECONDITION");
    // Reanchor: no terminal → refused; wrong name → refused; name → done.
    let o = i.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 6);
    i.tty = true;
    i.answer(&["nope", "default"]);
    let o = i.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 6);
    let o = i.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(i.transcript().contains("is broken"), "{}", i.transcript());
    assert_eq!(i.maint().calls(), ["repair_audit", "reanchor_audit"]);
}

#[test]
fn reanchor_reports_the_break_it_wrote_and_labels_the_preview() {
    let mut h = Harness::v2("reanchor-break").interactive(&["default"]);
    h.mem().edit_audit(|a, _| {
        let pos = a.iter().position(|b| *b == b'"').unwrap();
        a[pos + 1] ^= 1;
    });
    // The backend re-verifies under its lock and records a different break
    // than the one shown before the confirmation.
    let written = serde_json::json!({"seq": 7, "reason": "prev_mismatch", "offset": 99});
    *h.maint().reanchor_break.lock().unwrap() = Some(written.clone());
    let o = h.run(&["--json", "audit", "reanchor"]);
    assert_eq!(o.code, 6, "--json is never interactive");
    h.answer(&["default"]);
    let o = h.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let out = &o.stdout;
    // `break` is the recorded one, `preview_break` the confirmed snapshot.
    let (recorded, preview) = out.split_once("preview_break:").expect(out);
    assert!(recorded.starts_with("break:"), "{out}");
    for line in ["offset  99", "reason  prev_mismatch", "seq     7"] {
        assert!(recorded.contains(line), "{out}");
    }
    assert!(preview.contains("missing_chain_start"), "{out}");
    assert!(out.contains("reanchored     true"), "{out}");
}

#[test]
fn reanchor_never_claims_a_break_it_could_not_read_back() {
    // The (fake) backend commits but its `reanchor` line cannot be read
    // back: `break` is null and `break_read_error` says why.
    let h = Harness::v2("reanchor-unread").interactive(&["default"]);
    h.mem().edit_audit(|a, _| {
        let pos = a.iter().position(|b| *b == b'"').unwrap();
        a[pos + 1] ^= 1;
    });
    let o = h.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let out = &o.stdout;
    assert!(
        out.lines()
            .any(|l| l.starts_with("break ") && l.trim_end().ends_with('-')),
        "{out}"
    );
    assert!(out.contains("break_read_error:"), "{out}");
    assert!(out.contains("preview_break:"), "{out}");
}

#[test]
fn reanchor_verifies_a_missing_audit_file_as_empty() {
    let h = Harness::v2("reanchor-missing");
    // One commit after the genesis line, so the anchor cannot be replayed
    // from nothing.
    let token = issue(&h);
    let mut i = h.interactive(&["media"]);
    let o = i.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    // The whole audit.jsonl is gone: the backend reports E_NOT_FOUND.
    i.mem().edit_audit(|a, exists| {
        a.clear();
        *exists = false;
    });
    i.mem()
        .set_audit_read_error(Some(NasError::not_found("audit.jsonl does not exist")));
    i.answer(&["default"]);
    let o = i.run(&["audit", "reanchor"]);
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stdout
            .lines()
            .any(|l| l.starts_with("reanchored") && l.ends_with("true")),
        "{}",
        o.stdout
    );
    assert!(i.transcript().contains("is broken"), "{}", i.transcript());
    assert_eq!(i.maint().calls(), ["reanchor_audit"]);
}

#[test]
fn reanchor_passes_other_audit_read_errors_through() {
    let h = Harness::v2("reanchor-read-error");
    h.mem()
        .set_audit_read_error(Some(NasError::backend("audit.jsonl: access denied")));
    let i = h.interactive(&["default"]);
    let o = i.run(&["audit", "reanchor"]);
    assert_ne!(o.code, 0, "{}", o.stdout);
    assert!(o.stderr.contains("E_BACKEND"), "{}", o.stderr);
    assert!(o.stderr.contains("access denied"), "{}", o.stderr);
    assert!(!i.transcript().contains("is broken"), "{}", i.transcript());
    assert!(i.maint().calls().is_empty());
}

#[test]
fn init_uses_the_v2_entry_point() {
    let h = Harness::v2("init");
    let o = h.run(&["init", "--seed", "empty"]);
    assert_eq!(o.code_str(), "E_ALREADY_EXISTS");
    assert_eq!(h.maint().calls(), ["init_v2"]);
    let calls = h.maint().calls.lock().unwrap().clone();
    assert_eq!(
        calls[0].1.request_id,
        o.json()["request_id"].as_str().unwrap()
    );
    h.maint().fail_next(WriteError::Committed {
        revision: 0,
        source: NasError::backend("key_create (injected)"),
    });
    let o = h.run(&["init", "--seed", "empty"]);
    assert_eq!(o.code_str(), "E_PARTIAL");
    assert!(
        o.json()["error"]["hint"]
            .as_str()
            .unwrap()
            .contains("nas key rotate")
    );
}

// ---------------------------------------------------------------------------
// help
// ---------------------------------------------------------------------------

/// The body of ADR-002 §1 (between the heading and the approval note).
fn adr_limits() -> Vec<String> {
    let adr = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/design/ADR-002-batch2.md"
    ))
    .expect("ADR-002");
    let start = adr.find("## 1.").expect("§1");
    let body = &adr[start..];
    let body = &body[body.find('\n').unwrap() + 1..];
    let end = body.find("使用者已核定").expect("end of §1");
    body[..end]
        .lines()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

/// ADR-002 §1 block exactly as written: from after the heading's blank line
/// to the end of the user-approval paragraph, LF line endings.
fn adr_limits_block() -> String {
    let adr = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/design/ADR-002-batch2.md"
    ))
    .expect("ADR-002")
    .replace("\r\n", "\n");
    let start = adr.find("## 1.").expect("§1");
    let body = &adr[start..];
    let body = &body[body.find("\n\n").unwrap() + 2..];
    let end = body.find("\n## 2.").expect("end of §1");
    body[..end].trim_end().to_owned()
}

/// ADR-003 §1 body exactly as written: from after the heading's blank line
/// to the end of the last bullet, LF line endings.
fn adr3_limits_block() -> String {
    let adr = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/design/ADR-003-batch3.md"
    ))
    .expect("ADR-003")
    .replace("\r\n", "\n");
    let start = adr.find("## 1.").expect("section 1");
    let body = &adr[start..];
    let body = &body[body.find("\n\n").unwrap() + 2..];
    let end = body.find("\n## 2.").expect("end of section 1");
    body[..end].trim_end().to_owned()
}

#[test]
fn limits_constant_is_the_adr_block_byte_for_byte() {
    let block = adr_limits_block();
    let block3 = adr3_limits_block();
    assert!(block.ends_with("明載。"), "{block}");
    assert!(block3.contains("`storage.*`") && block3.contains("Job 沒有背景行程"));
    let h = Harness::v2("limits-block");
    for topic in [&["help"][..], &["help", "agent"]] {
        let o = h.run(topic);
        let limits = o.json()["data"]["limits"].as_str().unwrap().to_owned();
        // The ADR-002 §1 block, a blank line, the ADR-003 §1 block.
        assert_eq!(
            limits.trim_end(),
            format!(
                "{block}

{block3}"
            ),
            "{topic:?}"
        );
    }
    for skill in ["nasone-basics", "nasone-shares", "nasone-users-permissions"] {
        let path = format!(
            "{}/../../skills/{skill}/SKILL.md",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
        assert!(text.contains(&block), "{skill} lacks the ADR §1 block");
    }
}

#[test]
fn limits_appear_verbatim_in_help() {
    let lines = adr_limits();
    assert_eq!(lines.len(), 6, "{lines:?}");
    let approval = "使用者已核定（2026-12-07）：在上述限制下於第二批公開 `share.delete`，並在 ADR、`nas help`、skill 明載。";
    let mut h = Harness::v2("help");
    h.tty = true;
    for topic in [&["help"][..], &["help", "agent"], &["help", "share.delete"]] {
        let o = h.run(topic);
        assert_eq!(o.code, 0);
        for l in &lines {
            assert!(o.stdout.contains(l.as_str()), "{topic:?} lacks {l}");
        }
        assert!(o.stdout.contains(approval), "{topic:?} lacks approval note");
        // ADR-003 §1: the two new limits are in every limits page too.
        for l in adr3_limits_block().lines().filter(|l| !l.is_empty()) {
            assert!(o.stdout.contains(l), "{topic:?} lacks {l}");
        }
    }
    h.tty = false;
    let o = h.run(&["help"]);
    let limits = o.json()["data"]["limits"].as_str().unwrap().to_owned();
    for l in &lines {
        assert!(limits.contains(l.as_str()));
    }
    assert!(limits.contains(approval));
    let adr3: Vec<String> = adr3_limits_block()
        .lines()
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    assert_eq!(adr3.len(), 3, "{adr3:?}");
    for l in &adr3 {
        assert!(limits.contains(l.as_str()), "{l}");
    }
    let o = h.run(&["help", "agent"]);
    assert_eq!(o.json()["data"]["view"], "agent");
    assert_eq!(
        o.json()["data"]["high_risk_capabilities"][0]["id"],
        "account.password.set"
    );
}

#[test]
fn help_describes_the_new_commands_and_flags() {
    let mut h = Harness::v2("help-cmds");
    h.tty = true;
    let o = h.run(&["help"]);
    assert!(!o.stdout.contains("first batch"), "{}", o.stdout);
    for cmd in [
        "approve",
        "migrate",
        "key rotate",
        "audit repair",
        "audit reanchor",
    ] {
        assert!(o.stdout.contains(cmd), "{cmd}");
    }
    let o = h.run(&["help", "share.delete"]);
    assert!(o.stdout.contains("--confirm-token <TOKEN>"), "{}", o.stdout);
    let o = h.run(&["help", "key", "rotate"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert!(o.stdout.contains("needs a terminal"), "{}", o.stdout);
    let o = h.run(&["help", "audit"]);
    assert!(o.stdout.contains("nas audit verify"), "{}", o.stdout);
    assert!(o.stdout.contains("nas audit repair"), "{}", o.stdout);
    assert!(o.stdout.contains("nas audit reanchor"), "{}", o.stdout);
    let o = h.run(&["share", "delete", "--help"]);
    assert!(o.stdout.contains("--confirm-token"), "{}", o.stdout);
    let o = h.run(&["approve", "--help"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("TOKEN"), "{}", o.stdout);
}
