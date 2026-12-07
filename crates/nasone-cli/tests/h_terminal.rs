//! X2-01a, ADR-002 section 10 gate H11 (the controlled terminal) and the
//! cross-process part of H13 (`nas key rotate`, key missing / unprotected).
//! The REAL `nas` runs under a Windows pseudo console (ConPTY) with the std
//! handle layouts of docs/design/L2-02-terminal-confirmation.md; a stream
//! that is a pipe is "redirected", a NULL one is the console.
//!
//! The manual steps that a pseudo console cannot prove (a real console
//! window, Ctrl+C) are listed in that document; the other side reproduces
//! them. H13's NTFS/ACL evidence is Codex's and is not duplicated here.
#![cfg(windows)]

mod acc;

use acc::high::*;
use acc::pty::{self, STDERR_PIPE, STDIN_PIPE, STDOUT_PIPE, run_nas};
use acc::{Root, nas};
use serde_json::json;

const CAP: &str = "share.delete";

fn media() -> Root {
    Root::v2("h11", &["media", "keep"])
}

fn last_line(root: &Root) -> serde_json::Value {
    root.audit_lines().pop().expect("an audit line")
}

// ---------------------------------------------------------------------------
// H11
// ---------------------------------------------------------------------------

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h11_the_right_name_at_the_console_runs_the_delete() {
    let root = media();
    let rev0 = root.revision();
    let c = run_nas(
        &root.state(),
        &["share", "delete", "media"],
        STDIN_PIPE,
        b"",
        Some("media"),
        &[],
    );
    assert!(c.prompted(), "no prompt on the console: {:?}", c.screen);
    assert!(c.screen.contains("Type the name `media`"), "{:?}", c.screen);
    assert_eq!(c.code, Some(0), "{:?}", c.screen);
    assert_eq!(root.share_names(), ["keep"]);
    assert_eq!(root.revision(), rev0 + 1);
    let l = last_line(&root);
    assert_eq!(
        (l["kind"].as_str(), l["capability"].as_str()),
        (Some("commit"), Some(CAP)),
        "{l}"
    );
    assert_eq!(l["approval"]["source"], json!("terminal"), "{l}");
}

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h11_a_wrong_name_or_a_name_only_on_stdin_refuses() {
    for (tag, stdin, answer) in [
        ("wrong", &b""[..], "medi"),
        ("stdin", b"media\nmedia\n", "no"),
    ] {
        let root = media();
        let before = root.files();
        let c = run_nas(
            &root.state(),
            &["share", "delete", "media"],
            STDIN_PIPE,
            stdin,
            Some(answer),
            &[],
        );
        assert!(c.prompted(), "{tag}: {:?}", c.screen);
        assert_eq!(c.code, Some(6), "{tag}: {:?}", c.screen);
        assert!(
            root.share_names().contains(&"media".to_owned()),
            "{tag}: the share survives"
        );
        let after = root.files();
        assert_eq!(
            after.state, before.state,
            "{tag}: a refused prompt commits nothing"
        );
        let added = json_lines(&after.appended_since(&before));
        assert_eq!(added.len(), 1, "{tag}: {added:?}");
        assert_eq!(added[0]["kind"], json!("refusal"), "{tag}");
    }
}

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h11_a_redirected_stream_or_json_mode_never_prompts() {
    // (label, args, layout, expected reason)
    let cases: Vec<(&str, Vec<&str>, pty::Layout)> = vec![
        (
            "stdout redirected",
            vec!["share", "delete", "media"],
            STDOUT_PIPE,
        ),
        (
            "stderr redirected",
            vec!["share", "delete", "media"],
            STDERR_PIPE,
        ),
        (
            "--json",
            vec!["--json", "share", "delete", "media"],
            STDIN_PIPE,
        ),
    ];
    for (what, args, layout) in cases {
        let root = media();
        let c = run_nas(&root.state(), &args, layout, b"media\n", None, &[]);
        assert!(!c.prompted(), "{what}: prompted: {:?}", c.screen);
        assert_eq!(c.code, Some(6), "{what}: {:?} {:?}", c.screen, c.stderr);
        let all = format!("{}{}{}", c.screen, c.stdout, c.stderr);
        assert!(all.contains("token_missing"), "{what}: {all}");
        assert!(root.share_names().contains(&"media".to_owned()), "{what}");
    }
}

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h11_no_console_at_all_is_no_controlled_terminal() {
    let root = media();
    let out = pty::run_detached(&root.state(), &["share", "delete", "media"]);
    let r = run_of(out);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    assert!(root.share_names().contains(&"media".to_owned()));
    // The terminal-only commands say why.
    let tok = issue(&root.state(), "media");
    let r = run_of(pty::run_detached(&root.state(), &["approve", &tok]));
    r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(
        r.env["error"]["details"]["terminal"],
        json!("no_controlled_terminal"),
        "{}",
        r.env
    );
}

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h11_nas_approve_at_the_console_writes_the_ledger_and_json_or_redirect_refuses() {
    let root = media();
    let state = root.state();
    let tok = issue(&state, "media");

    // `--json approve` and a redirected stderr: no prompt.
    let c = run_nas(
        &state,
        &["--json", "approve", &tok],
        STDIN_PIPE,
        b"",
        None,
        &[],
    );
    assert!(!c.prompted() && c.code == Some(6), "{:?}", c.screen);
    let c = run_nas(&state, &["approve", &tok], STDERR_PIPE, b"", None, &[]);
    assert!(
        !c.prompted() && c.code == Some(6),
        "{:?} {:?}",
        c.screen,
        c.stderr
    );
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(0)
    );

    // At the console, with the name: one ledger record and an `approval` line.
    let c = run_nas(
        &state,
        &["approve", &tok],
        STDIN_PIPE,
        b"",
        Some("media"),
        &[],
    );
    assert_eq!(c.code, Some(0), "{:?}", c.screen);
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(last_line(&root)["kind"], json!("approval"));
    // A third process redeems without any terminal.
    let r = redeem(&state, "media", &tok);
    assert_eq!(r.code, 0, "{}", r.env);
}

/// H11 row: `--password-stdin` with the console prompt (the secret comes
/// from stdin, the confirmation from the console).
#[test]
#[ignore = "needs C2-04 wiring (user.create, user.password.set in the real registry)"]
fn h11_password_stdin_and_console_confirmation_combine() {
    const MARKER: &str = "MARKER-pw-8d21";
    let root = media();
    let state = root.state();
    assert_eq!(nas(&state, &["user", "create", "bob"]).code, 0);
    let c = run_nas(
        &state,
        &["user", "password", "set", "bob", "--password-stdin"],
        STDIN_PIPE,
        format!("{MARKER}\n").as_bytes(),
        Some("bob"),
        &[],
    );
    assert!(c.prompted(), "{:?}", c.screen);
    assert_eq!(c.code, Some(0), "{:?}", c.screen);
    assert!(!c.screen.contains(MARKER), "the secret is never echoed");
    let f = root.files();
    assert!(!String::from_utf8_lossy(&f.state).contains(MARKER));
    assert!(!String::from_utf8_lossy(f.audit_bytes()).contains(MARKER));
}

// ---------------------------------------------------------------------------
// H13: key rotation and recovery (cross-process part)
// ---------------------------------------------------------------------------

/// `nas key rotate` runs today on a migrated v2 profile. Old tokens are
/// minted with the old key so that no `share.delete` is needed.
#[test]
fn h13_key_rotate_replaces_the_key_and_old_tokens_stop_verifying() {
    let root = Root::new("h13r");
    root.init();
    if root.schema() == 1 {
        assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
    }
    let old = root.key();
    let old_bytes = std::fs::read(root.key_path()).expect("key");
    let old_tok = forged(&old, CAP, "media");

    // Without a console: refused, nothing changes.
    let snap = root.snapshot();
    let r = nas(&root.state(), &["key", "rotate"]);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_untouched(&root, &snap, "a refused rotation");

    // Wrong name: refused. Right name: rotated.
    let c = run_nas(
        &root.state(),
        &["key", "rotate"],
        STDIN_PIPE,
        b"",
        Some("nope"),
        &[],
    );
    assert!(c.prompted() && c.code == Some(6), "{:?}", c.screen);
    assert_untouched(&root, &snap, "a rotation with the wrong name");
    let c = run_nas(
        &root.state(),
        &["key", "rotate"],
        STDIN_PIPE,
        b"",
        Some("default"),
        &[],
    );
    assert_eq!(c.code, Some(0), "{:?}", c.screen);

    let new = root.key();
    assert_eq!(new.generation(), old.generation() + 1);
    assert_ne!(std::fs::read(root.key_path()).expect("key"), old_bytes);
    assert_eq!(root.state_doc()["key_generation"], json!(new.generation()));
    assert!(
        !root.profile_dir().join("token.key.next").exists(),
        "no leftover .next"
    );
    assert_eq!(last_line(&root)["kind"], json!("rekey"));
    let v = nas(&root.state(), &["audit", "verify"]);
    assert_eq!(v.code, 0, "{}", v.env);

    // A token of the old generation is a bad signature now.
    let a = approve(&root.state(), &old_tok);
    let text = format!("{}{}", a.stdout, a.stderr);
    assert_eq!(a.code, 6, "{text}");
    assert!(text.contains("reason  signature"), "{text}");
    // A token of the new generation passes the signature (it then stops at
    // the capability, which is not what is being tested here).
    let fresh = forged(&new, CAP, "media");
    let a = approve(&root.state(), &fresh);
    let text = format!("{}{}", a.stdout, a.stderr);
    assert!(!text.contains("reason  signature"), "{text}");
}

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h13_rotate_invalidates_pending_tokens_and_approvals() {
    let root = media();
    let state = root.state();
    let approved = ready_token(&state, "media");
    let pending = issue(&state, "keep");
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(1)
    );

    let c = run_nas(
        &state,
        &["key", "rotate"],
        STDIN_PIPE,
        b"",
        Some("default"),
        &[],
    );
    assert_eq!(c.code, Some(0), "{:?}", c.screen);
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(0)
    );

    for (name, tok) in [("media", &approved), ("keep", &pending)] {
        let r = redeem(&state, name, tok);
        r.assert_refused("E_PLAN_INVALID", "signature");
    }
    // New plans work with the new key.
    let t = ready_token(&state, "media");
    assert_eq!(redeem(&state, "media", &t).code, 0);
}

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h13_a_missing_key_closes_high_risk_only_and_rotate_recovers() {
    let root = media();
    let state = root.state();
    std::fs::remove_file(root.key_path()).expect("remove the key");

    let before = root.snapshot();
    let r = delete_dry_run(&state, "media");
    r.assert_refused("E_PRECONDITION", "key_missing");
    assert_untouched(&root, &before, "a dry-run without a key");
    // Write-level work is not affected; neither is a re-run of migrate's
    // recovery hint (`migrate` never creates the key).
    assert_eq!(
        nas(&state, &["share", "create", "fresh", "--volume", "volume1"]).code,
        0
    );
    let m = nas(&state, &["migrate"]);
    assert!(
        !root.key_path().exists(),
        "migrate must not create a key: {}",
        m.env
    );

    let c = run_nas(
        &state,
        &["key", "rotate"],
        STDIN_PIPE,
        b"",
        Some("default"),
        &[],
    );
    assert_eq!(c.code, Some(0), "{:?}", c.screen);
    let t = ready_token(&state, "media");
    assert_eq!(redeem(&state, "media", &t).code, 0);
}

#[test]
#[ignore = "needs C2-02 + C2-03"]
fn h13_a_key_readable_by_other_principals_is_key_unprotected() {
    let root = media();
    let state = root.state();
    // Grant the local Users group read access to the key file.
    let ok = std::process::Command::new("icacls")
        .arg(root.key_path())
        .args(["/grant", "*S-1-5-32-545:(R)"])
        .output()
        .expect("icacls");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stdout)
    );

    let r = delete_dry_run(&state, "media");
    r.assert_refused("E_PRECONDITION", "key_unprotected");
    // Write level and below are unaffected.
    assert_eq!(
        nas(&state, &["share", "create", "fresh", "--volume", "volume1"]).code,
        0
    );
}
