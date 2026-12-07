//! X2-01a, ADR-002 section 10 gates H6-H10: what invalidates a plan token
//! (state, policy), concurrent redemption, and what is NOT an approval.
//! Real `nas`, `nas-mcp` and test-approver processes throughout.
//!
//! Every test here needs the v2 commit path (C2-02) and `share.delete`,
//! `share.update` in the real registry (C2-03); they are ignored until
//! then and fail at their first `Root::v2` / `issue` step today.

mod acc;

use acc::high::*;
use acc::{Root, mcp_finish, nas};
use serde_json::{Value, json};

const CAP: &str = "share.delete";

/// (label, args, extra env, stdin, expected reason)
type Attempt<'a> = (
    &'a str,
    Vec<&'a str>,
    Vec<(&'a str, &'a str)>,
    Option<&'a [u8]>,
    &'a str,
);

fn update(state: &std::path::Path, name: &str, description: &str) -> acc::Run {
    nas(
        state,
        &["share", "update", name, "--description", description],
    )
}

// ---------------------------------------------------------------------------
// H6: the fingerprint
// ---------------------------------------------------------------------------

#[test]
fn h6_changing_the_target_after_issue_is_state_changed() {
    let root = Root::current("h6a", &["media"]);
    let tok = ready_token(&root.state(), "media");
    let u = update(&root.state(), "media", "edited after the plan");
    assert_eq!(u.code, 0, "{}", u.env);

    let before = root.files();
    let r = redeem(&root.state(), "media", &tok);
    r.assert_refused("E_PLAN_STALE", "state_changed");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_STALE",
        "state_changed",
        &tok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));

    // A fresh plan over the new content works.
    let again = ready_token(&root.state(), "media");
    let ok = redeem(&root.state(), "media", &again);
    assert_eq!(ok.code, 0, "{}", ok.env);
}

#[test]
fn h6_unrelated_commits_do_not_invalidate_a_token() {
    let root = Root::current("h6b", &["media", "other"]);
    let tok = ready_token(&root.state(), "media");

    // Unrelated share created and updated, another plan approved and
    // consumed (an approval commit and a nonce consumption).
    let c = nas(
        &root.state(),
        &["share", "create", "fresh", "--volume", "volume1"],
    );
    assert_eq!(c.code, 0, "{}", c.env);
    assert_eq!(update(&root.state(), "other", "unrelated").code, 0);
    let other = ready_token(&root.state(), "other");
    let d = redeem(&root.state(), "other", &other);
    assert_eq!(d.code, 0, "{}", d.env);

    let ok = redeem(&root.state(), "media", &tok);
    assert_eq!(
        ok.code, 0,
        "an unrelated commit must not stale the token: {}",
        ok.env
    );
    assert_eq!(root.share_names(), ["fresh"].map(String::from).to_vec());
}

#[test]
fn h6_delete_and_recreate_with_the_same_content_rejects_the_old_token() {
    let root = Root::current("h6c", &["media"]);
    let old = ready_token(&root.state(), "media");
    let again = ready_token(&root.state(), "media");
    let d = redeem(&root.state(), "media", &again);
    assert_eq!(d.code, 0, "{}", d.env);
    let c = nas(
        &root.state(),
        &["share", "create", "media", "--volume", "volume1"],
    );
    assert_eq!(c.code, 0, "{}", c.env);

    // Same name, same content, new uid: the old (approved, unconsumed)
    // token no longer matches.
    let before = root.files();
    let r = redeem(&root.state(), "media", &old);
    r.assert_refused("E_PLAN_STALE", "state_changed");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_STALE",
        "state_changed",
        &old,
    );
    assert!(root.share_names().contains(&"media".to_owned()));
}

// The permission-dependency rows of H6 are core fixtures until C2-05;
// X2-01b reruns them with real permission changes.

// ---------------------------------------------------------------------------
// H7: policy is re-read under the lock by a long-lived process
// ---------------------------------------------------------------------------

#[test]
fn h7_a_long_lived_mcp_sees_max_risk_lowered_after_issue() {
    let root = Root::current("h7a", &["media"]);
    let mut p = mcp_destructive(&root);
    let tok = mcp_issue(&mut p, "media");
    approve_ok(&root.state(), &tok);

    root.config("[profiles.default]\nmax_risk = \"write\"\n");
    let before = root.files();
    let e = mcp_redeem(&mut p, "media", &tok);
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    assert_eq!(
        e["error"]["details"]["rule"],
        json!("profile.max_risk"),
        "{e}"
    );
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PERMISSION_DENIED",
        "profile.max_risk",
        &tok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));

    // Restoring the same policy makes the same token valid again: the
    // refusal consumed nothing and the token needs no re-issue.
    root.config(ADMIN);
    let ok = mcp_redeem(&mut p, "media", &tok);
    mcp_finish(p);
    assert_eq!(ok["ok"], json!(true), "{ok}");
}

#[test]
fn h7_changing_only_deny_is_policy_changed_when_the_capability_is_still_allowed() {
    let root = Root::current("h7b", &["media"]);
    let mut p = mcp_destructive(&root);
    let tok = mcp_issue(&mut p, "media");
    approve_ok(&root.state(), &tok);

    root.config(&format!("{ADMIN}deny = [\"user.delete\"]\n"));
    let before = root.files();
    let e = mcp_redeem(&mut p, "media", &tok);
    assert_refused(&e, "E_PLAN_STALE", "policy_changed");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_STALE",
        "policy_changed",
        &tok,
    );

    // A new plan under the new policy works.
    let again = mcp_issue(&mut p, "media");
    approve_ok(&root.state(), &again);
    let ok = mcp_redeem(&mut p, "media", &again);
    mcp_finish(p);
    assert_eq!(ok["ok"], json!(true), "{ok}");
}

// ---------------------------------------------------------------------------
// H8: concurrency
// ---------------------------------------------------------------------------

/// How many times a caller retries a child that answered the retryable
/// `E_BUSY` (the ~1 s lock wait ran out on a loaded machine).
const BUSY_ATTEMPTS: usize = 6;

/// Waits for `first`; while it is the retryable `E_BUSY` (exit 9, nothing
/// changed) runs `again`, at most `BUSY_ATTEMPTS` times in total. Any other
/// outcome is final and returned for the caller's assertions, so a retry can
/// only replace a "did nothing" answer, never a wrong result.
fn settle_busy(first: std::process::Child, again: impl Fn() -> acc::Run) -> acc::Run {
    let mut run = acc::nas_wait(first);
    for _ in 1..BUSY_ATTEMPTS {
        if !run.is_busy() {
            return run;
        }
        run = again();
    }
    assert!(
        !run.is_busy(),
        "still E_BUSY after {BUSY_ATTEMPTS} attempts: {}",
        run.env
    );
    run
}

#[test]
fn h8_two_processes_redeeming_one_approved_token_exactly_one_wins() {
    let root = Root::current("h8a", &["media", "keep"]);
    let tok = ready_token(&root.state(), "media");
    let audit0 = root.audit_lines().len();

    // Both queue on the real state.lock and are released together.
    let lock = root.hold_state_lock();
    let mut children = vec![
        redeem_spawn(&root.state(), "media", &tok),
        redeem_spawn(&root.state(), "media", &tok),
    ];
    lock.release_after_children_queue(&mut children, std::time::Duration::from_millis(400));
    // A child that timed out on the lock did nothing; run it again. The
    // audit and nonce checks below prove no attempt left a trace beyond the
    // one commit and the one `replayed` refusal.
    let mut runs: Vec<acc::Run> = children
        .into_iter()
        .map(|c| settle_busy(c, || redeem(&root.state(), "media", &tok)))
        .collect();
    runs.sort_by_key(|r| r.code);
    assert_eq!(runs[0].code, 0, "{}", runs[0].env);
    runs[1].assert_refused("E_PLAN_INVALID", "replayed");

    assert_eq!(root.share_names(), ["keep"]);
    let kinds = root.kinds();
    assert_eq!(&kinds[audit0..], ["commit", "refusal"], "{kinds:?}");
    let doc = root.state_doc();
    assert_eq!(
        doc["consumed_nonces"].as_array().map(Vec::len),
        Some(1),
        "{doc}"
    );
    assert_eq!(doc["approvals"].as_array().map(Vec::len), Some(0), "{doc}");
}

#[test]
fn h8_approve_and_execute_started_together_leave_no_middle_state() {
    let root = Root::current("h8b", &["media"]);
    let tok = issue(&root.state(), "media");
    let audit0 = root.audit_lines().len();

    let lock = root.hold_state_lock();
    let approver = approve_spawn(&root.state(), &tok);
    let redeemer = redeem_spawn(&root.state(), "media", &tok);
    // Only the redeemer is a `nas` child the helper can watch; the approver
    // is held by the same lock.
    let mut watch = vec![redeemer];
    lock.release_after_children_queue(&mut watch, std::time::Duration::from_millis(400));
    let redeemer = watch.pop().expect("redeemer");
    let mut a = approved_of(approver.wait_with_output().expect("approver"));
    let mut r = acc::nas_wait(redeemer);
    for _ in 1..BUSY_ATTEMPTS {
        let a_busy = a.code == 9 && a.env["error"]["code"] == json!("E_BUSY");
        if !a_busy && !r.is_busy() {
            break;
        }
        if a_busy {
            a = approve(&root.state(), &tok);
        }
        if r.is_busy() {
            r = redeem(&root.state(), "media", &tok);
        }
    }
    assert!(!r.is_busy(), "redeemer still E_BUSY: {}", r.env);
    assert_eq!(a.code, 0, "approver: {} {}", a.stdout, a.stderr);

    if r.code == 0 {
        // The approval won the lock first.
        assert_eq!(r.env["ok"], json!(true), "{}", r.env);
    } else {
        // The redeemer ran first: pending, nothing half done.
        r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
        assert!(root.share_names().contains(&"media".to_owned()));
        let again = redeem(&root.state(), "media", &tok);
        assert_eq!(again.code, 0, "{}", again.env);
    }
    assert!(root.share_names().is_empty());
    let kinds = root.kinds();
    let tail = &kinds[audit0..];
    assert_eq!(
        tail.iter().filter(|k| *k == "approval").count(),
        1,
        "{tail:?}"
    );
    assert_eq!(
        tail.iter().filter(|k| *k == "commit").count(),
        1,
        "{tail:?}"
    );
    let (ap, cm) = (
        tail.iter().position(|k| k == "approval"),
        tail.iter().position(|k| k == "commit"),
    );
    assert!(ap < cm, "the approval precedes the commit: {tail:?}");
    let doc = root.state_doc();
    assert_eq!(doc["approvals"].as_array().map(Vec::len), Some(0), "{doc}");
    assert_eq!(
        doc["consumed_nonces"].as_array().map(Vec::len),
        Some(1),
        "{doc}"
    );
}

// ---------------------------------------------------------------------------
// H9: a token without approval
// ---------------------------------------------------------------------------

#[test]
fn h9_a_returned_token_without_approval_is_pending_over_cli_and_mcp() {
    let root = Root::current("h9", &["media"]);
    let tok = issue(&root.state(), "media");

    let before = root.files();
    let r = redeem(&root.state(), "media", &tok);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(r.code, 6);
    assert_eq!(
        r.env["plan"],
        Value::Null,
        "no token comes back on an error"
    );
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_CONFIRMATION_REQUIRED",
        "approval_pending",
        &tok,
    );

    let mut p = mcp_destructive(&root);
    let mtok = mcp_issue(&mut p, "media");
    let before = root.files();
    let e = mcp_redeem(&mut p, "media", &mtok);
    mcp_finish(p);
    assert_refused(&e, "E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_CONFIRMATION_REQUIRED",
        "approval_pending",
        &mtok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));
}

#[test]
fn h9_no_token_at_all_is_token_missing() {
    let root = Root::current("h9m", &["media"]);
    let before = root.files();
    let r = nas(&root.state(), &["share", "delete", "media"]);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    assert_eq!(r.env["plan"], Value::Null);
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_CONFIRMATION_REQUIRED",
        "token_missing",
        "",
    );
    let before = root.files();
    let mut p = mcp_destructive(&root);
    let e = acc::mcp_call(&mut p, "nas_share_delete", json!({"name": "media"}));
    mcp_finish(p);
    assert_refused(&e, "E_CONFIRMATION_REQUIRED", "token_missing");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_CONFIRMATION_REQUIRED",
        "token_missing",
        "",
    );
}

// ---------------------------------------------------------------------------
// H10: not approvals
// ---------------------------------------------------------------------------

#[test]
fn h10_yes_nasone_yes_and_piped_answers_never_approve() {
    let root = Root::current("h10a", &["media"]);
    let state = root.state();
    let tok = issue(&state, "media");

    let attempts: Vec<Attempt> = vec![
        (
            "--yes",
            vec!["share", "delete", "media", "--confirm-token", &tok, "--yes"],
            vec![],
            None,
            "approval_pending",
        ),
        (
            "NASONE_YES",
            vec!["share", "delete", "media", "--confirm-token", &tok],
            vec![("NASONE_YES", "1")],
            None,
            "approval_pending",
        ),
        (
            "--yes, no token",
            vec!["share", "delete", "media", "--yes"],
            vec![],
            None,
            "token_missing",
        ),
        (
            "NASONE_YES, no token",
            vec!["share", "delete", "media"],
            vec![("NASONE_YES", "1")],
            None,
            "token_missing",
        ),
        (
            "piped answer",
            vec!["share", "delete", "media"],
            vec![],
            Some(&b"media\n"[..]),
            "token_missing",
        ),
        (
            "piped answer + token",
            vec!["share", "delete", "media", "--confirm-token", &tok],
            vec![],
            Some(&b"media\ny\nyes\n"[..]),
            "approval_pending",
        ),
    ];
    for (what, args, env, stdin, reason) in attempts {
        let before = root.files();
        let r = nas_io(&state, &args, &env, stdin);
        assert_eq!(r.code, 6, "{what}: {}", r.env);
        r.assert_refused("E_CONFIRMATION_REQUIRED", reason);
        let after = root.files();
        assert_eq!(after.state, before.state, "{what}: state.json");
        assert_eq!(
            json_lines(&after.appended_since(&before))
                .iter()
                .map(|l| l["kind"].clone())
                .collect::<Vec<_>>(),
            [json!("refusal")],
            "{what}"
        );
    }
    assert!(root.share_names().contains(&"media".to_owned()));
    // Approval by a human still works afterwards.
    approve_ok(&state, &tok);
    assert_eq!(redeem(&state, "media", &tok).code, 0);
}

#[test]
fn h10_approval_and_actor_in_the_input_are_validation_errors() {
    let root = Root::current("h10b", &["media"]);
    let state = root.state();
    let before = root.snapshot();
    for field in ["approval", "actor"] {
        for value in [json!("ledger"), json!({"source": "terminal", "by": "me"})] {
            let input = json!({"name": "media", field: value}).to_string();
            for extra in [&[][..], &["--dry-run"][..]] {
                let mut args = vec!["share", "delete", "--input", &input];
                args.extend_from_slice(extra);
                let r = nas(&state, &args);
                assert_eq!(r.err_code(), "E_VALIDATION", "{field} {extra:?}: {}", r.env);
                assert_eq!(r.code, 2);
            }
        }
    }
    let mut p = mcp_destructive(&root);
    for field in ["approval", "actor"] {
        for dry in [json!(true), json!(false)] {
            let e = acc::mcp_call(
                &mut p,
                "nas_share_delete",
                json!({"name": "media", field: {"source": "terminal", "by": "me"}, "dry_run": dry}),
            );
            assert_eq!(e["error"]["code"], json!("E_VALIDATION"), "{field}: {e}");
        }
    }
    // The token flow with `confirm_token` carrying an answer in `approval`.
    let tok = issue(&state, "media");
    let e = acc::mcp_call(
        &mut p,
        "nas_share_delete",
        json!({"name": "media", "confirm_token": tok, "approval": "ledger"}),
    );
    mcp_finish(p);
    assert_eq!(e["error"]["code"], json!("E_VALIDATION"), "{e}");
    // Validation errors write nothing (not even a refusal line); the only
    // change under the root is none at all.
    assert!(root.snapshot() == before, "validation errors changed bytes");
    assert!(root.share_names().contains(&"media".to_owned()));
}
