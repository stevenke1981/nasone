//! X2-01a, ADR-002 section 10 gates H1-H5 and H12: plan tokens across real
//! processes (`nas`, `nas-mcp`, and the test approver of
//! `cargo xtask approve-for-test`). Every test has its own temp root; the
//! steps of one scenario share one profile that is never rebuilt.
//!
//! Dependencies not on `claude/dev` yet. Tests marked
//! `#[ignore = "needs C2-02 + C2-03"]` fail today at the FIRST step that
//! touches them: either `nas share create` on a v2 profile answers
//! `E_STATE_VERSION` (C2-02: v2 commit path) or `nas share delete` is an
//! unknown subcommand (C2-03: `share.delete` in the real registry). The
//! assertions after that step are the gate and are not weakened.

mod acc;

use acc::high::*;
use acc::{Root, mcp_call, mcp_finish, nas, nas_wait};
use serde_json::{Value, json};

const CAP: &str = "share.delete";

// ---------------------------------------------------------------------------
// H1
// ---------------------------------------------------------------------------

#[test]
fn h1_dry_run_approve_redeem_and_mcp_lists() {
    let root = Root::v2("h1", &["media", "keep"]);
    let rev0 = root.revision();
    let audit0 = root.audit_lines().len();

    // Process A: non-TTY dry-run issues the plan and writes nothing.
    let snap = root.snapshot();
    let a = delete_dry_run(&root.state(), "media");
    assert_eq!(a.code, 0, "{}", a.env);
    assert_eq!(a.env["dry_run"], json!(true));
    let conf = &a.env["plan"]["confirmation"];
    let tok = a.token();
    assert!(tok.starts_with("nt1."), "{tok}");
    assert!(conf["expires_at"].is_string(), "{conf}");
    let cmd = conf["approve_command"].as_str().expect("approve_command");
    assert!(cmd.contains(&tok) && cmd.contains("approve"), "{cmd}");
    assert_eq!(a.env["plan"]["data_loss"], json!("certain"), "{}", a.env);
    assert_untouched(&root, &snap, "a high-risk dry-run");

    // Process B: the human, through the test approver.
    let b = approve(&root.state(), &tok);
    assert_eq!(b.code, 0, "{} {}", b.stdout, b.stderr);
    assert_eq!(root.revision(), rev0 + 1, "the approval is one commit");

    // Process C: same caller, redeems.
    let c = redeem(&root.state(), "media", &tok);
    assert_eq!(c.code, 0, "{}", c.env);
    assert_eq!(c.env["ok"], json!(true));
    assert_eq!(root.revision(), rev0 + 2, "approval + commit");

    // Process D: MCP lists.
    let mut p = root.mcp(&[]);
    let l = mcp_call(&mut p, "nas_share_list", json!({}));
    mcp_finish(p);
    let names = acc::shares_of(&l);
    assert!(!names.iter().any(|n| n == "media"), "{names:?}");
    assert!(names.iter().any(|n| n == "keep"), "{names:?}");

    // Audit: approval, then commit, with the approval source recorded.
    let lines = root.audit_lines();
    assert_eq!(lines.len(), audit0 + 2, "{lines:?}");
    let kinds = root.kinds();
    assert_eq!(&kinds[audit0..], ["approval", "commit"], "{kinds:?}");
    let commit = &lines[audit0 + 1];
    assert_eq!(commit["capability"], json!(CAP));
    assert_eq!(commit["approval"]["source"], json!("ledger"), "{commit}");
    assert!(commit["approval"]["by"].is_string(), "{commit}");
    let audit = root.files();
    assert!(
        !String::from_utf8_lossy(audit.audit_bytes()).contains(&tok),
        "the audit carries no token"
    );
}

#[test]
fn h1_two_approvers_started_together_write_one_approval() {
    let root = Root::v2("h1b", &["media"]);
    let rev0 = root.revision();
    let audit0 = root.audit_lines().len();
    let tok = issue(&root.state(), "media");

    let first = approve_spawn(&root.state(), &tok);
    let second = approve_spawn(&root.state(), &tok);
    let (x, y) = (
        approved_of(first.wait_with_output().expect("approver 1")),
        approved_of(second.wait_with_output().expect("approver 2")),
    );
    // The later one gets the existing result (ADR 4.5(b)).
    assert_eq!(
        (x.code, y.code),
        (0, 0),
        "{} {} / {} {}",
        x.stdout,
        x.stderr,
        y.stdout,
        y.stderr
    );
    assert_eq!(root.revision(), rev0 + 1, "one approval commit only");
    assert_eq!(
        root.state_doc()["approvals"].as_array().map(Vec::len),
        Some(1)
    );
    let kinds = root.kinds();
    assert_eq!(&kinds[audit0..], ["approval"], "{kinds:?}");

    let c = redeem(&root.state(), "media", &tok);
    assert_eq!(c.code, 0, "{}", c.env);
    assert_eq!(root.revision(), rev0 + 2);
}

// ---------------------------------------------------------------------------
// H2
// ---------------------------------------------------------------------------

#[test]
fn h2_a_redeemed_token_is_replayed_and_only_one_refusal_line_is_added() {
    let root = Root::v2("h2", &["media", "keep"]);
    let tok = ready_token(&root.state(), "media");
    let c = redeem(&root.state(), "media", &tok);
    assert_eq!(c.code, 0, "{}", c.env);

    // The target is gone, yet the verdict is `replayed` (step 5 precedes
    // re-planning).
    let before = root.files();
    let r = redeem(&root.state(), "media", &tok);
    r.assert_refused("E_PLAN_INVALID", "replayed");
    assert_eq!(r.code, 6, "{}", r.env);
    assert_eq!(r.env["plan"], Value::Null, "no token on an error");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_INVALID",
        "replayed",
        &tok,
    );
}

// ---------------------------------------------------------------------------
// H3
// ---------------------------------------------------------------------------

const TTL5: &str = "[profiles.default]\nmax_risk = \"admin\"\ntoken_ttl_secs = 5\n";

// ADR-002 section 4.4 checks expiry before approval, so an issued but never
// approved token already yields `expired` once its lifetime is over. The H3
// cases therefore skip the approver process (the step that used to run past
// the 5 s TTL on a loaded machine and answer E_PLAN_STALE before the case's
// own assertions).

#[test]
fn h3_an_expired_token_is_stale() {
    let root = Root::v2("h3", &["media"]);
    root.config(TTL5);
    let tok = issue(&root.state(), "media");
    let exp = payload_of(&tok)["exp"].as_u64().expect("exp");
    assert!(
        exp - payload_of(&tok)["iat"].as_u64().expect("iat") == 5,
        "ttl 5"
    );
    sleep_until_unix_ms(u128::from(exp) * 1000 + 300);

    let before = root.files();
    let r = redeem(&root.state(), "media", &tok);
    r.assert_refused("E_PLAN_STALE", "expired");
    assert_eq!(r.code, 6, "{}", r.env);
    assert_one_refusal(&before, &root.files(), CAP, "E_PLAN_STALE", "expired", &tok);
    assert!(root.share_names().contains(&"media".to_owned()));
}

#[test]
fn h3_a_token_that_expires_while_queued_for_the_lock_is_stale() {
    use std::time::{Duration, Instant};
    let root = Root::v2("h3q", &["media"]);
    root.config(TTL5);
    // The scenario only means something if the redeemer is already queued on
    // the lock before the token expires. On a starved machine it may not get
    // there in time; that is not a product failure, so such an attempt is
    // discarded and retried with a fresh token rather than asserted on.
    let mut why_not = Vec::new();
    for attempt in 1..=6 {
        let started = Instant::now();
        let tok = issue(&root.state(), "media");
        let issue_took = started.elapsed();
        let exp_ms = u128::from(payload_of(&tok)["exp"].as_u64().expect("exp")) * 1000;
        // A process start-up costs about what the issue process just did.
        if issue_took > Duration::from_millis(400) || now_unix_ms() + 1500 >= exp_ms {
            why_not.push(format!(
                "attempt {attempt}: too slow (issue took {issue_took:?}, {} ms left)",
                exp_ms.saturating_sub(now_unix_ms())
            ));
            continue;
        }
        // Queue the redeemer ~600 ms before expiry behind the test's own
        // state.lock (its lock wait is 1 s, so the lock is held <= 850 ms).
        sleep_until_unix_ms(exp_ms - 600);
        let lock = root.hold_state_lock();
        let mut child = redeem_spawn(&root.state(), "media", &tok);
        // Observable signal: while the lock is held the redeemer cannot have
        // finished. It must still be alive just before expiry, i.e. it is
        // blocked on the lock and the verdict is only drawn after expiry.
        sleep_until_unix_ms(exp_ms - 50);
        let alive = child.try_wait().expect("try_wait").is_none();
        if !alive || now_unix_ms() >= exp_ms {
            drop(lock);
            let r = nas_wait(child);
            why_not.push(format!(
                "attempt {attempt}: redeemer not queued before expiry (alive: {alive}): {}",
                r.env
            ));
            continue;
        }
        sleep_until_unix_ms(exp_ms + 200);
        drop(lock);
        let r = nas_wait(child);
        r.assert_refused("E_PLAN_STALE", "expired");
        assert!(root.share_names().contains(&"media".to_owned()));
        return;
    }
    panic!("could not queue the redeemer before expiry in 6 attempts: {why_not:#?}");
}

// ---------------------------------------------------------------------------
// H4
// ---------------------------------------------------------------------------

/// Canonical-input vectors (ADR 4.3), checked against the real profile key.
/// Runs today: it needs only a migrated v2 profile (which has `token.key`).
#[test]
fn h4_fixed_vectors_equivalent_inputs_equal_others_different() {
    use nasone_core::{canon, token};
    let root = Root::new("h4v");
    root.init();
    if root.schema() == 1 {
        assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
    }
    let key = root.key();
    let mac = |v: Value| token::input_mac(&key, &v).expect("input mac");

    // Fixed canonical outputs.
    for (input, canonical) in [
        (
            json!({"b": 1, "a": [true, null], "c": {"z": null}}),
            r#"{"a":[true,null],"b":1,"c":{}}"#,
        ),
        (
            json!({"name": "media", "note": null}),
            r#"{"name":"media"}"#,
        ),
        (
            json!({"s": "a\"b\\c\n\u{1}é"}),
            "{\"s\":\"a\\\"b\\\\c\\n\\u0001é\"}",
        ),
        (
            json!({"n": -9_007_199_254_740_991_i64}),
            r#"{"n":-9007199254740991}"#,
        ),
        (json!({}), "{}"),
    ] {
        assert_eq!(
            canon::to_canonical_string(&input).expect("canon"),
            canonical
        );
    }

    // Equivalent: key order, absent vs null, escapes written differently.
    let a: Value = serde_json::from_str(r#"{"name":"media","x":{"p":1,"q":2}}"#).unwrap();
    let b: Value =
        serde_json::from_str(r#"{ "x": {"q":2, "p":1}, "name":"media", "gone":null }"#).unwrap();
    let c: Value =
        serde_json::from_str("{\"name\":\"\\u006dedia\",\"x\":{\"p\":1,\"q\":2}}").unwrap();
    assert_eq!(mac(a.clone()), mac(b));
    assert_eq!(mac(a.clone()), mac(c));

    // Not equivalent: different bytes in the canonical form.
    let others = [
        json!({"name": "Media", "x": {"p": 1, "q": 2}}),
        json!({"name": "media", "x": {"p": 1, "q": 3}}),
        json!({"name": "media", "x": {"p": "1", "q": 2}}),
        json!({"name": "media", "x": [1, 2]}),
        json!({"name": "media", "x": [2, 1]}),
        json!({"name": "media", "x": {"p": 1, "q": 2}, "y": [null]}),
    ];
    for o in others {
        assert_ne!(mac(a.clone()), mac(o.clone()), "{o}");
    }
    assert_ne!(
        mac(json!({"x": [null]})),
        mac(json!({"x": []})),
        "null in arrays is kept"
    );

    // Non-integer numbers cannot be canonicalized.
    for bad in [
        "{\"n\":1.5}",
        "{\"n\":1.0}",
        "{\"n\":1e3}",
        "{\"n\":9007199254740992}",
    ] {
        let v: Value = serde_json::from_str(bad).unwrap();
        assert!(token::input_mac(&key, &v).is_err(), "{bad}");
    }
    // The MAC is keyed: another key gives another value.
    let other = other_key(&key);
    assert_ne!(
        token::input_mac(&key, &a).unwrap(),
        token::input_mac(&other, &a).unwrap()
    );
}

#[test]
fn h4_equivalent_invocations_give_equal_input_mac_and_fingerprint_across_entries() {
    let root = Root::v2("h4e", &["media", "other"]);
    let file = root.state().join("input.json");
    std::fs::write(&file, "{\n  \"name\" : \"media\"\n}\n").expect("input file");
    let state = root.state();
    let file_arg = format!("@{}", file.display());

    let runs: Vec<(&str, Value)> = vec![
        ("positional", delete_dry_run(&state, "media").env),
        (
            "--input json",
            nas(
                &state,
                &[
                    "share",
                    "delete",
                    "--input",
                    r#"{"name":"media"}"#,
                    "--dry-run",
                ],
            )
            .env,
        ),
        (
            "--input spaced",
            nas(
                &state,
                &[
                    "share",
                    "delete",
                    "--input",
                    r#"{ "name" : "media" }"#,
                    "--dry-run",
                ],
            )
            .env,
        ),
        (
            "--input @file",
            nas(
                &state,
                &["share", "delete", "--input", &file_arg, "--dry-run"],
            )
            .env,
        ),
    ];
    let mut p = mcp_destructive(&root);
    let via_mcp = mcp_dry_run(&mut p, "media");
    mcp_finish(p);

    let first = payload_of(&token_of(&runs[0].1));
    for (what, env) in runs.iter().map(|(w, e)| (*w, e)).chain([("mcp", &via_mcp)]) {
        assert_eq!(env["ok"], json!(true), "{what}: {env}");
        let pl = payload_of(&token_of(env));
        assert_eq!(pl["input_mac"], first["input_mac"], "{what}");
        assert_eq!(pl["fp"], first["fp"], "{what}");
        assert_eq!(pl["cap"], json!(CAP), "{what}");
        assert_eq!(
            pl["caller"]["os_user"], first["caller"]["os_user"],
            "{what}"
        );
    }
    assert_eq!(
        payload_of(&token_of(&via_mcp))["caller"]["via"],
        json!("mcp")
    );
    assert_eq!(first["caller"]["via"], json!("cli"));

    // A different parameter is a different input (and a different target).
    let o = payload_of(&issue(&state, "other"));
    assert_ne!(o["input_mac"], first["input_mac"]);
    assert_ne!(o["fp"], first["fp"]);
}

#[test]
fn h4_a_changed_parameter_is_input() {
    let root = Root::v2("h4i", &["media", "other"]);
    let tok = ready_token(&root.state(), "media");
    let before = root.files();
    let r = redeem(&root.state(), "other", &tok);
    r.assert_refused("E_PLAN_INVALID", "input");
    assert_one_refusal(&before, &root.files(), CAP, "E_PLAN_INVALID", "input", &tok);
    // The right redemption still works: the refused attempt consumed nothing.
    let ok = redeem(&root.state(), "media", &tok);
    assert_eq!(ok.code, 0, "{}", ok.env);
}

// ---------------------------------------------------------------------------
// H5
// ---------------------------------------------------------------------------

#[test]
fn h5_cli_token_is_refused_by_mcp_and_mcp_token_by_cli_as_caller() {
    let root = Root::v2("h5e", &["media"]);
    let cli_tok = ready_token(&root.state(), "media");
    let mut p = mcp_destructive(&root);
    let mcp_tok = mcp_issue(&mut p, "media");
    approve_ok(&root.state(), &mcp_tok);

    let before = root.files();
    let e = mcp_redeem(&mut p, "media", &cli_tok);
    assert_refused(&e, "E_PLAN_INVALID", "caller");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_INVALID",
        "caller",
        &cli_tok,
    );

    let before = root.files();
    let r = redeem(&root.state(), "media", &mcp_tok);
    r.assert_refused("E_PLAN_INVALID", "caller");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_INVALID",
        "caller",
        &mcp_tok,
    );

    // Each token still works at its own entry.
    let ok = mcp_redeem(&mut p, "media", &mcp_tok);
    mcp_finish(p);
    assert_eq!(ok["ok"], json!(true), "{ok}");
    assert!(!root.share_names().contains(&"media".to_owned()));
}

#[test]
fn h5_another_profile_has_another_key_so_the_signature_fails() {
    let root = Root::v2("h5p", &["media"]);
    root.config(&format!("{ADMIN}[profiles.other]\nmax_risk = \"admin\"\n"));
    let state = root.state();
    let init = nas(
        &state,
        &["--profile", "other", "init", "--seed", "home-4bay"],
    );
    assert_eq!(init.code, 0, "{}", init.env);
    let m = nas(&state, &["--profile", "other", "migrate"]);
    assert_eq!(m.code, 0, "{}", m.env);
    let c = nas(
        &state,
        &[
            "--profile",
            "other",
            "share",
            "create",
            "media",
            "--volume",
            "volume1",
        ],
    );
    assert_eq!(c.code, 0, "{}", c.env);
    assert_ne!(
        std::fs::read(root.key_path()).expect("default key"),
        std::fs::read(state.join("profiles").join("other").join("token.key")).expect("other key"),
        "each profile has its own key"
    );

    let tok = ready_token(&state, "media");
    let r = nas(
        &state,
        &[
            "--profile",
            "other",
            "share",
            "delete",
            "media",
            "--confirm-token",
            &tok,
        ],
    );
    r.assert_refused("E_PLAN_INVALID", "signature");
    assert!(root.share_names().contains(&"media".to_owned()));
}

#[test]
#[ignore = "needs C2-04 public registration (user.delete); M2-2"]
fn h5_a_token_is_bound_to_its_capability() {
    let root = Root::v2("h5c", &["media"]);
    let tok = ready_token(&root.state(), "media");
    // A user of the same name; the capability check precedes any lookup.
    let before = root.files();
    let r = nas(
        &root.state(),
        &["user", "delete", "media", "--confirm-token", &tok],
    );
    r.assert_refused("E_PLAN_INVALID", "capability");
    assert_one_refusal(
        &before,
        &root.files(),
        "user.delete",
        "E_PLAN_INVALID",
        "capability",
        &tok,
    );
    assert!(root.share_names().contains(&"media".to_owned()));
}

// ---------------------------------------------------------------------------
// H12
// ---------------------------------------------------------------------------

/// Tampering through the human step. The test approver is a real process
/// that verifies the token with the profile key; this part needs only a
/// migrated v2 profile (it runs today).
#[test]
fn h12_the_approver_refuses_damaged_tokens_and_writes_nothing() {
    let root = Root::new("h12a");
    root.init();
    if root.schema() == 1 {
        assert_eq!(nas(&root.state(), &["migrate"]).code, 0);
    }
    let key = root.key();
    let genuine = forged(&key, CAP, "media");
    let snap = root.snapshot();
    let refused = |tok: &str, reason: &str, what: &str| {
        let a = approve(&root.state(), tok);
        let text = format!("{}{}", a.stdout, a.stderr);
        assert_eq!(a.code, 6, "{what}: {text}");
        assert!(text.contains("E_PLAN_INVALID"), "{what}: {text}");
        assert!(
            text.contains(&format!("reason  {reason}")),
            "{what}: {text}"
        );
    };
    // One bit of the payload, one bit of the MAC (not the last character:
    // its low bits are padding).
    refused(&flip_char(&genuine, 8), "signature", "payload bit");
    let mac_at = genuine.rfind('.').expect("dot") + 3;
    refused(&flip_char(&genuine, mac_at), "signature", "mac bit");
    // Re-signed with another key of the same generation.
    refused(
        &resign(&genuine, &other_key(&key)),
        "signature",
        "wrong key",
    );
    // Truncated and malformed.
    refused(&genuine[..genuine.len() - 10], "malformed", "truncated mac");
    refused(
        &genuine[..genuine.rfind('.').unwrap()],
        "malformed",
        "no mac",
    );
    refused("nt1.garbage", "malformed", "garbage");
    refused("", "malformed", "empty");
    assert_untouched(&root, &snap, "refused approvals");
}

#[test]
fn h12_damaged_tokens_are_refused_at_redemption_and_the_genuine_one_still_works() {
    let root = Root::v2("h12", &["media"]);
    let key = root.key();
    let tok = ready_token(&root.state(), "media");
    let mac_at = tok.rfind('.').expect("dot") + 3;
    let cases: Vec<(&str, String, &str)> = vec![
        ("payload bit", flip_char(&tok, 8), "signature"),
        ("mac bit", flip_char(&tok, mac_at), "signature"),
        ("wrong key", resign(&tok, &other_key(&key)), "signature"),
        (
            "truncated mac",
            tok[..tok.len() - 10].to_owned(),
            "malformed",
        ),
        (
            "no mac",
            tok[..tok.rfind('.').unwrap()].to_owned(),
            "malformed",
        ),
        ("garbage", "nt1.garbage".to_owned(), "malformed"),
    ];
    for (what, bad, reason) in cases {
        let before = root.files();
        let r = redeem(&root.state(), "media", &bad);
        assert_eq!(r.code, 6, "{what}: {}", r.env);
        r.assert_refused("E_PLAN_INVALID", reason);
        assert_one_refusal(&before, &root.files(), CAP, "E_PLAN_INVALID", reason, &bad);
    }
    let ok = redeem(&root.state(), "media", &tok);
    assert_eq!(ok.code, 0, "the untouched token still redeems: {}", ok.env);
}

#[test]
fn h12_mcp_damaged_token_is_signature() {
    let root = Root::v2("h12m", &["media"]);
    let mut p = mcp_destructive(&root);
    let tok = mcp_issue(&mut p, "media");
    approve_ok(&root.state(), &tok);
    let before = root.files();
    let e = mcp_redeem(&mut p, "media", &flip_char(&tok, 8));
    assert_refused(&e, "E_PLAN_INVALID", "signature");
    assert_one_refusal(
        &before,
        &root.files(),
        CAP,
        "E_PLAN_INVALID",
        "signature",
        &tok,
    );
    let ok = mcp_redeem(&mut p, "media", &tok);
    mcp_finish(p);
    assert_eq!(ok["ok"], json!(true), "{ok}");
}
