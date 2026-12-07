//! X2-01b, ADR-002 section 10 gate H16: the secret capability rules, through
//! the REAL `nas`, `nas-mcp` and test-approver processes.
//!
//! H16: "run `user password set` with a marker string (four channels);
//! failure paths (wrong type, unknown field, over the limit, CRLF, invalid
//! UTF-8); inline JSON; MCP named directly. stdout, stderr, audit, state,
//! plan, the decoded token payload and the error details: zero hits."
//!
//! The four channels are the ones K12 lists: `--password-stdin`,
//! `--password-file`, `--input @FILE` and `--input -`. "Zero hits" is checked
//! on the plain marker and its hex and base64 spellings, on every byte the
//! processes printed and on EVERY file under the root (state, audit, key,
//! lock, config). The one place the marker is on a command line is the
//! deliberate inline-JSON case, which must be refused.

mod acc;

use acc::high::*;
use acc::ident::*;
use acc::{Root, mcp_finish, tool_names};
use serde_json::{Value, json};

const CAP: &str = "user.password.set";

fn root() -> Root {
    let r = Root::current("h16", &[]);
    user_create(&r.state(), "alice");
    r
}

fn set(extra: &[&str]) -> Cmd {
    let mut a = vec!["user", "password", "set"];
    a.extend_from_slice(extra);
    cmd(&a)
}

fn reason(r: &acc::Run) -> &str {
    r.env["error"]["details"]["reason"].as_str().unwrap_or("")
}

fn write_file(root: &Root, name: &str, bytes: &[u8]) -> String {
    let p = root.state().parent().expect("root").join(name);
    std::fs::write(&p, bytes).expect("write secret file");
    p.display().to_string()
}

/// No argv of the command carries the marker: every channel keeps the value
/// off the command line.
fn assert_argv_clean(c: &Cmd) {
    for a in &c.args {
        assert!(!a.contains(MARKER), "the command line carries the secret");
    }
}

// ---------------------------------------------------------------------------
// The detector itself
// ---------------------------------------------------------------------------

#[test]
fn h16_the_leak_detector_finds_plain_hex_and_base64_spellings() {
    use nasone_core::token::b64url_encode;
    let hex: String = MARKER.bytes().map(|b| format!("{b:02x}")).collect();
    let mut hits = vec![
        format!("a {MARKER} b").into_bytes(),
        format!("x{hex}y").into_bytes(),
        format!("x{}y", hex.to_uppercase()).into_bytes(),
    ];
    // Base64url of text that CONTAINS the secret, at every byte alignment.
    for filler in ["", "q", "qq"] {
        hits.push(b64url_encode(format!("{filler}{MARKER}tail").as_bytes()).into_bytes());
    }
    for (i, h) in hits.iter().enumerate() {
        let caught = std::panic::catch_unwind(|| assert_no_secret(h, MARKER, "probe")).is_err();
        assert!(
            caught,
            "spelling #{i} was not detected: {}",
            String::from_utf8_lossy(h)
        );
    }
    assert_no_secret(b"nothing to see here", MARKER, "clean");
}

// ---------------------------------------------------------------------------
// The four channels
// ---------------------------------------------------------------------------

#[test]
fn h16_four_channels_set_the_password_and_leak_nothing_anywhere() {
    let root = root();
    let s = root.state();
    let file_plain = write_file(&root, "pw-plain.txt", format!("{MARKER}\r\n").as_bytes());
    let file_json = write_file(
        &root,
        "pw.json",
        json!({"name": "alice", "password": MARKER})
            .to_string()
            .as_bytes(),
    );
    let at_file = format!("@{file_json}");
    let body = json!({"name": "alice", "password": MARKER}).to_string();
    // (channel, command)
    let channels: Vec<(&str, Cmd)> = vec![
        (
            "--password-stdin",
            set(&["alice", "--password-stdin"]).stdin(format!("{MARKER}\n").as_bytes()),
        ),
        (
            "--password-file",
            set(&["alice", "--password-file", &file_plain]),
        ),
        ("--input @FILE", set(&["--input", &at_file])),
        ("--input -", set(&["--input", "-"]).stdin(body.as_bytes())),
    ];

    let mut macs = Vec::new();
    let mut last_changed = 0;
    for (name, c) in &channels {
        assert_argv_clean(c);
        let d = c.dry(&s);
        assert_eq!(d.code, 0, "{name}: {}", d.env);
        assert_run_clean(&d, MARKER, &format!("{name}: dry-run"));
        let tok = d.token();
        // plan: present, no value in it.
        assert_no_secret(d.env["plan"].to_string().as_bytes(), MARKER, "plan");
        assert_eq!(d.env["plan"]["data_loss"], json!("none"), "{}", d.env);
        // The decoded payload: the secret only exists as the keyed input_mac.
        let payload = payload_of(&tok);
        assert_no_secret(payload.to_string().as_bytes(), MARKER, "token payload");
        assert_no_secret(tok.as_bytes(), MARKER, "token");
        assert_eq!(payload["cap"], json!(CAP), "{payload}");
        macs.push(payload["input_mac"].as_str().expect("input_mac").to_owned());

        let a = approve(&s, &tok);
        assert_eq!(a.code, 0, "{name}: approver: {}{}", a.stdout, a.stderr);
        assert_no_secret(a.stdout.as_bytes(), MARKER, "approver stdout");
        assert_no_secret(a.stderr.as_bytes(), MARKER, "approver stderr");

        let r = c.redeem(&s, &tok);
        assert_eq!(r.code, 0, "{name}: {}", r.env);
        assert_run_clean(&r, MARKER, &format!("{name}: redeem"));
        assert_eq!(r.env["data"]["password_set"], json!(true), "{}", r.env);
        let changed = r.env["data"]["password_changed_at"]
            .as_u64()
            .expect("password_changed_at");
        assert!(changed >= last_changed, "{name}: {changed}");
        last_changed = changed;

        let g = acc::nas(&s, &["user", "get", "alice"]);
        assert_run_clean(&g, MARKER, &format!("{name}: user get"));
        assert_eq!(g.env["data"]["password_set"], json!(true));
    }
    // The same value gives the same keyed MAC through every channel (the
    // channels are equivalent inputs, H4), and nothing else of it survives.
    assert!(
        macs.iter().all(|m| *m == macs[0]),
        "equivalent channels, different input_mac: {macs:?}"
    );

    // The audit trail: one commit per channel, the value redacted.
    let commits: Vec<Value> = root
        .audit_lines()
        .into_iter()
        .filter(|l| l["kind"] == json!("commit") && l["capability"] == json!(CAP))
        .collect();
    assert_eq!(commits.len(), channels.len());
    for c in &commits {
        assert_eq!(c["input"]["password"], json!("[redacted]"), "{c}");
        assert_eq!(c["input"]["name"], json!("alice"), "{c}");
    }
    // Every file under the root, and the diagnostic surfaces.
    assert_root_clean(&root, MARKER, "after four channels");
    for args in [
        &["audit", "verify"][..],
        &["doctor"],
        &["help", "user.password.set"],
        &["user", "list"],
    ] {
        assert_run_clean(&acc::nas(&s, args), MARKER, &format!("{args:?}"));
    }
}

#[test]
fn h16_a_different_secret_is_a_different_input_and_neither_value_leaks() {
    let root = root();
    let s = root.state();
    let other = format!("{MARKER}-OTHER");
    let tok = set(&["alice", "--password-stdin"])
        .stdin(MARKER.as_bytes())
        .ready(&s);
    let before = root.files();
    let r = set(&["alice", "--password-stdin"])
        .stdin(other.as_bytes())
        .redeem(&s, &tok);
    r.assert_refused("E_PLAN_INVALID", "input");
    assert_run_clean(&r, MARKER, "mismatched redeem");
    assert_run_clean(&r, &other, "mismatched redeem");
    let after = root.files();
    assert_one_refusal(&before, &after, CAP, "E_PLAN_INVALID", "input", &tok);
    // The refusal line carries the redacted input only.
    let line = json_lines(&after.appended_since(&before)).remove(0);
    assert_eq!(line["input"]["password"], json!("[redacted]"), "{line}");
    assert_root_clean(&root, MARKER, "after a mismatched redeem");
    assert_root_clean(&root, &other, "after a mismatched redeem");
}

#[test]
fn h16_a_refused_live_request_audits_the_input_with_the_secret_redacted() {
    // No token: refused, and the refusal line names the field, not the value.
    let root = root();
    let s = root.state();
    let before = root.files();
    let c = set(&["alice", "--password-stdin"]).stdin(MARKER.as_bytes());
    let r = c.go(&s);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    assert_run_clean(&r, MARKER, "token_missing");
    assert_eq!(r.env["plan"], Value::Null, "an error envelope has no plan");
    let after = root.files();
    assert_one_refusal(
        &before,
        &after,
        CAP,
        "E_CONFIRMATION_REQUIRED",
        "token_missing",
        "",
    );
    let line = json_lines(&after.appended_since(&before)).remove(0);
    assert_eq!(line["input"]["password"], json!("[redacted]"), "{line}");
    assert_root_clean(&root, MARKER, "after token_missing");

    // Policy refusal (profile limited to write): same rule.
    root.config("[profiles.default]\nmax_risk = \"write\"\n");
    let before = root.files();
    let r = c.go(&s);
    r.assert_refused("E_PERMISSION_DENIED", "");
    assert_run_clean(&r, MARKER, "policy refusal");
    let after = root.files();
    let line = json_lines(&after.appended_since(&before)).remove(0);
    assert_eq!(line["kind"], json!("refusal"), "{line}");
    assert_eq!(line["input"]["password"], json!("[redacted]"), "{line}");
    assert_root_clean(&root, MARKER, "after a policy refusal");
}

// ---------------------------------------------------------------------------
// Failure paths
// ---------------------------------------------------------------------------

/// One failing request: what it sends and the expected refusal.
struct Bad {
    label: &'static str,
    cmd: Cmd,
    code: &'static str,
    reason: &'static str,
    exit: i32,
}

fn json_in(body: &str) -> Cmd {
    set(&["--input", "-"]).stdin(body.as_bytes())
}

fn stdin_in(bytes: &[u8]) -> Cmd {
    set(&["alice", "--password-stdin"]).stdin(bytes)
}

#[test]
fn h16_failure_paths_use_fixed_messages_and_write_nothing() {
    let root = root();
    let s = root.state();
    let long = format!("{MARKER}{}", "x".repeat(300));
    let huge = json!({"name": "alice", "password": format!("{MARKER}{}", "a".repeat(70_000))});
    let mut invalid_utf8 = MARKER.as_bytes().to_vec();
    invalid_utf8.extend([0xff, 0xfe, 0xfd]);
    let mut nul = MARKER.as_bytes().to_vec();
    nul.push(0);
    let unknown_name = format!("{MARKER}_field");
    let cases = vec![
        Bad {
            label: "wrong type (array)",
            cmd: json_in(&json!({"name": "alice", "password": [MARKER]}).to_string()),
            code: "E_VALIDATION",
            reason: "type_mismatch",
            exit: 2,
        },
        Bad {
            label: "wrong type (number)",
            cmd: json_in(r#"{"name":"alice","password":12345}"#),
            code: "E_VALIDATION",
            reason: "type_mismatch",
            exit: 2,
        },
        Bad {
            label: "unknown field whose NAME is the marker",
            cmd: json_in(
                &json!({"name": "alice", "password": MARKER, unknown_name.as_str(): 1}).to_string(),
            ),
            code: "E_VALIDATION",
            reason: "unknown_field",
            exit: 2,
        },
        Bad {
            label: "reserved field",
            cmd: json_in(
                &json!({"name": "alice", "password": MARKER, "actor": MARKER}).to_string(),
            ),
            code: "E_VALIDATION",
            reason: "reserved_field",
            exit: 2,
        },
        Bad {
            label: "value over 256 bytes (stdin)",
            cmd: stdin_in(long.as_bytes()),
            code: "E_VALIDATION",
            reason: "secret_too_long",
            exit: 2,
        },
        Bad {
            label: "whole input over 64 KiB (--input -)",
            cmd: json_in(&huge.to_string()),
            code: "E_VALIDATION",
            reason: "input_too_large",
            exit: 2,
        },
        Bad {
            label: "CR left after the line ending",
            cmd: stdin_in(format!("{MARKER}\r\r\n").as_bytes()),
            code: "E_VALIDATION",
            reason: "secret_invalid_chars",
            exit: 2,
        },
        Bad {
            label: "two line ends",
            cmd: stdin_in(format!("{MARKER}\n\n").as_bytes()),
            code: "E_VALIDATION",
            reason: "secret_invalid_chars",
            exit: 2,
        },
        Bad {
            label: "line break inside",
            cmd: stdin_in(format!("head\n{MARKER}").as_bytes()),
            code: "E_VALIDATION",
            reason: "secret_invalid_chars",
            exit: 2,
        },
        Bad {
            label: "NUL",
            cmd: stdin_in(&nul),
            code: "E_VALIDATION",
            reason: "secret_invalid_chars",
            exit: 2,
        },
        Bad {
            label: "invalid UTF-8 (stdin)",
            cmd: stdin_in(&invalid_utf8),
            code: "E_VALIDATION",
            reason: "secret_invalid_utf8",
            exit: 2,
        },
        Bad {
            label: "empty",
            cmd: stdin_in(b"\r\n"),
            code: "E_VALIDATION",
            reason: "secret_empty",
            exit: 2,
        },
        Bad {
            label: "inline --input JSON",
            cmd: set(&[
                "--input",
                &json!({"name": "alice", "password": MARKER}).to_string(),
            ]),
            code: "E_VALIDATION",
            reason: "secret_inline_input",
            exit: 2,
        },
        Bad {
            label: "malformed JSON on stdin",
            cmd: json_in(&format!(r#"{{"name":"alice","password":"{MARKER}"#)),
            code: "E_VALIDATION",
            reason: "invalid_json",
            exit: 2,
        },
        Bad {
            label: "--password-stdin twice",
            cmd: set(&["alice", "--password-stdin", "--password-stdin"]).stdin(MARKER.as_bytes()),
            code: "E_USAGE",
            reason: "stdin_used_twice",
            exit: 2,
        },
        Bad {
            label: "--input - together with --password-stdin",
            cmd: set(&["--input", "-", "--password-stdin"]).stdin(MARKER.as_bytes()),
            code: "E_USAGE",
            reason: "stdin_used_twice",
            exit: 2,
        },
    ];
    let bytes_before = root.snapshot();
    for bad in &cases {
        // Both the dry-run and the live form fail the same way, before any
        // lock, state or token is involved.
        for (form, r) in [("dry-run", bad.cmd.dry(&s)), ("live", bad.cmd.go(&s))] {
            let what = format!("{} ({form})", bad.label);
            assert_eq!(r.code, bad.exit, "{what}: {}", r.env);
            assert_eq!(r.err_code(), bad.code, "{what}: {}", r.env);
            assert_eq!(reason(&r), bad.reason, "{what}: {}", r.env);
            assert_run_clean(&r, MARKER, &what);
            assert_no_secret(r.env["error"].to_string().as_bytes(), MARKER, &what);
            assert_eq!(r.env["data"], Value::Null, "{what}");
            assert_eq!(r.env["plan"], Value::Null, "{what}");
        }
    }
    assert!(
        root.snapshot() == bytes_before,
        "a failed secret request changed a byte under the root"
    );

    // "Fixed message": the same failure kind with another value says exactly
    // the same thing (nothing of the input is echoed).
    let probe = |body: &str| -> Value {
        let r = json_in(body).dry(&s);
        let mut e = r.env["error"].clone();
        e.as_object_mut().expect("error").remove("hint");
        e
    };
    assert_eq!(
        probe(r#"{"name":"alice","password":["AAAA"]}"#),
        probe(r#"{"name":"alice","password":["ZZZZZZZZZZ"]}"#),
        "type errors echo their input"
    );
    assert_eq!(
        probe(r#"{"name":"alice","password":"x","field_one":1}"#),
        probe(r#"{"name":"alice","password":"y","another_field":2}"#),
        "unknown-field errors echo the field name"
    );
    let long_a = stdin_in("a".repeat(400).as_bytes()).dry(&s);
    let long_b = stdin_in("b".repeat(900).as_bytes()).dry(&s);
    assert_eq!(long_a.env["error"], long_b.env["error"]);
}

#[test]
fn h16_crlf_is_one_line_ending_not_part_of_the_secret() {
    // `MARKER\r\n` and `MARKER\n` and `MARKER` are the same secret.
    let root = root();
    let s = root.state();
    let mut macs = Vec::new();
    for tail in ["", "\n", "\r\n"] {
        let c = stdin_in(format!("{MARKER}{tail}").as_bytes());
        let d = c.dry(&s);
        assert_eq!(d.code, 0, "{tail:?}: {}", d.env);
        assert_run_clean(&d, MARKER, "crlf");
        macs.push(payload_of(&d.token())["input_mac"].clone());
    }
    assert!(macs.iter().all(|m| *m == macs[0]), "{macs:?}");
    // An exactly-256-byte secret passes, 257 does not (the limit).
    let max = "y".repeat(256);
    assert_eq!(stdin_in(max.as_bytes()).dry(&s).code, 0);
    assert_eq!(stdin_in(format!("{max}\r\n").as_bytes()).dry(&s).code, 0);
    let over = stdin_in("y".repeat(257).as_bytes()).dry(&s);
    assert_eq!(reason(&over), "secret_too_long", "{}", over.env);
}

/// A duplicate key refusal: `E_VALIDATION`/`duplicate_key`, exit 2, no
/// plan, no token, neither value anywhere in what the process printed.
fn assert_duplicate_refused(r: &acc::Run, values: &[&str], what: &str) {
    assert_eq!(
        (r.code, r.err_code()),
        (2, "E_VALIDATION"),
        "{what}: {}",
        r.env
    );
    assert_eq!(reason(r), "duplicate_key", "{what}: {}", r.env);
    assert_eq!(
        r.env["error"]["details"]["capability"],
        json!(CAP),
        "{what}"
    );
    assert_eq!(r.env["plan"], Value::Null, "{what}: {}", r.env);
    assert_eq!(r.env["data"], Value::Null, "{what}: {}", r.env);
    for v in values {
        assert_run_clean(r, v, what);
    }
}

#[test]
fn h16_duplicate_json_keys_are_refused_and_never_echo_either_value() {
    // ADR section 8 lists "duplicate" among the input errors of a secret
    // capability: an ambiguous document is refused (not "the later key
    // wins"), with a fixed message and details that carry no input.
    let root = root();
    let s = root.state();
    let before = root.files();
    let other = format!("{MARKER}-SECOND");
    let body = format!(r#"{{"name":"alice","password":"{MARKER}","password":"{other}"}}"#);

    // --input - (the stdin JSON channel).
    let r = json_in(&body).dry(&s);
    assert_duplicate_refused(&r, &[MARKER, &other], "--input -");
    assert_eq!(
        r.env["error"]["details"]["key"],
        json!("password"),
        "{}",
        r.env
    );
    assert_eq!(
        r.env["error"]["details"]["source"],
        json!("stdin"),
        "{}",
        r.env
    );
    // --input @file.
    let file = write_file(&root, "dup.json", body.as_bytes());
    let c = set(&["--input", &format!("@{file}")]);
    assert_argv_clean(&c);
    let r = c.dry(&s);
    assert_duplicate_refused(&r, &[MARKER, &other], "--input @file");
    assert_eq!(
        r.env["error"]["details"]["key"],
        json!("password"),
        "{}",
        r.env
    );
    // The redeem path refuses it the same way (no token is ever looked at).
    let r = set(&["--input", &format!("@{file}"), "--confirm-token", "nt1.x.y"]).go(&s);
    assert_duplicate_refused(&r, &[MARKER, &other], "--input @file redeem");
    // The same value twice is still ambiguous input.
    let same = format!(r#"{{"name":"alice","password":"{MARKER}","password":"{MARKER}"}}"#);
    assert_duplicate_refused(&json_in(&same).dry(&s), &[MARKER], "same value twice");
    // A repeated non-secret field of the secret capability, too.
    let names = format!(r#"{{"name":"alice","name":"bob","password":"{MARKER}"}}"#);
    let r = json_in(&names).dry(&s);
    assert_duplicate_refused(&r, &[MARKER], "repeated name");
    assert_eq!(r.env["error"]["details"]["key"], json!("name"), "{}", r.env);
    // A key that is not a field of the capability is user text: it is not
    // named (it could be a pasted secret).
    let odd = format!(r#"{{"name":"alice","password":"x","{MARKER}":1,"{MARKER}":2}}"#);
    let r = json_in(&odd).dry(&s);
    assert_duplicate_refused(&r, &[MARKER], "unknown repeated key");
    assert_eq!(r.env["error"]["details"].get("key"), None, "{}", r.env);
    // A nested repeat: still a duplicate, still unnamed.
    let nested = format!(r#"{{"name":"alice","password":{{"a":"{MARKER}","a":"{other}"}}}}"#);
    let r = json_in(&nested).dry(&s);
    assert_duplicate_refused(&r, &[MARKER, &other], "nested repeat");
    assert_eq!(r.env["error"]["details"].get("key"), None, "{}", r.env);
    // Inline JSON is refused too (the value is on the command line by the
    // caller's choice; the refusal still does not repeat it).
    let r = set(&["--input", &body]).dry(&s);
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    assert!(
        matches!(reason(&r), "duplicate_key" | "secret_inline_input"),
        "{}",
        r.env
    );
    assert_run_clean(&r, MARKER, "inline duplicate");
    assert_run_clean(&r, &other, "inline duplicate");

    // A dry-run that fails on input writes nothing at all.
    assert!(root.files() == before, "a refused duplicate wrote");
    assert_root_clean(&root, MARKER, "duplicate key");
    assert_root_clean(&root, &other, "duplicate key");

    // Control: one key each still works on both document channels.
    let ok = format!(r#"{{"name":"alice","password":"{MARKER}"}}"#);
    assert_eq!(json_in(&ok).dry(&s).code, 0);
    let f = write_file(&root, "ok.json", ok.as_bytes());
    assert_eq!(set(&["--input", &format!("@{f}")]).dry(&s).code, 0);
}

#[test]
fn h16_duplicate_keys_over_mcp_are_refused_before_decoding() {
    // MCP never decodes the input of a secret capability: a raw JSON-RPC
    // frame whose arguments repeat `password` is refused with
    // `secret_input_not_allowed_via_mcp` like any other, and nothing echoes.
    let root = root();
    root.config(ADMIN);
    let before = root.snapshot();
    let other = format!("{MARKER}-SECOND");
    let mut p = root.mcp(&["--max-risk", "admin"]);
    p.send_raw(&format!(
        r#"{{"jsonrpc":"2.0","id":9001,"method":"tools/call","params":{{"name":"nas_user_password_set","arguments":{{"name":"alice","password":"{MARKER}","password":"{other}","dry_run":true}}}}}}"#
    ));
    let resp = p.wait_id(json!(9001));
    let e = acc::envelope(&resp);
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    assert_eq!(
        e["error"]["details"]["reason"],
        json!("secret_input_not_allowed_via_mcp"),
        "{e}"
    );
    let seen: Vec<u8> = p.seen.iter().flatten().copied().collect();
    for v in [MARKER, other.as_str()] {
        assert_no_secret(&seen, v, "MCP frames");
        assert_no_secret(p.stderr_text().as_bytes(), v, "nas-mcp stderr");
    }
    mcp_finish(p);
    assert!(root.snapshot() == before, "an MCP refusal wrote");
}

#[test]
fn h16_file_errors_do_not_echo_the_content() {
    let root = root();
    let s = root.state();
    let missing = root.state().parent().expect("root").join("absent.txt");
    let r = set(&["alice", "--password-file", &missing.display().to_string()]).dry(&s);
    assert_eq!(r.err_code(), "E_VALIDATION", "{}", r.env);
    assert_eq!(reason(&r), "secret_file_unreadable", "{}", r.env);
    // A directory is not a secret file.
    let dir = root.state().parent().expect("root").display().to_string();
    let r = set(&["alice", "--password-file", &dir]).dry(&s);
    assert_eq!(reason(&r), "secret_file_unreadable", "{}", r.env);
    // A file with a bad value: the same fixed errors as stdin.
    let bad = write_file(&root, "bad.txt", format!("{MARKER}\n\n").as_bytes());
    let r = set(&["alice", "--password-file", &bad]).dry(&s);
    assert_eq!(reason(&r), "secret_invalid_chars", "{}", r.env);
    assert_run_clean(&r, MARKER, "bad file");
    let r = set(&["--input", &format!("@{bad}")]).dry(&s);
    assert_eq!(r.err_code(), "E_VALIDATION", "{}", r.env);
    assert_run_clean(&r, MARKER, "bad --input @FILE");
}

// ---------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------

#[test]
fn h16_mcp_named_directly_is_refused_before_decoding_and_nothing_leaks() {
    let root = root();
    root.config(ADMIN);
    let before = root.snapshot();
    for ceiling in [&[][..], &["--max-risk", "admin"][..]] {
        let mut p = root.mcp(ceiling);
        let tools = p.request("tools/list", json!({}));
        let list = tools["result"]["tools"].as_array().expect("tools").clone();
        acc::assert_no_secret_surface(&list);
        assert!(
            !tool_names(&mut p).contains(&"nas_user_password_set".to_owned()),
            "the secret capability is listed"
        );
        // Right shape, wrong types, unknown fields, transport fields, an
        // issued-looking token: every one is refused for the same reason,
        // BEFORE the input is looked at.
        for args in [
            json!({"name": "alice", "password": MARKER}),
            json!({"name": "alice", "password": MARKER, "dry_run": true}),
            json!({"name": "alice", "password": MARKER, "confirm_token": "nt1.x.y"}),
            json!({"name": 7, "password": [MARKER], "unknown": MARKER}),
            json!({"password": MARKER, "approval": "x", "actor": "y"}),
            json!({}),
        ] {
            let e = acc::envelope(&p.call_tool("nas_user_password_set", args.clone()));
            assert_eq!(e["ok"], json!(false), "{args}: {e}");
            assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
            assert_eq!(
                e["error"]["details"]["reason"],
                json!("secret_input_not_allowed_via_mcp"),
                "{e}"
            );
            assert_eq!(e["plan"], Value::Null, "{e}");
            assert_no_secret(e.to_string().as_bytes(), MARKER, "MCP error envelope");
        }
        let stderr = p.stderr_text();
        assert_no_secret(stderr.as_bytes(), MARKER, "nas-mcp stderr");
        let seen: Vec<u8> = p.seen.iter().flatten().copied().collect();
        assert_no_secret(&seen, MARKER, "MCP frames");
        mcp_finish(p);
    }
    // Refused before decoding: not even a refusal line (section 6.4: "secret
    // capability refused over MCP, input not decoded" is not recorded).
    assert!(
        root.snapshot() == before,
        "an MCP refusal of the secret capability wrote"
    );
    assert_root_clean(&root, MARKER, "after MCP");
}

// ---------------------------------------------------------------------------
// The controlled terminal together with --password-stdin (H11's combination)
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod console {
    use super::*;
    use acc::pty::{STDIN_PIPE, STDOUT_PIPE, run_nas};

    #[test]
    fn h16_password_stdin_with_a_console_prompt_runs_only_for_the_right_name() {
        // The secret comes on stdin, the confirmation is typed at the console.
        let root = root();
        let s = root.state();
        let before = root.files();
        let c = run_nas(
            &s,
            &["user", "password", "set", "alice", "--password-stdin"],
            STDIN_PIPE,
            MARKER.as_bytes(),
            Some("alic"),
            &[],
        );
        assert!(c.prompted(), "no prompt: {:?}", c.screen);
        assert_eq!(c.code, Some(6), "{:?}", c.screen);
        for (what, text) in [
            ("screen", &c.screen),
            ("stdout", &c.stdout),
            ("stderr", &c.stderr),
        ] {
            assert_no_secret(text.as_bytes(), MARKER, what);
        }
        let after = root.files();
        let added = json_lines(&after.appended_since(&before));
        assert_eq!(added.len(), 1, "{added:?}");
        assert_eq!(added[0]["kind"], json!("refusal"), "{added:?}");
        assert_eq!(added[0]["input"]["password"], json!("[redacted]"));
        assert_eq!(
            acc::nas(&s, &["user", "get", "alice"]).env["data"]["password_set"],
            json!(false)
        );

        let c = run_nas(
            &s,
            &["user", "password", "set", "alice", "--password-stdin"],
            STDIN_PIPE,
            MARKER.as_bytes(),
            Some("alice"),
            &[],
        );
        assert_eq!(c.code, Some(0), "{:?}", c.screen);
        for (what, text) in [
            ("screen", &c.screen),
            ("stdout", &c.stdout),
            ("stderr", &c.stderr),
        ] {
            assert_no_secret(text.as_bytes(), MARKER, what);
        }
        assert_eq!(
            acc::nas(&s, &["user", "get", "alice"]).env["data"]["password_set"],
            json!(true)
        );
        let last = root.audit_lines().pop().expect("commit line");
        assert_eq!(last["kind"], json!("commit"), "{last}");
        assert_eq!(last["approval"]["source"], json!("terminal"), "{last}");
        assert_eq!(last["input"]["password"], json!("[redacted]"), "{last}");
        assert_root_clean(&root, MARKER, "after the console flow");
    }

    #[test]
    fn h16_a_redirected_stdout_never_prompts_for_the_secret_capability() {
        let root = root();
        let s = root.state();
        let c = run_nas(
            &s,
            &["user", "password", "set", "alice", "--password-stdin"],
            STDOUT_PIPE,
            MARKER.as_bytes(),
            None,
            &[],
        );
        assert!(!c.prompted(), "{:?}", c.screen);
        assert_eq!(c.code, Some(6), "{:?} {:?}", c.screen, c.stderr);
        for (what, text) in [
            ("screen", &c.screen),
            ("stdout", &c.stdout),
            ("stderr", &c.stderr),
        ] {
            assert_no_secret(text.as_bytes(), MARKER, what);
        }
        assert!(c.stdout.contains("token_missing") || c.stderr.contains("token_missing"));
        assert_root_clean(&root, MARKER, "redirected stdout");
    }
}
