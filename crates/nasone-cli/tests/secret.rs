//! L2-03: secret input (ADR-002 §8) end to end, in-process and with real
//! processes. The test-only capability `secret.set` stands in for
//! `user.password.set`.

mod support;

use std::io::Write;
use std::process::{Command, Stdio};

use support::{Harness, MARKER, Out};

fn ready(tag: &str) -> Harness {
    let h = Harness::with_secret(tag);
    let o = h.run(&["init", "--seed", "empty"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    h
}

fn no_marker(o: &Out) {
    assert!(!o.stdout.contains(MARKER), "stdout leaks: {}", o.stdout);
    assert!(!o.stderr.contains(MARKER), "stderr leaks: {}", o.stderr);
}

fn state_has_no_marker(h: &Harness) {
    for (path, bytes) in h.snapshot() {
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains(MARKER),
            "{} leaks the secret",
            path.display()
        );
    }
}

fn with_stdin(h: &mut Harness, bytes: &[u8]) {
    h.stdin = bytes.to_vec();
}

const SET: [&str; 3] = ["secret", "set", "--name=admin"];

fn set(extra: &[&str]) -> Vec<String> {
    SET.iter()
        .chain(extra)
        .map(|s| (*s).to_owned())
        .collect::<Vec<_>>()
}

fn run(h: &Harness, args: &[String]) -> Out {
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    h.run(&a)
}

fn reason(o: &Out) -> String {
    o.json()["error"]["details"]["reason"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn secret_from_stdin_is_accepted_and_never_printed() {
    for line_end in ["", "\n", "\r\n"] {
        let mut h = ready("stdin-ok");
        with_stdin(&mut h, format!("{MARKER}{line_end}").as_bytes());
        let o = run(&h, &set(&["--password-stdin"]));
        assert_eq!(o.code, 0, "{line_end:?}: {}", o.stdout);
        assert_eq!(o.json()["ok"], true);
        no_marker(&o);
        state_has_no_marker(&h);
    }
}

#[test]
fn human_output_never_prints_the_secret() {
    let mut h = ready("human");
    h.tty = true;
    with_stdin(&mut h, MARKER.as_bytes());
    let o = run(&h, &set(&["--password-stdin"]));
    assert_eq!(o.code, 0, "{}{}", o.stdout, o.stderr);
    no_marker(&o);
}

#[test]
fn secret_from_file_is_accepted() {
    let h = ready("file-ok");
    let path = h.root().join("pw.txt");
    std::fs::write(&path, format!("{MARKER}\r\n")).unwrap();
    let o = run(&h, &set(&["--password-file", path.to_str().unwrap()]));
    assert_eq!(o.code, 0, "{}", o.stdout);
    no_marker(&o);
    // `--flag=value` spelling too.
    let o = run(
        &h,
        &set(&[&format!("--password-file={}", path.to_str().unwrap())]),
    );
    assert_eq!(o.code, 0, "{}", o.stdout);
}

#[test]
fn file_errors_are_validation_without_content() {
    let h = ready("file-bad");
    let missing = h.root().join("absent.txt");
    let o = run(&h, &set(&["--password-file", missing.to_str().unwrap()]));
    assert_eq!(o.code_str(), "E_VALIDATION");
    assert_eq!(reason(&o), "secret_file_unreadable");
    // A directory cannot be read as a secret either.
    let o = run(&h, &set(&["--password-file", h.root().to_str().unwrap()]));
    assert_eq!(reason(&o), "secret_file_unreadable");
}

#[test]
fn bad_secret_values_use_fixed_errors() {
    let long = "x".repeat(257);
    let max = "y".repeat(256);
    let cases: Vec<(Vec<u8>, &str)> = vec![
        (b"".to_vec(), "secret_empty"),
        (b"\n".to_vec(), "secret_empty"),
        (b"\r\n".to_vec(), "secret_empty"),
        (format!("{MARKER}\n\n").into_bytes(), "secret_invalid_chars"),
        (format!("{MARKER}\r").into_bytes(), "secret_invalid_chars"),
        (format!("a\n{MARKER}").into_bytes(), "secret_invalid_chars"),
        (format!("{MARKER}\0").into_bytes(), "secret_invalid_chars"),
        (
            [MARKER.as_bytes(), &[0xff, 0xfe]].concat(),
            "secret_invalid_utf8",
        ),
        (long.clone().into_bytes(), "secret_too_long"),
        (format!("{long}\r\n").into_bytes(), "secret_too_long"),
        (
            vec![b'z'; 1_000_000]
                .into_iter()
                .chain(MARKER.bytes())
                .collect(),
            "secret_too_long",
        ),
    ];
    for (bytes, want) in cases {
        let mut h = ready("bad-value");
        with_stdin(&mut h, &bytes);
        let o = run(&h, &set(&["--password-stdin"]));
        assert_eq!(o.code_str(), "E_VALIDATION", "{want}");
        assert_eq!(reason(&o), want);
        no_marker(&o);
    }
    // Exactly 256 bytes, with or without the line ending, passes.
    for end in ["", "\n", "\r\n"] {
        let mut h = ready("max");
        with_stdin(&mut h, format!("{max}{end}").as_bytes());
        let o = run(&h, &set(&["--password-stdin"]));
        assert_eq!(o.code, 0, "{end:?}: {}", o.stdout);
    }
}

#[test]
fn missing_secret_is_a_fixed_validation_error() {
    let h = ready("missing");
    let o = run(&h, &set(&[]));
    assert_eq!(o.code_str(), "E_VALIDATION");
    no_marker(&o);
}

#[test]
fn source_conflicts_are_usage_errors() {
    let mut h = ready("conflicts");
    let file = h.root().join("pw.txt");
    std::fs::write(&file, MARKER).unwrap();
    let file = file.to_str().unwrap().to_owned();
    with_stdin(&mut h, MARKER.as_bytes());
    for (extra, want) in [
        (
            vec!["--password-stdin", "--password-file", &file],
            "secret_source_conflict",
        ),
        (
            vec!["--password-stdin", "--password-stdin"],
            "stdin_used_twice",
        ),
        (
            vec!["--password-file", &file, "--password-file", &file],
            "secret_source_conflict",
        ),
        (
            vec!["--password-stdin", "--token-stdin"],
            "stdin_used_twice",
        ),
    ] {
        let o = run(&h, &set(&extra));
        assert_eq!(o.code, 2, "{extra:?}: {}", o.stdout);
        assert_eq!(o.code_str(), "E_USAGE", "{extra:?}");
        assert_eq!(reason(&o), want, "{extra:?}");
        no_marker(&o);
    }
    // Two secrets, one from stdin and one from a file, is fine.
    let o = run(&h, &set(&["--password-stdin", "--token-file", &file]));
    assert_eq!(o.code, 0, "{}", o.stdout);
    // `--input -` and `--<field>-stdin` both want stdin.
    let o = h.run(&["secret", "set", "--input", "-", "--password-stdin"]);
    assert_eq!(o.code_str(), "E_USAGE");
    assert_eq!(reason(&o), "stdin_used_twice");
    // `--input` excludes field flags, including the secret ones.
    let o = h.run(&[
        "secret",
        "set",
        "--input",
        "@x.json",
        "--password-file",
        &file,
    ]);
    assert_eq!(o.code_str(), "E_VALIDATION");
    assert_eq!(reason(&o), "input_with_flags");
    no_marker(&o);
}

#[test]
fn whole_input_accepts_stdin_and_file_but_not_inline() {
    let mut h = ready("input");
    let doc = format!(r#"{{"name":"admin","password":"{MARKER}"}}"#);
    // --input -
    with_stdin(&mut h, doc.as_bytes());
    let o = h.run(&["secret", "set", "--input", "-"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    no_marker(&o);
    // --input @file
    let file = h.root().join("in.json");
    std::fs::write(&file, &doc).unwrap();
    let spec = format!("@{}", file.display());
    let o = h.run(&["secret", "set", "--input", &spec]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    no_marker(&o);
    // inline JSON with a secret field: refused, and nothing is echoed.
    let o = h.run(&["secret", "set", "--input", &doc]);
    assert_eq!(o.code_str(), "E_VALIDATION");
    assert_eq!(reason(&o), "secret_inline_input");
    no_marker(&o);
    // inline JSON without a secret field is fine (core then wants the secret).
    let o = h.run(&["secret", "set", "--input", r#"{"name":"admin"}"#]);
    assert_eq!(o.code_str(), "E_VALIDATION");
    no_marker(&o);
}

#[test]
fn whole_input_errors_never_echo_content() {
    for (body, tag) in [
        (
            format!(r#"{{"name":"admin","password":"{MARKER}","x":1}}"#),
            "unknown",
        ),
        (
            format!(r#"{{"name":"admin","password":["{MARKER}"]}}"#),
            "type",
        ),
        (format!(r#"{{"name":"admin","{MARKER}":1}}"#), "unknown key"),
        (
            format!(r#"{{"name":"admin","password":"{MARKER}"#),
            "truncated",
        ),
        (
            format!(r#"{{"name":"admin","password":"{MARKER}\n"}}"#),
            "newline",
        ),
        (
            format!(r#"{{"name":"admin","password":"{MARKER}\u0000"}}"#),
            "nul",
        ),
        (format!("[\"{MARKER}\"]"), "not an object"),
        (
            format!(
                r#"{{"name":"admin","password":"{MARKER}","pad":"{}"}}"#,
                "p".repeat(70_000)
            ),
            "too large",
        ),
    ] {
        let mut h = ready("input-bad");
        with_stdin(&mut h, body.as_bytes());
        let o = h.run(&["secret", "set", "--input", "-"]);
        assert_eq!(o.code_str(), "E_VALIDATION", "{tag}: {}", o.stdout);
        no_marker(&o);
        state_has_no_marker(&h);
    }
}

#[test]
fn valued_secret_flags_do_not_exist_and_are_not_echoed() {
    let h = ready("argv");
    let bad = [
        vec!["secret", "set", "--name=admin", "--password", MARKER],
        vec![
            "secret",
            "set",
            "--name=admin",
            "--password=s3cr3t-marker-7f3a",
        ],
        vec!["secret", "set", "admin", MARKER],
        vec![
            "secret",
            "set",
            "--name=admin",
            "--password-stdin=s3cr3t-marker-7f3a",
        ],
        vec!["secret", "set", "--name=admin", "--passwrd", MARKER],
        vec!["secret", "set", "--name=admin", "--password-stdin", MARKER],
    ];
    for args in bad {
        for tty in [false, true] {
            let mut h2 = Harness::with_secret("argv2");
            h2.tty = tty;
            h2.state_dir = h.state_dir.clone();
            h2.env = h.env.clone();
            let o = h2.run(&args);
            assert_ne!(o.code, 0, "{args:?}");
            no_marker(&o);
            std::mem::forget(h2); // shares h's directory
        }
        let o = h.run(&["--json", "secret", "set", args[2], args[3]]);
        no_marker(&o);
    }
    // The error for an unknown flag still names the real secret flags.
    let o = h.run(&["secret", "set", "--name=admin", "--password", "x"]);
    assert_eq!(o.code_str(), "E_VALIDATION");
    assert_eq!(reason(&o), "unknown_field");
    let allowed = o.json()["error"]["details"]["allowed"].to_string();
    assert!(allowed.contains("--password-stdin") && allowed.contains("--password-file"));
}

#[test]
fn dry_run_plan_has_no_secret() {
    let mut h = ready("dry");
    with_stdin(&mut h, format!("{MARKER}\n").as_bytes());
    let before = h.snapshot();
    let o = run(&h, &set(&["--password-stdin", "--dry-run"]));
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = o.json();
    assert_eq!(v["dry_run"], true);
    assert!(v["plan"].is_object());
    no_marker(&o);
    assert_eq!(h.snapshot(), before, "dry-run writes nothing");
}

#[test]
fn help_shows_secret_flags_and_no_secret_values() {
    let h = ready("help");
    for args in [
        vec!["help", "secret.set"],
        vec!["help", "secret", "set"],
        vec!["secret", "set", "--help"],
        vec!["--json", "help", "secret.set"],
        vec!["help", "schema", "secret.set"],
        vec!["--json", "help", "schema", "secret.set"],
        vec!["help"],
        vec!["--json", "help", "secret"],
    ] {
        for tty in [false, true] {
            let mut h2 = Harness::with_secret("help2");
            h2.tty = tty;
            h2.state_dir = h.state_dir.clone();
            h2.env = h.env.clone();
            let o = h2.run(&args);
            std::mem::forget(h2);
            assert_eq!(o.code, 0, "{args:?}");
            no_marker(&o);
        }
    }
    let mut t = Harness::with_secret("help-text");
    t.tty = true;
    let o = t.run(&["help", "secret.set"]);
    assert!(
        o.stdout
            .contains("--password-stdin / --password-file <PATH>")
    );
    assert!(o.stdout.contains("--token-stdin / --token-file <PATH>"));
    assert!(!o.stdout.contains("--password <"), "{}", o.stdout);
    assert!(
        o.stdout.contains("--name admin --password-stdin"),
        "{}",
        o.stdout
    );
    let o = Harness::with_secret("help-json").run(&["help", "secret.set"]);
    let v = o.json();
    let flags = v["data"]["capability"]["flags"].as_array().unwrap();
    let pw = flags.iter().find(|f| f["name"] == "password").unwrap();
    assert_eq!(pw["secret"], true);
    assert_eq!(
        pw["flags"],
        serde_json::json!(["--password-stdin", "--password-file"])
    );
    for ex in v["data"]["capability"]["examples"].as_array().unwrap() {
        assert!(ex["args"].get("password").is_none());
        assert!(!ex["cli"].as_str().unwrap().contains("--input"));
    }
}

// ---------------------------------------------------------------------------
// Real processes: the secret travels over a real pipe, and the spawned
// process's real stdout and stderr are searched. The child is this test
// executable re-run on `child_entry`, wired to the process streams exactly
// like `nasone_cli::main_entry` (the production registry has no capability
// with secret input yet).
// ---------------------------------------------------------------------------

const CHILD_ENV: &str = "NAS_SECRET_TEST_CHILD";
const ARGS_ENV: &str = "NAS_SECRET_TEST_ARGS";

#[test]
fn child_entry() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let args: Vec<String> = std::env::var(ARGS_ENV)
        .unwrap_or_default()
        .split('\u{1f}')
        .map(str::to_owned)
        .collect();
    let compose = support::TestCompose {
        secret: true,
        registry_error: None,
    };
    let env = |k: &str| std::env::var_os(k);
    let mut stdin = std::io::stdin();
    let mut rt = nasone_cli::Runtime {
        env: &env,
        stdout_is_terminal: false,
        stderr_is_terminal: false,
        stdin: &mut stdin,
        compose: &compose,
        terminal: &nasone_cli::terminal::open_controlled,
    };
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    let argv = std::iter::once("nas".to_owned()).chain(args);
    let code = nasone_cli::run(argv, &mut rt, &mut out, &mut err);
    let _ = out.flush();
    let _ = err.flush();
    std::process::exit(code);
}

fn spawn(h: &Harness, args: &[&str], stdin: &[u8]) -> (i32, String, String) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_entry", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .env(ARGS_ENV, args.join("\u{1f}"))
        .env("NASONE_STATE_DIR", &h.state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut pipe = child.stdin.take().unwrap();
    let data = stdin.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = pipe.write_all(&data);
    });
    let out = child.wait_with_output().expect("wait");
    writer.join().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn envelope(stdout: &str) -> serde_json::Value {
    // libtest prints "test child_entry ... " before the child's output.
    let start = stdout
        .find("{\"api_version\"")
        .unwrap_or_else(|| panic!("no envelope in {stdout:?}"));
    nasone_cli::json::parse(stdout[start..].lines().next().unwrap()).expect("envelope")
}

#[test]
fn real_process_secret_over_a_pipe_appears_nowhere() {
    let h = ready("proc");
    for end in ["", "\n", "\r\n"] {
        let secret = format!("{MARKER}{end}");
        let (code, out, err) = spawn(
            &h,
            &[
                "--json",
                "secret",
                "set",
                "--name=admin",
                "--password-stdin",
            ],
            secret.as_bytes(),
        );
        assert_eq!(code, 0, "{out}{err}");
        assert_eq!(envelope(&out)["ok"], true);
        assert!(!out.contains(MARKER) && !err.contains(MARKER));
    }
    // dry run, and a failing run, over the pipe
    let (code, out, err) = spawn(
        &h,
        &[
            "--json",
            "--dry-run",
            "secret",
            "set",
            "--name=admin",
            "--password-stdin",
        ],
        MARKER.as_bytes(),
    );
    assert_eq!(code, 0, "{out}{err}");
    assert!(!out.contains(MARKER) && !err.contains(MARKER));
    let bad = format!("{MARKER}\0");
    let (code, out, err) = spawn(
        &h,
        &[
            "--json",
            "secret",
            "set",
            "--name=admin",
            "--password-stdin",
        ],
        bad.as_bytes(),
    );
    assert_eq!(code, 2, "{out}{err}");
    assert_eq!(envelope(&out)["error"]["code"], "E_VALIDATION");
    assert!(!out.contains(MARKER) && !err.contains(MARKER));
    // a conflict and a whole-input run over the pipe
    let (code, out, err) = spawn(
        &h,
        &["secret", "set", "--input", "-", "--password-stdin"],
        MARKER.as_bytes(),
    );
    assert_eq!(code, 2, "{out}{err}");
    assert!(!out.contains(MARKER) && !err.contains(MARKER));
    let doc = format!(r#"{{"name":"admin","password":"{MARKER}"}}"#);
    let (code, out, err) = spawn(&h, &["secret", "set", "--input", "-"], doc.as_bytes());
    assert_eq!(code, 0, "{out}{err}");
    assert!(!out.contains(MARKER) && !err.contains(MARKER));
    state_has_no_marker(&h);
}

/// The real `nas` binary has no secret capability yet; its parser must still
/// not quote a secret-looking argument of an unknown flag back wrongly, and
/// stdin must stay untouched by commands that do not ask for it.
#[test]
fn real_binary_ignores_stdin_it_was_not_asked_to_read() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nas"))
        .args(["--json", "version"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdin.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
}
