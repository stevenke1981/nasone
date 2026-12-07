//! L2-02 / H11: the controlled-terminal confirmation driven through a real
//! Windows pseudo console (ConPTY), and the "no controlled terminal" case
//! (`DETACHED_PROCESS`), with real processes (ADR-002 §4.5(a), L2-00 Q2).
//!
//! The child is this test binary re-executed with `NAS_L202_CHILD` set: it
//! runs `nasone_cli::run` with the real terminal opener and the real
//! `is_terminal` answers of its own std handles, over the in-memory v2
//! backend (state lives in the child), and writes a JSON report of the
//! outcome to the file named by `NAS_L202_REPORT`.
//!
//! Handle layouts under the pseudo console (`STARTF_USESTDHANDLES`): a pipe
//! for a redirected stream, a NULL handle for a stream that should be the
//! console. With NULL the child's stream is attached to the pseudo console
//! and `is_terminal()` is true, so "stderr is a terminal" is driven
//! automatically too (the L2-00 spike only had the redirected layout).
#![cfg(windows)]

mod support;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

const CHILD_ENV: &str = "NAS_L202_CHILD";
const ARGS_ENV: &str = "NAS_L202_ARGS";
const REPORT_ENV: &str = "NAS_L202_REPORT";
const MODE_ENV: &str = "NAS_L202_MODE";

/// The child side. A no-op unless re-executed by a test below.
#[test]
fn conpty_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let args: Vec<String> = std::env::var(ARGS_ENV)
        .unwrap_or_default()
        .split('\u{1f}')
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
        .collect();
    let compose = support::v2::world();
    let env = |k: &str| std::env::var_os(k);
    let run = |argv: Vec<String>, stdin: &mut dyn Read| {
        use std::io::IsTerminal;
        let mut rt = nasone_cli::Runtime {
            env: &env,
            stdout_is_terminal: std::io::stdout().is_terminal(),
            stderr_is_terminal: std::io::stderr().is_terminal(),
            stdin,
            compose: &compose,
            terminal: &nasone_cli::terminal::open_controlled,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let argv = std::iter::once("nas".to_owned()).chain(argv);
        let code = nasone_cli::run(argv, &mut rt, &mut out, &mut err);
        (code, out, err)
    };
    let mut args = args;
    if std::env::var(MODE_ENV).as_deref() == Ok("approve") {
        // Issue a token in this process (the backend lives here), then
        // approve it at the controlled terminal.
        let mut none: &[u8] = &[];
        let (_, out, _) = run(
            ["share", "delete", "media", "--dry-run", "--json"]
                .map(str::to_owned)
                .to_vec(),
            &mut none,
        );
        let env: Value = serde_json::from_slice(&out).expect("dry-run envelope");
        let token = env["plan"]["confirmation"]["token"]
            .as_str()
            .expect("token")
            .to_owned();
        args = vec!["approve".to_owned(), token];
    }
    let mut stdin = std::io::stdin();
    let (code, out, err) = run(args, &mut stdin);
    let _ = std::io::stdout().write_all(&out);
    let _ = std::io::stderr().write_all(&err);
    let state = compose.mem.state();
    let report = serde_json::json!({
        "code": code,
        "stdout": String::from_utf8_lossy(&out),
        "stderr": String::from_utf8_lossy(&err),
        "shares": state.shares.iter().map(|s| s.name.to_string()).collect::<Vec<_>>(),
        "approvals": state.approvals.len(),
        "audit": compose.mem.audit_lines(),
    });
    if let Some(path) = std::env::var_os(REPORT_ENV) {
        let _ = std::fs::write(path, report.to_string());
    }
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}

#[path = "support/conpty_ffi.rs"]
mod ffi;

use ffi::{Layout, Pty};

/// Collects a stream on a thread.
fn collect(f: Option<std::fs::File>) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(mut f) = f {
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok(n) = f.read(&mut b) {
                if n == 0 || tx.send(b[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
    }
    rx
}

struct Child {
    code: Option<u32>,
    screen: String,
    stdout: String,
    report: Value,
}

struct Scenario<'a> {
    args: &'a [&'a str],
    layout: Layout,
    stdin: &'a [u8],
    /// Typed at the prompt (with Enter) once it appears.
    answer: Option<&'a str>,
    mode: Option<&'a str>,
}

const PROMPT: &str = "Type the name";

fn state_dir(tag: &str) -> PathBuf {
    let dir = support::temp_root(&format!("conpty-{tag}"));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("config.toml"), support::v2::ADMIN_CONFIG).expect("config");
    dir
}

fn child_env(state: &Path, report: &Path, args: &[&str], mode: Option<&str>) -> Vec<String> {
    let mut env: Vec<String> = std::env::vars()
        .filter(|(k, _)| !k.starts_with("NAS"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    env.push(format!("{CHILD_ENV}=1"));
    env.push(format!("{ARGS_ENV}={}", args.join("\u{1f}")));
    env.push(format!("{REPORT_ENV}={}", report.display()));
    env.push(format!("NASONE_STATE_DIR={}", state.display()));
    if let Some(m) = mode {
        env.push(format!("{MODE_ENV}={m}"));
    }
    env
}

fn run(tag: &str, s: &Scenario<'_>) -> Child {
    let state = state_dir(tag);
    let report = state.join("report.json");
    let exe = std::env::current_exe().expect("exe");
    let cmdline = format!(
        "\"{}\" --exact conpty_child --nocapture --test-threads=1",
        exe.display()
    );
    let mut pty = Pty::spawn(
        &cmdline,
        &child_env(&state, &report, s.args, s.mode),
        s.layout,
    );
    let screen_rx = collect(pty.screen.take());
    let stdout_rx = collect(pty.stdout.take());
    let _stderr_rx = collect(pty.stderr.take());
    if let Some(mut stdin) = pty.stdin.take() {
        stdin.write_all(s.stdin).expect("stdin");
    }
    let mut screen = String::new();
    if let Some(answer) = s.answer {
        let end = Instant::now() + Duration::from_secs(30);
        while !screen.contains(PROMPT) && Instant::now() < end {
            if let Ok(b) = screen_rx.recv_timeout(Duration::from_millis(100)) {
                screen.push_str(&String::from_utf8_lossy(&b));
            }
        }
        if screen.contains(PROMPT) {
            let keys = pty.keys.as_mut().expect("keys");
            keys.write_all(format!("{answer}\r").as_bytes())
                .expect("type");
            keys.flush().expect("flush");
        }
    }
    let code = pty.wait(60_000);
    std::thread::sleep(Duration::from_millis(300));
    while let Ok(b) = screen_rx.try_recv() {
        screen.push_str(&String::from_utf8_lossy(&b));
    }
    drop(pty);
    let mut stdout = String::new();
    while let Ok(b) = stdout_rx.recv_timeout(Duration::from_millis(500)) {
        stdout.push_str(&String::from_utf8_lossy(&b));
    }
    let report = std::fs::read_to_string(&report)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let _ = std::fs::remove_dir_all(&state);
    Child {
        code,
        screen,
        stdout,
        report,
    }
}

const STDIN_ONLY: Layout = Layout {
    stdin_pipe: true,
    stdout_pipe: false,
    stderr_pipe: false,
};

fn kinds(report: &Value) -> Vec<String> {
    report["audit"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|l| l["kind"].as_str().unwrap_or("").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn conpty_correct_name_runs_and_wrong_name_refuses() {
    // stdin redirected (empty), stdout and stderr on the console.
    let c = run(
        "ok",
        &Scenario {
            args: &["share", "delete", "media"],
            layout: STDIN_ONLY,
            stdin: b"",
            answer: Some("media"),
            mode: None,
        },
    );
    assert!(
        c.screen.contains(PROMPT),
        "prompt on the console: {:?}",
        c.screen
    );
    assert!(c.screen.contains("delete share media"), "{:?}", c.screen);
    assert_eq!(c.code, Some(0), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["shares"], serde_json::json!([]));
    let audit = c.report["audit"].as_array().expect("audit");
    assert_eq!(audit.last().unwrap()["approval"]["source"], "terminal");

    let c = run(
        "wrong",
        &Scenario {
            args: &["share", "delete", "media"],
            layout: STDIN_ONLY,
            stdin: b"",
            answer: Some("wrong"),
            mode: None,
        },
    );
    assert!(c.screen.contains(PROMPT), "{:?}", c.screen);
    assert_eq!(c.code, Some(6), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["shares"], serde_json::json!(["media"]));
    assert_eq!(kinds(&c.report), ["chain_start", "refusal"]);
    assert!(
        c.report["stderr"]
            .as_str()
            .unwrap_or("")
            .contains("E_CONFIRMATION_REQUIRED")
    );
}

#[test]
fn conpty_answers_in_stdin_are_never_read_and_secret_stdin_combines() {
    // The secret arrives on stdin, the confirmation on the console.
    let c = run(
        "secret",
        &Scenario {
            args: &["account", "password", "set", "admin", "--password-stdin"],
            layout: STDIN_ONLY,
            stdin: b"pw-1\n",
            answer: Some("admin"),
            mode: None,
        },
    );
    assert!(c.screen.contains(PROMPT), "{:?}", c.screen);
    assert_eq!(c.code, Some(0), "{:?} {}", c.screen, c.report);
    assert!(!c.screen.contains("pw-1"), "secret never echoed");
    let shares = c.report["shares"].to_string();
    assert!(shares.contains("pw-admin"), "{shares}");

    // The right name piped into stdin and a wrong one typed: refused.
    let c = run(
        "stdin-answer",
        &Scenario {
            args: &["share", "delete", "media"],
            layout: STDIN_ONLY,
            stdin: b"media\n",
            answer: Some("no"),
            mode: None,
        },
    );
    assert_eq!(c.code, Some(6), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["shares"], serde_json::json!(["media"]));
}

#[test]
fn conpty_no_prompt_when_stdout_or_stderr_is_redirected_or_json() {
    for (tag, layout, extra) in [
        (
            "stdout-pipe",
            Layout {
                stdin_pipe: true,
                stdout_pipe: true,
                stderr_pipe: false,
            },
            None,
        ),
        (
            "stderr-pipe",
            Layout {
                stdin_pipe: true,
                stdout_pipe: false,
                stderr_pipe: true,
            },
            None,
        ),
        ("json", STDIN_ONLY, Some("--json")),
    ] {
        let mut args = vec!["share", "delete", "media"];
        args.extend(extra);
        let c = run(
            tag,
            &Scenario {
                args: &args,
                layout,
                stdin: b"media\n",
                answer: None,
                mode: None,
            },
        );
        assert!(!c.screen.contains(PROMPT), "{tag}: {:?}", c.screen);
        assert_eq!(c.code, Some(6), "{tag}: {}", c.report);
        assert_eq!(c.report["shares"], serde_json::json!(["media"]), "{tag}");
        let said = format!(
            "{}{}",
            c.report["stdout"].as_str().unwrap_or(""),
            c.report["stderr"].as_str().unwrap_or("")
        );
        assert!(said.contains("token_missing"), "{tag}: {said}");
        if tag == "stdout-pipe" {
            assert!(c.stdout.contains("token_missing"), "{tag}: {}", c.stdout);
        }
    }
}

#[test]
fn conpty_approve_prompts_on_the_console() {
    let c = run(
        "approve",
        &Scenario {
            args: &[],
            layout: STDIN_ONLY,
            stdin: b"",
            answer: Some("media"),
            mode: Some("approve"),
        },
    );
    assert!(
        c.screen.contains("Type the name `media` to approve"),
        "{:?}",
        c.screen
    );
    assert_eq!(c.code, Some(0), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["approvals"], 1);
    assert_eq!(kinds(&c.report), ["chain_start", "approval"]);
}

/// `DETACHED_PROCESS` with piped stdio: no console at all, so the
/// controlled terminal cannot be opened (L2-00 Q2).
fn detached(tag: &str, args: &[&str], mode: Option<&str>) -> (i32, Value) {
    use std::os::windows::process::CommandExt;
    let state = state_dir(tag);
    let report = state.join("report.json");
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("exe"));
    cmd.args(["--exact", "conpty_child", "--nocapture", "--test-threads=1"])
        .creation_flags(0x0000_0008)
        .env(CHILD_ENV, "1")
        .env(ARGS_ENV, args.join("\u{1f}"))
        .env(REPORT_ENV, &report)
        .env("NASONE_STATE_DIR", &state)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(m) = mode {
        cmd.env(MODE_ENV, m);
    }
    let mut child = cmd.spawn().expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"media\n")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    let report: Value = std::fs::read_to_string(&report)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let _ = std::fs::remove_dir_all(&state);
    (out.status.code().unwrap_or(-1), report)
}

fn envelope(report: &Value) -> Value {
    report["stdout"]
        .as_str()
        .and_then(|s| s.lines().last())
        .and_then(|l| serde_json::from_str(l).ok())
        .unwrap_or(Value::Null)
}

#[test]
fn detached_process_has_no_controlled_terminal() {
    let (code, report) = detached("detached-delete", &["share", "delete", "media"], None);
    assert_eq!(code, 6, "{report}");
    assert_eq!(
        envelope(&report)["error"]["details"]["reason"],
        "token_missing"
    );
    assert_eq!(report["shares"], serde_json::json!(["media"]));

    let (code, report) = detached("detached-approve", &[], Some("approve"));
    assert_eq!(code, 6, "{report}");
    let env = envelope(&report);
    assert_eq!(env["error"]["code"], "E_CONFIRMATION_REQUIRED");
    assert_eq!(
        env["error"]["details"]["terminal"],
        "no_controlled_terminal"
    );
    assert_eq!(report["approvals"], 0);
}

// ---------------------------------------------------------------------------
// The real `nas` binary on the real mock (Astra D)
// ---------------------------------------------------------------------------

/// Console text without VT escape sequences.
fn strip_vt(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('[') => {
                for c in it.by_ref() {
                    if c.is_ascii_alphabetic() || c == '@' || c == '~' {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(c) = it.next() {
                    if c == '\u{7}' || (c == '\u{1b}' && it.next_if_eq(&'\\').is_some()) {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn nas_piped(state: &Path, args: &[&str]) -> Value {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_nas"))
        .args(args)
        .arg("--json")
        .env("NASONE_STATE_DIR", state)
        .env_remove("NASONE_PROFILE")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn nas");
    serde_json::from_slice(&out.stdout).expect("envelope")
}

#[test]
fn conpty_reanchor_on_the_real_mock_reports_the_written_break() {
    let state = support::temp_root("conpty-real-reanchor");
    std::fs::create_dir_all(&state).expect("mkdir");
    for args in [
        &["init", "--seed", "home-4bay"][..],
        &["share", "create", "a", "--volume", "volume1"],
        &["share", "create", "b", "--volume", "volume1"],
    ] {
        let env = nas_piped(&state, args);
        assert_eq!(env["ok"], true, "{env}");
    }
    // Alter the middle commit: the chain breaks at its successor.
    let audit = state.join("profiles").join("default").join("audit.jsonl");
    let mut bytes = std::fs::read(&audit).expect("audit");
    let second = bytes.iter().position(|b| *b == b'\n').expect("line") + 1;
    let pos = second
        + bytes[second..]
            .iter()
            .position(|b| *b == b'"')
            .expect("quote");
    bytes[pos + 1] ^= 1;
    std::fs::write(&audit, &bytes).expect("write");
    let v = nas_piped(&state, &["audit", "verify"]);
    assert_eq!(v["error"]["details"]["reason"], "audit_chain_broken", "{v}");

    let mut env: Vec<String> = std::env::vars()
        .filter(|(k, _)| !k.starts_with("NAS"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    env.push(format!("NASONE_STATE_DIR={}", state.display()));
    let cmdline = format!("\"{}\" audit reanchor", env!("CARGO_BIN_EXE_nas"));
    let mut pty = Pty::spawn(&cmdline, &env, STDIN_ONLY);
    let screen_rx = collect(pty.screen.take());
    let _stdout_rx = collect(pty.stdout.take());
    let _stderr_rx = collect(pty.stderr.take());
    drop(pty.stdin.take());
    let mut screen = String::new();
    let end = Instant::now() + Duration::from_secs(30);
    while !screen.contains("to reanchor") && Instant::now() < end {
        if let Ok(b) = screen_rx.recv_timeout(Duration::from_millis(100)) {
            screen.push_str(&String::from_utf8_lossy(&b));
        }
    }
    assert!(screen.contains("to reanchor"), "{screen:?}");
    let keys = pty.keys.as_mut().expect("keys");
    keys.write_all(b"default\r").expect("type");
    keys.flush().expect("flush");
    let code = pty.wait(60_000);
    std::thread::sleep(Duration::from_millis(300));
    while let Ok(b) = screen_rx.try_recv() {
        screen.push_str(&String::from_utf8_lossy(&b));
    }
    drop(pty);
    assert_eq!(code, Some(0), "{screen:?}");

    // The `break` recorded in the written `reanchor` line.
    let text = std::fs::read_to_string(&audit).expect("audit");
    let line: Value = text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .rfind(|l| l["kind"] == "reanchor")
        .expect("reanchor line");
    let written = &line["break"];
    assert!(written.is_object(), "{line}");
    // The reply's `break` block (before `preview_break`), whitespace-free
    // because the console may lay the columns out with cursor moves.
    let shown: String = strip_vt(&screen)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let brk = shown
        .rsplit_once("preview_break:")
        .map(|(before, _)| before)
        .and_then(|before| before.rsplit_once("break:").map(|(_, b)| b))
        .expect("break block in the reply");
    let obj = written.as_object().expect("object");
    assert_eq!(
        obj.keys().collect::<Vec<_>>(),
        ["offset", "reason", "seq"],
        "{written}"
    );
    let expected: String = obj
        .iter()
        .map(|(k, v)| match v {
            Value::Null => format!("{k}-"),
            Value::String(s) => format!("{k}{s}"),
            other => format!("{k}{other}"),
        })
        .collect();
    assert_eq!(brk, expected, "reply break vs written {written}");
    let _ = std::fs::remove_dir_all(&state);
}
