//! Self-tests of the stdio harness (ADR-002 §9 harness item 1): the stdout
//! reader waits for EOF inside the same deadline as the process exit, checks
//! the last line (it must end with LF) and tells an I/O error from EOF.
//!
//! The child is a tiny shell/PowerShell one-liner, so no product binary is
//! involved.

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use common::McpProc;

/// A child that runs `script` (writes to stdout) and exits.
fn child(script_win: &str, script_unix: &str) -> McpProc {
    if cfg!(windows) {
        McpProc::spawn("powershell", &["-NoProfile", "-Command", script_win])
    } else {
        McpProc::spawn("sh", &["-c", script_unix])
    }
}

fn panic_text(r: std::thread::Result<std::process::ExitStatus>) -> String {
    let e = r.expect_err("harness must fail");
    e.downcast_ref::<String>()
        .cloned()
        .or_else(|| e.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_default()
}

#[test]
fn clean_eof_with_complete_lines_passes() {
    let mut p = child(
        "[Console]::Out.Write('{'+'}'+[char]10)",
        "printf '{}\n'",
    );
    let st = p.close_and_wait_exit();
    assert!(st.success());
    assert_eq!(p.seen.len(), 1);
}

#[test]
fn a_last_line_without_lf_fails() {
    let mut p = child("[Console]::Out.Write('{'+'}')", "printf '{}'");
    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| p.close_and_wait_exit())));
    assert!(msg.contains("trailing newline"), "{msg}");
}

#[test]
fn stdout_that_never_reaches_eof_fails_within_the_deadline() {
    // The child keeps running (and keeps stdout open) after stdin EOF.
    let mut p = child("Start-Sleep -Seconds 30", "sleep 30");
    let t = std::time::Instant::now();
    let msg = panic_text(catch_unwind(AssertUnwindSafe(|| p.close_and_wait_exit())));
    assert!(msg.contains("did not reach EOF"), "{msg}");
    assert!(t.elapsed() < std::time::Duration::from_secs(8));
}

#[test]
fn eof_before_the_response_is_reported_as_closed_stdout() {
    let mut p = child("exit 0", "exit 0");
    let r = catch_unwind(AssertUnwindSafe(|| {
        p.request("ping", serde_json::json!({}));
        std::process::ExitStatus::default()
    }));
    let msg = panic_text(r);
    assert!(msg.contains("stdout closed"), "{msg}");
}
