//! L3-02, ADR-003 gate J10 (CLI part), under a Windows pseudo console: the
//! terminal prompt and `nas approve` show the same complete, ordered
//! `summary.facts` of the MAC-verified token (`storage.pool.repair` on the v3
//! mock; X3-01b enabled it, and `x301b.rs` `conpty::j10_*` checks all four
//! destructive capabilities against the token's own facts).
#![cfg(windows)]

mod acc;

use acc::high::ADMIN;
use acc::pty::{STDIN_PIPE, run_nas_cols};

/// Wide enough that no fact line wraps: every line is compared whole.
const COLS: i16 = 400;
use acc::{Root, nas};

/// The screen without VT control sequences (CSI and OSC): the pseudo console
/// interleaves cursor moves and window-title updates at arbitrary points.
fn strip_vt(screen: &str) -> String {
    let mut out = String::new();
    let mut it = screen.chars();
    while let Some(c) = it.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('[') => {
                for n in it.by_ref() {
                    if n.is_ascii_alphabetic() || n == '~' {
                        break;
                    }
                }
            }
            Some(']') => {
                for n in it.by_ref() {
                    if n == '\u{7}' {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// The numbered fact lines of a rendered screen: every line of the form
/// `<n>. <key>: <value>` after the `details (` header, whole (the console is
/// 400 columns wide, so no line wraps).
fn fact_lines(screen: &str) -> Vec<String> {
    strip_vt(screen)
        .lines()
        .map(|l| l.trim().trim_end_matches('\r'))
        .skip_while(|l| !l.contains("details ("))
        .skip(1)
        .filter(|l| {
            l.split_once(". ")
                .is_some_and(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
        })
        .map(str::to_owned)
        .collect()
}

#[test]
fn j10_the_prompt_and_nas_approve_show_the_same_facts_for_pool_repair() {
    let root = Root::new("l302-j10");
    root.config(ADMIN);
    let init = nas(&root.state(), &["init", "--seed", "home-4bay-degraded"]);
    assert_eq!(init.code, 0, "{}", init.env);
    let args = ["storage", "pool", "repair", "pool1", "--disk", "disk4"];
    // The facts of the token this process signs, shown at the prompt.
    let prompted = run_nas_cols(
        &root.state(),
        &args,
        STDIN_PIPE,
        b"",
        Some("pool1"),
        &[],
        COLS,
    );
    assert!(prompted.prompted(), "{:?}", prompted.screen);
    let at_prompt = fact_lines(&prompted.screen);
    assert!(!at_prompt.is_empty(), "no facts: {:?}", prompted.screen);
    // The same plan approved with `nas approve` (a fresh state: the repair
    // above started a Job).
    let root2 = Root::new("l302-j10b");
    root2.config(ADMIN);
    assert_eq!(
        nas(&root2.state(), &["init", "--seed", "home-4bay-degraded"]).code,
        0
    );
    let mut dry = vec!["--dry-run", "--json"];
    dry.splice(0..0, args);
    let plan = nas(&root2.state(), &dry);
    let token = plan.env["plan"]["confirmation"]["token"]
        .as_str()
        .expect("token")
        .to_owned();
    let approved = run_nas_cols(
        &root2.state(),
        &["approve", &token],
        STDIN_PIPE,
        b"",
        Some("pool1"),
        &[],
        COLS,
    );
    assert_eq!(fact_lines(&approved.screen), at_prompt);
}
