//! The test approver behind `cargo xtask approve-for-test` (ADR-002 §9).
//!
//! `approve_for_test --state-dir <dir> [--profile <name>] <token>` links the
//! CLI's approval code (`nasone_cli::run`, the `nas approve` command) and
//! answers its prompt with a scripted terminal stand-in. It exists only as a
//! cargo example (never installed, not part of `nas` or `nas-mcp`) and
//! refuses unless the backend is the mock, `NASONE_TEST_ROOT` is set, and
//! the state dir is inside the system temp dir and equal to
//! `NASONE_TEST_ROOT`. See `tests/support/approver.rs`.

#[path = "../tests/support/approver.rs"]
mod approver;

use std::path::PathBuf;
use std::process::ExitCode;

use nasone_cli::Production;
use nasone_cli::compose::Compose;

const USAGE: &str = "usage: approve_for_test --state-dir <dir> [--profile <name>] <token>";

fn main() -> ExitCode {
    let mut state_dir = None;
    let mut profile = None;
    let mut token = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--state-dir" => state_dir = args.next().map(PathBuf::from),
            "--profile" => profile = args.next(),
            t if !t.starts_with("--") && token.is_none() => token = Some(t.to_owned()),
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
    }
    let (Some(state_dir), Some(token)) = (state_dir, token) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let test_root = std::env::var_os(approver::TEST_ROOT_ENV);
    let temp = std::env::temp_dir();
    let ctx = approver::Context {
        test_root: test_root.as_deref(),
        temp_dir: &temp,
        allowed_backend: "mock",
    };
    let req = approver::Request {
        state_dir: &state_dir,
        profile: profile.as_deref(),
        token: &token,
    };
    let production = Production::default();
    debug_assert_eq!(production.backend_info().kind, "mock");
    match approver::approve(&production, &ctx, &req) {
        Ok(o) => {
            print!("{}", o.stdout);
            eprint!("{}", o.stderr);
            ExitCode::from(u8::try_from(o.code).unwrap_or(1))
        }
        Err(refusal) => {
            eprintln!("approve-for-test refused: {refusal}");
            ExitCode::from(3)
        }
    }
}
