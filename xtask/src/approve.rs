//! `cargo xtask approve-for-test` (ADR-002 §9): the trusted test approver.
//!
//! It runs the CLI's approval code with a scripted terminal stand-in. The code
//! lives in `crates/nasone-cli/examples/approve_for_test.rs` (an example of
//! nasone-cli, so the manifest of xtask needs no dependency on it); this
//! command forwards to it. All refusal rules are enforced there, in one place:
//! backend is the mock, `NASONE_TEST_ROOT` is set, and the state dir is inside
//! the system temp dir and equal to `NASONE_TEST_ROOT`.

use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

pub const USAGE: &str =
    "usage: cargo xtask approve-for-test --state-dir <dir> [--profile <name>] <token>";

/// Arguments the approver accepts; anything else is refused before cargo runs.
pub fn validate(args: &[String]) -> Result<(), String> {
    let (mut state_dir, mut token, mut it) = (false, false, args.iter());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--state-dir" if !state_dir && it.next().is_some() => state_dir = true,
            "--profile" if it.next().is_some() => {}
            t if !t.starts_with("--") && !token => token = true,
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }
    if state_dir && token {
        Ok(())
    } else {
        Err("--state-dir and a token are required".into())
    }
}

pub fn run(root: &Path, args: &[String]) -> ExitCode {
    if let Err(e) = validate(args) {
        eprintln!("xtask approve-for-test: {e}\n{USAGE}");
        return ExitCode::from(2);
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let status = Command::new(cargo)
        .current_dir(root)
        .args(["run", "--locked", "--quiet", "-p", "nasone-cli"])
        .args(["--example", "approve_for_test", "--"])
        .args(args)
        .stdin(Stdio::null())
        .status();
    match status {
        Ok(s) => ExitCode::from(u8::try_from(s.code().unwrap_or(1)).unwrap_or(1)),
        Err(e) => {
            eprintln!("xtask approve-for-test: cannot run cargo: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::validate;

    fn v(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn needs_state_dir_and_token() {
        assert!(validate(&v(&["--state-dir", "d", "nt1.x"])).is_ok());
        assert!(validate(&v(&["--state-dir", "d", "--profile", "p", "nt1.x"])).is_ok());
        assert!(validate(&v(&["nt1.x"])).is_err());
        assert!(validate(&v(&["--state-dir", "d"])).is_err());
        assert!(validate(&v(&["--state-dir", "d", "a", "b"])).is_err());
        assert!(validate(&v(&["--state-dir", "d", "--yes", "t"])).is_err());
        assert!(validate(&v(&["--state-dir"])).is_err());
    }
}
