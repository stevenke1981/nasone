//! The test approver (ADR-002 §9): `nas approve <token>` driven by a scripted
//! controlled-terminal stand-in, so acceptance tests can approve high-risk
//! plans without a human and without any non-terminal approval path in `nas`
//! or `nas-mcp`.
//!
//! Compiled into two places only: the `approve_for_test` example (what
//! `cargo xtask approve-for-test` runs) and the tests that check it. It is
//! never part of a product binary.
//!
//! It refuses unless ALL of these hold ([`Refusal`]):
//! 1. the backend is the mock (`backend_info().kind == "mock"`);
//! 2. `NASONE_TEST_ROOT` is set and non-empty;
//! 3. the state dir exists;
//! 4. the state dir is strictly inside the system temp dir (after resolving
//!    symlinks/junctions and `..`);
//! 5. the state dir equals `NASONE_TEST_ROOT` (both resolved).
//!
//! The environment of the approving run is built here from nothing: no
//! `NASONE_STATE_DIR`, `NASONE_PROFILE`, `NASONE_YES`; only the user name.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

use nasone_cli::{Compose, Runtime, Terminal, run};

/// The environment variable naming the one directory tests may approve in.
pub const TEST_ROOT_ENV: &str = "NASONE_TEST_ROOT";

/// Why the approver refused to run. Nothing was read or written.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    NotMockBackend(String),
    TestRootUnset,
    StateDirMissing(PathBuf),
    OutsideTempDir {
        state_dir: PathBuf,
        temp_dir: PathBuf,
    },
    NotTestRoot {
        state_dir: PathBuf,
        test_root: PathBuf,
    },
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotMockBackend(k) => write!(f, "the backend is `{k}`, not the mock"),
            Self::TestRootUnset => write!(f, "{TEST_ROOT_ENV} is not set"),
            Self::StateDirMissing(p) => write!(f, "state dir {} does not exist", p.display()),
            Self::OutsideTempDir {
                state_dir,
                temp_dir,
            } => write!(
                f,
                "state dir {} is not inside the system temp dir {}",
                state_dir.display(),
                temp_dir.display()
            ),
            Self::NotTestRoot {
                state_dir,
                test_root,
            } => write!(
                f,
                "state dir {} is not {TEST_ROOT_ENV} ({})",
                state_dir.display(),
                test_root.display()
            ),
        }
    }
}

/// The ambient facts the preconditions are checked against.
pub struct Context<'a> {
    /// Value of `NASONE_TEST_ROOT`.
    pub test_root: Option<&'a OsStr>,
    /// The system temp dir.
    pub temp_dir: &'a Path,
    /// The only backend kind allowed: `"mock"` for the real tool.
    pub allowed_backend: &'a str,
}

/// What to approve.
pub struct Request<'a> {
    pub state_dir: &'a Path,
    pub profile: Option<&'a str>,
    pub token: &'a str,
}

/// The `nas approve` run.
#[derive(Debug)]
pub struct Outcome {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
    /// What the scripted terminal showed and answered.
    pub transcript: String,
}

/// Checks every precondition; returns the resolved state dir.
pub fn check(ctx: &Context<'_>, backend_kind: &str, state_dir: &Path) -> Result<PathBuf, Refusal> {
    if backend_kind != ctx.allowed_backend {
        return Err(Refusal::NotMockBackend(backend_kind.to_owned()));
    }
    let test_root = match ctx.test_root {
        Some(r) if !r.is_empty() => PathBuf::from(r),
        _ => return Err(Refusal::TestRootUnset),
    };
    let resolved = std::fs::canonicalize(state_dir)
        .map_err(|_| Refusal::StateDirMissing(state_dir.to_path_buf()))?;
    let temp = std::fs::canonicalize(ctx.temp_dir).unwrap_or_else(|_| ctx.temp_dir.to_path_buf());
    if resolved == temp || !resolved.starts_with(&temp) {
        return Err(Refusal::OutsideTempDir {
            state_dir: resolved,
            temp_dir: temp,
        });
    }
    match std::fs::canonicalize(&test_root) {
        Ok(r) if r == resolved => Ok(resolved),
        _ => Err(Refusal::NotTestRoot {
            state_dir: resolved,
            test_root,
        }),
    }
}

/// A terminal that "types" the name the approval prompt asks for: it reads
/// the name out of ``Type the name `X` ...`` once and answers it once.
struct Scripted {
    shown: std::sync::Arc<std::sync::Mutex<String>>,
    answers: VecDeque<String>,
}

impl Terminal for Scripted {
    fn show(&mut self, text: &str) -> std::io::Result<()> {
        let mut shown = self.shown.lock().expect("transcript");
        shown.push_str(text);
        if let Some(rest) = text.split("Type the name `").nth(1)
            && let Some(name) = rest.split('`').next()
        {
            self.answers.push_back(name.to_owned());
        }
        Ok(())
    }

    fn read_line(&mut self) -> std::io::Result<Option<String>> {
        let line = self.answers.pop_front();
        if let Some(l) = &line {
            let mut shown = self.shown.lock().expect("transcript");
            shown.push_str(l);
            shown.push('\n');
        }
        Ok(line)
    }
}

/// Runs `nas approve <token>` against `compose` after the checks. The `nas`
/// run sees a clean environment, a terminal stderr and the scripted terminal.
pub fn approve(
    compose: &dyn Compose,
    ctx: &Context<'_>,
    req: &Request<'_>,
) -> Result<Outcome, Refusal> {
    let state_dir = check(ctx, compose.backend_info().kind, req.state_dir)?;
    let user: Vec<(&str, OsString)> = ["USERNAME", "USER"]
        .into_iter()
        .filter_map(|k| std::env::var_os(k).map(|v| (k, v)))
        .collect();
    let env = move |k: &str| user.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
    let shown = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let term_shown = shown.clone();
    let open = move || -> std::io::Result<Box<dyn Terminal>> {
        Ok(Box::new(Scripted {
            shown: term_shown.clone(),
            answers: VecDeque::new(),
        }))
    };
    let mut stdin: &[u8] = b"";
    let mut rt = Runtime {
        env: &env,
        stdout_is_terminal: true,
        stderr_is_terminal: true,
        stdin: &mut stdin,
        compose,
        terminal: &open,
    };
    let mut argv: Vec<OsString> = vec!["nas".into(), "--state-dir".into(), state_dir.into()];
    if let Some(p) = req.profile {
        argv.extend(["--profile".into(), p.into()]);
    }
    argv.extend(["approve".into(), req.token.into()]);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = run(argv, &mut rt, &mut out, &mut err);
    let transcript = shown.lock().expect("transcript").clone();
    Ok(Outcome {
        code,
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
        transcript,
    })
}
