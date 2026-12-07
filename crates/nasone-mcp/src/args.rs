//! Startup flags of `nas-mcp` (ADR-001 §4.2, ADR-002 §4.5, §9): `--profile`,
//! `--state-dir`, `--max-risk <read|write|destructive|admin>` (default
//! `write`) and `--approval <ledger|elicitation>` (default `ledger`).
//!
//! Parsed by hand: the crate has no CLI-parser dependency and the surface is
//! four flags plus `--help`/`--version`.

use std::ffi::OsString;
use std::path::PathBuf;

use nasone_core::policy::{DEFAULT_PROFILE, PROFILE_ENV};
use nasone_core::registry::Risk;

/// Usage text printed by `--help` (to stderr).
pub const USAGE: &str = "\
nas-mcp: NASone MCP server over stdio

USAGE:
    nas-mcp [--profile <name>] [--state-dir <path>] [--max-risk <level>] [--approval <mode>]

OPTIONS:
    --profile <name>       Policy profile [env: NASONE_PROFILE] [default: default]
    --state-dir <path>     State root [env: NASONE_STATE_DIR]
    --max-risk <level>     Highest risk exposed and allowed:
                           read | write | destructive | admin [default: write]
    --approval <mode>      Where the human approval of a high-risk plan token comes from:
                             ledger       only `nas approve <token>` run by a human at a
                                          terminal (the approval ledger) [default]
                             elicitation  also ask the human through the MCP client
                                          (elicitation/create) during the call that redeems
                                          the token, if the client declares form
                                          elicitation; needs --max-risk destructive or admin
    -h, --help             Print this help
    -V, --version          Print the version

High-risk (destructive/admin) tools need three steps: call with `dry_run: true`
to get `plan.confirmation.token`; a human approves it; call again with
`confirm_token`. A declined, cancelled, timed-out or unanswered elicitation
never approves and is never re-sent: the call returns E_CONFIRMATION_REQUIRED
(`approval_pending`).

Limits: no daemon; `nas` and `nas-mcp` read and write the state directory as
the same OS account. Plan tokens and approvals bind agents that go through
these two front ends only. A program running as the same account can read the
key, rewrite the state or answer prompts in place of a human; the client name
reported over MCP does not authenticate a person, and a positive elicitation
answer only means that client said it was confirmed.
";

/// Source of the human approval of high-risk plan tokens (ADR-002 §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApprovalMode {
    /// Only the approval ledger (`nas approve <token>` at a terminal).
    #[default]
    Ledger,
    /// The ledger, plus MCP elicitation inside the redeeming `tools/call`.
    Elicitation,
}

impl ApprovalMode {
    /// Flag value (`"ledger"`, `"elicitation"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            ApprovalMode::Ledger => "ledger",
            ApprovalMode::Elicitation => "elicitation",
        }
    }

    /// Parses a flag value.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "ledger" => Some(ApprovalMode::Ledger),
            "elicitation" => Some(ApprovalMode::Elicitation),
            _ => None,
        }
    }
}

impl std::fmt::Display for ApprovalMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parsed startup options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Profile name (flag, then `NASONE_PROFILE`, then `default`).
    pub profile: String,
    /// `--state-dir`, if given (`NASONE_STATE_DIR` is resolved later).
    pub state_dir: Option<PathBuf>,
    /// Process `--max-risk`.
    pub max_risk: Risk,
    /// `--approval`.
    pub approval: ApprovalMode,
}

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Run the server.
    Serve(Options),
    /// Print help and exit 0.
    Help,
    /// Print the version and exit 0.
    Version,
}

/// Parses `args` (without the program name). `env` looks up environment
/// variables. Errors are usage messages (exit code 2).
pub fn parse<I>(args: I, env: &dyn Fn(&str) -> Option<OsString>) -> Result<Command, String>
where
    I: IntoIterator<Item = OsString>,
{
    let mut profile: Option<String> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut max_risk: Option<Risk> = None;
    let mut approval: Option<ApprovalMode> = None;
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        let arg = arg
            .into_string()
            .map_err(|a| format!("argument is not valid UTF-8: {a:?}"))?;
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(v.to_owned())),
            _ => (arg.clone(), None),
        };
        let mut value = |name: &str| -> Result<OsString, String> {
            match &inline {
                Some(v) => Ok(OsString::from(v)),
                None => it.next().ok_or_else(|| format!("{name} needs a value")),
            }
        };
        match flag.as_str() {
            "-h" | "--help" if inline.is_none() => return Ok(Command::Help),
            "-V" | "--version" if inline.is_none() => return Ok(Command::Version),
            "--profile" => {
                let v = value("--profile")?
                    .into_string()
                    .map_err(|_| "--profile is not valid UTF-8".to_owned())?;
                set_once(&mut profile, v, "--profile")?;
            }
            "--state-dir" => {
                let v = PathBuf::from(value("--state-dir")?);
                set_once(&mut state_dir, v, "--state-dir")?;
            }
            "--max-risk" => {
                let v = value("--max-risk")?;
                let r = v.to_str().and_then(Risk::parse).ok_or_else(|| {
                    format!(
                        "--max-risk must be `read`, `write`, `destructive` or `admin`, got {v:?}"
                    )
                })?;
                set_once(&mut max_risk, r, "--max-risk")?;
            }
            "--approval" => {
                let v = value("--approval")?;
                let m = v.to_str().and_then(ApprovalMode::parse).ok_or_else(|| {
                    format!("--approval must be `ledger` or `elicitation`, got {v:?}")
                })?;
                set_once(&mut approval, m, "--approval")?;
            }
            other => return Err(format!("unexpected argument `{other}`")),
        }
    }
    let profile = profile
        .or_else(|| {
            env(PROFILE_ENV)
                .and_then(|v| v.into_string().ok())
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
    let max_risk = max_risk.unwrap_or(Risk::Write);
    let approval = approval.unwrap_or_default();
    if approval == ApprovalMode::Elicitation && !max_risk.is_high() {
        return Err(format!(
            "--approval elicitation approves destructive/admin plan tokens, but --max-risk \
             {max_risk} allows none; add --max-risk destructive or --max-risk admin"
        ));
    }
    Ok(Command::Serve(Options {
        profile,
        state_dir,
        max_risk,
        approval,
    }))
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{name} given more than once"));
    }
    *slot = Some(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str]) -> Result<Command, String> {
        parse(args.iter().map(OsString::from), &|_| None)
    }

    fn opts(args: &[&str]) -> Options {
        match run(args).expect("parses") {
            Command::Serve(o) => o,
            other => panic!("expected serve, got {other:?}"),
        }
    }

    #[test]
    fn defaults() {
        let o = opts(&[]);
        assert_eq!(o.profile, "default");
        assert_eq!(o.state_dir, None);
        assert_eq!(o.max_risk, Risk::Write);
        assert_eq!(o.approval, ApprovalMode::Ledger);
    }

    #[test]
    fn max_risk_accepts_every_level() {
        for r in Risk::ALL {
            assert_eq!(opts(&["--max-risk", r.as_str()]).max_risk, r);
        }
    }

    #[test]
    fn approval_modes() {
        assert_eq!(
            opts(&["--approval", "ledger"]).approval,
            ApprovalMode::Ledger
        );
        let o = opts(&["--max-risk", "destructive", "--approval=elicitation"]);
        assert_eq!(o.approval, ApprovalMode::Elicitation);
        assert_eq!(o.max_risk, Risk::Destructive);
        assert_eq!(
            opts(&["--approval", "elicitation", "--max-risk", "admin"]).approval,
            ApprovalMode::Elicitation
        );
        for bad in [
            &["--approval"][..],
            &["--approval", "terminal"],
            &["--approval", "Ledger"],
            &["--approval", ""],
            &["--approval", "ledger", "--approval", "ledger"],
            // Elicitation approves high-risk tokens only.
            &["--approval", "elicitation"],
            &["--approval", "elicitation", "--max-risk", "write"],
            &["--approval", "elicitation", "--max-risk", "read"],
        ] {
            assert!(run(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn usage_documents_the_flags() {
        for needle in [
            "--approval <mode>",
            "ledger",
            "elicitation",
            "[default]",
            "read | write | destructive | admin",
            "nas approve <token>",
            "approval_pending",
            "same OS account",
        ] {
            assert!(USAGE.contains(needle), "USAGE lacks {needle:?}");
        }
    }

    #[test]
    fn flags_with_space_or_equals() {
        let o = opts(&[
            "--profile",
            "p1",
            "--state-dir=/tmp/x",
            "--max-risk",
            "read",
        ]);
        assert_eq!(o.profile, "p1");
        assert_eq!(o.state_dir, Some(PathBuf::from("/tmp/x")));
        assert_eq!(o.max_risk, Risk::Read);
        assert_eq!(opts(&["--max-risk=write"]).max_risk, Risk::Write);
    }

    #[test]
    fn profile_from_env_when_no_flag() {
        let env = |k: &str| (k == PROFILE_ENV).then(|| OsString::from("envp"));
        let Ok(Command::Serve(o)) = parse(Vec::<OsString>::new(), &env) else {
            panic!("serve expected");
        };
        assert_eq!(o.profile, "envp");
        let Ok(Command::Serve(o)) = parse(vec![OsString::from("--profile=flag")], &env) else {
            panic!("serve expected");
        };
        assert_eq!(o.profile, "flag");
    }

    #[test]
    fn rejects_bad_input() {
        for bad in [
            &["--max-risk", "Admin"][..],
            &["--max-risk", "all"],
            &["--max-risk"],
            &["--profile"],
            &["--bogus"],
            &["init"],
            &["--profile", "a", "--profile", "b"],
        ] {
            assert!(run(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn help_and_version() {
        assert_eq!(run(&["--help"]), Ok(Command::Help));
        assert_eq!(run(&["-V"]), Ok(Command::Version));
    }
}
