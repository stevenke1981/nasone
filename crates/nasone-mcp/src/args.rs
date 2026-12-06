//! Startup flags of `nas-mcp` (ADR-001 §4.2): `--profile`, `--state-dir`,
//! `--max-risk <read|write>` (default `write`).
//!
//! Parsed by hand: the crate has no CLI-parser dependency and the surface is
//! three flags plus `--help`/`--version`.

use std::ffi::OsString;
use std::path::PathBuf;

use nasone_core::policy::{DEFAULT_PROFILE, PROFILE_ENV};
use nasone_core::registry::Risk;

/// Usage text printed by `--help` (to stderr).
pub const USAGE: &str = "\
nas-mcp: NASone MCP server over stdio

USAGE:
    nas-mcp [--profile <name>] [--state-dir <path>] [--max-risk <read|write>]

OPTIONS:
    --profile <name>       Policy profile [env: NASONE_PROFILE] [default: default]
    --state-dir <path>     State root [env: NASONE_STATE_DIR]
    --max-risk <level>     Highest risk exposed and allowed: read | write [default: write]
    -h, --help             Print this help
    -V, --version          Print the version
";

/// Parsed startup options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Profile name (flag, then `NASONE_PROFILE`, then `default`).
    pub profile: String,
    /// `--state-dir`, if given (`NASONE_STATE_DIR` is resolved later).
    pub state_dir: Option<PathBuf>,
    /// Process `--max-risk`.
    pub max_risk: Risk,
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
                let r = match v.to_str() {
                    Some("read") => Risk::Read,
                    Some("write") => Risk::Write,
                    _ => {
                        return Err(format!("--max-risk must be `read` or `write`, got {v:?}"));
                    }
                };
                set_once(&mut max_risk, r, "--max-risk")?;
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
    Ok(Command::Serve(Options {
        profile,
        state_dir,
        max_risk: max_risk.unwrap_or(Risk::Write),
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
            &["--max-risk", "destructive"][..],
            &["--max-risk", "admin"],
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
