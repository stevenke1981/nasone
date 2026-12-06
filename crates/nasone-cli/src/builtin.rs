//! Built-in commands: `init`, `version`, and the `help` (L-02) and `doctor`
//! (L-03) hook points.
//!
//! `help` and `doctor` must work with broken configuration or state (ADR-001
//! G6): they never resolve the profile or open the backend here.

use std::io::Write;

use clap::Command;
use nasone_core::envelope::API_VERSION;
use nasone_core::error::NasError;
use nasone_core::registry::Risk;

use crate::json::{Json, obj};
use crate::{Output, Session};

/// Envelope capability of `nas init`.
pub const CAP_INIT: &str = "cli.init";
/// Envelope capability of `nas version`.
pub const CAP_VERSION: &str = "cli.version";
/// Envelope capability of `nas help`.
pub const CAP_HELP: &str = "cli.help";
/// Envelope capability of `nas doctor` until L-03 routes it to `doctor.run`.
pub const CAP_DOCTOR: &str = "cli.doctor";

/// `nas version` / `nas --version`.
pub(crate) fn version(s: &Session<'_, '_>) -> Output {
    let data = obj([
        ("name", Json::from("nas")),
        ("version", Json::from(env!("CARGO_PKG_VERSION"))),
        ("api_version", Json::from(API_VERSION)),
    ]);
    s.success(CAP_VERSION, data, None)
}

fn not_yet(what: &str, task: &str) -> NasError {
    NasError::unsupported(format!("`nas {what}` is not implemented yet"))
        .with_detail("task", task)
        .with_hint(format!("`nas {what}` lands with task {task}"))
}

/// `nas help [topic...]` and `--help`. HOOK: L-02 replaces this with the
/// catalog-based help. In human mode it prints clap's help for the topic.
pub(crate) fn help(s: &Session<'_, '_>, cmd: &Command, topic: &[String]) -> Output {
    if s.json_mode {
        return s.failure(CAP_HELP, not_yet("help", "L-02"));
    }
    let mut target = cmd.clone();
    for word in topic {
        match target.find_subcommand(word) {
            Some(sub) => target = sub.clone(),
            None => break,
        }
    }
    Output::Text {
        stdout: target.render_long_help().to_string(),
        code: 0,
    }
}

/// `nas doctor` (without a subcommand). HOOK: L-03 routes this to the
/// `doctor.run` capability with exit codes 20/21.
pub(crate) fn doctor(s: &Session<'_, '_>) -> Output {
    s.failure(CAP_DOCTOR, not_yet("doctor", "L-03"))
}

/// `nas init --seed <seed>`: the only path that creates state.
pub(crate) fn init(s: &mut Session<'_, '_>, seed: &str, err: &mut dyn Write) -> Output {
    if s.globals.input.is_some() {
        return s.failure(
            CAP_INIT,
            NasError::usage("`nas init` does not accept --input")
                .with_detail("field", "--input")
                .with_hint("use `nas init --seed <empty|home-4bay>`"),
        );
    }
    if s.globals.dry_run {
        return s.failure(
            CAP_INIT,
            NasError::validation("`nas init` does not support --dry-run")
                .with_detail("field", "dry_run")
                .with_detail("reason", "dry_run_not_supported"),
        );
    }
    let (state_dir, resolved) = match s.resolve() {
        Ok(r) => r,
        Err(e) => return s.failure(CAP_INIT, e),
    };
    s.profile_name = resolved.profile.name.clone();
    if let Some(cause) = resolved.config_error {
        let _ = writeln!(err, "nas: warning: {}", cause.message);
        return s.failure(
            CAP_INIT,
            NasError::config("cannot initialize while config.toml is invalid")
                .with_detail("cause", cause.message.as_str())
                .with_hint("fix config.toml; see `nas doctor`"),
        );
    }
    if resolved.profile.max_risk < Risk::Write {
        return s.failure(
            CAP_INIT,
            NasError::permission_denied(format!(
                "profile `{}` is read-only and cannot initialize state",
                resolved.profile.name
            ))
            .with_detail("profile", resolved.profile.name.as_str())
            .with_detail("max_risk", resolved.profile.max_risk.as_str()),
        );
    }
    let backend = match s.rt.compose.backend(&state_dir, &resolved.profile.name) {
        Ok(b) => b,
        Err(e) => return s.failure(CAP_INIT, e),
    };
    match backend.init(seed) {
        Ok(revision) => {
            let data = obj([
                ("state_dir", Json::from(state_dir.display().to_string())),
                ("profile", Json::from(resolved.profile.name.as_str())),
                ("seed", Json::from(seed)),
                ("revision", Json::from(revision)),
            ]);
            s.success(CAP_INIT, data, Some(revision))
        }
        Err(e) => s.failure(CAP_INIT, e),
    }
}
