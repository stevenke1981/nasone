//! Built-in commands: `init`, `version` and the `doctor` fallback. (`help`
//! lives in [`crate::help`].)

use std::io::Write;

use nasone_core::backend::WriteError;
use nasone_core::envelope::API_VERSION;
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::registry::Risk;

use crate::compose::MaintenanceRequest;

use crate::json::{Json, obj};
use crate::{Output, Session};

/// Envelope capability of `nas init`.
pub const CAP_INIT: &str = "cli.init";
/// Envelope capability of `nas version`.
pub const CAP_VERSION: &str = "cli.version";
/// Envelope capability of `nas doctor` when `doctor.run` is not registered.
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

/// `nas doctor` when no `doctor.run` capability is registered (the registry
/// failed to build); the registry error is reported by the caller.
pub(crate) fn doctor(s: &Session<'_, '_>, registry_error: Option<NasError>) -> Output {
    s.failure(
        CAP_DOCTOR,
        registry_error.unwrap_or_else(|| {
            NasError::unsupported("`doctor.run` is not registered")
                .with_hint("this is a bug; the capability registry is incomplete")
        }),
    )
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
    let request = MaintenanceRequest {
        request_id: s.request_id(),
        actor: s.actor(),
    };
    let maintenance = match s
        .rt
        .compose
        .maintenance(&state_dir, &resolved.profile.name, &request)
    {
        Ok(m) => m,
        Err(e) => return s.failure(CAP_INIT, e),
    };
    // v2 init: state, `chain_start`, then the key (ADR-002 §7). A backend
    // that answers E_UNSUPPORTED (the production mock until v2 writes work,
    // see `compose::MockMaintenance`) keeps the first-batch init.
    let result = match maintenance.init_v2(seed) {
        Err(WriteError::Uncommitted(e)) if e.code == ErrorCode::Unsupported => {
            match s.rt.compose.backend(&state_dir, &resolved.profile.name) {
                Ok(b) => b.init(seed),
                Err(e) => Err(e),
            }
        }
        Err(WriteError::Uncommitted(e)) => Err(e),
        Err(WriteError::Committed { revision, source }) => Err(NasError::partial(
            format!(
                "state created at revision {revision}, then a follow-up step failed: {}",
                source.message
            ),
            revision,
            &request.request_id,
        )
        .with_detail(
            "cause",
            serde_json::to_value(&source).unwrap_or(Json::Null),
        )
        .with_hint(
            "do not run `nas init` again; if the key is missing run `nas key rotate` at a              terminal (see `nas doctor`)",
        )),
        Ok(revision) => Ok(revision),
    };
    match result {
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
