//! Policy profiles, the per-dispatch policy decision (ADR-001 §5.1), state
//! directory resolution and name validation (ADR-001 §6).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, NasError};
use crate::registry::Risk;

/// Name of the built-in default profile.
pub const DEFAULT_PROFILE: &str = "default";
/// Name of the built-in read-only profile.
pub const READ_ONLY_PROFILE: &str = "readonly";
/// Environment variable for `--state-dir`.
pub const STATE_DIR_ENV: &str = "NASONE_STATE_DIR";
/// Environment variable for `--profile`.
pub const PROFILE_ENV: &str = "NASONE_PROFILE";
/// Configuration file name under the state dir.
pub const CONFIG_FILE: &str = "config.toml";
/// Maximum length of profile and share names.
pub const NAME_MAX_LEN: usize = 32;

// ---------------------------------------------------------------------------
// Profiles
// ---------------------------------------------------------------------------

/// A policy profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Profile name.
    pub name: String,
    /// Highest risk the profile allows.
    pub max_risk: Risk,
    /// Capability-id globs that are allowed.
    pub allow: Vec<String>,
    /// Capability-id globs that are denied (deny wins over allow).
    pub deny: Vec<String>,
}

impl Profile {
    /// Built-in `default`: `max_risk = write`, allow everything.
    pub fn builtin_default() -> Self {
        Self {
            name: DEFAULT_PROFILE.to_owned(),
            max_risk: Risk::Write,
            allow: vec!["*".to_owned()],
            deny: Vec::new(),
        }
    }

    /// Built-in read-only profile named `name` (`max_risk = read`, allow
    /// everything). Also used as the fallback when the config fails to parse.
    pub fn builtin_read_only(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            max_risk: Risk::Read,
            allow: vec!["*".to_owned()],
            deny: Vec::new(),
        }
    }

    /// First `deny` pattern matching `id`, if any.
    pub fn denying_pattern(&self, id: &str) -> Option<&str> {
        self.deny
            .iter()
            .find(|p| glob_match(p, id))
            .map(String::as_str)
    }

    /// Whether some `allow` pattern matches `id` and no `deny` pattern does.
    pub fn permits(&self, id: &str) -> bool {
        self.denying_pattern(id).is_none() && self.allow.iter().any(|p| glob_match(p, id))
    }
}

/// Glob match on capability ids: `*` matches any sequence of characters,
/// including `.` (so `share.*` matches `share.create` and
/// `share.permission.get`, and `*` matches everything); every other character
/// matches itself.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

/// Checks a capability glob: `[a-z0-9_.*]`, non-empty.
pub fn validate_glob(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("pattern is empty".into());
    }
    if pattern
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'*'))
    {
        Ok(())
    } else {
        Err(format!("pattern `{pattern}` must match [a-z0-9_.*]"))
    }
}

/// One `[profiles.<name>]` table of `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    /// Highest allowed risk (default `write`).
    pub max_risk: Option<Risk>,
    /// Allowed globs (default `["*"]`).
    pub allow: Option<Vec<String>>,
    /// Denied globs (default empty).
    pub deny: Option<Vec<String>>,
}

/// Parsed `<state_dir>/config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfilesConfig {
    /// Profiles by name.
    #[serde(default)]
    pub profiles: BTreeMap<String, ProfileConfig>,
}

impl ProfilesConfig {
    /// Checks profile names and globs; errors are `E_CONFIG`.
    pub fn validate(&self) -> Result<(), NasError> {
        for (name, p) in &self.profiles {
            validate_profile_name(name).map_err(|e| {
                NasError::config(format!("invalid profile name `{name}`: {}", e.message))
                    .with_detail("profile", name.as_str())
            })?;
            let globs = p.allow.iter().flatten().chain(p.deny.iter().flatten());
            for g in globs {
                validate_glob(g).map_err(|reason| {
                    NasError::config(format!("profile `{name}`: {reason}"))
                        .with_detail("profile", name.as_str())
                })?;
            }
        }
        let mut seen: Vec<&str> = Vec::new();
        for name in self.profiles.keys() {
            if let Some(prev) = seen.iter().find(|s| names_equal(s, name)) {
                return Err(NasError::config(format!(
                    "profile names `{prev}` and `{name}` differ only in case"
                )));
            }
            seen.push(name);
        }
        Ok(())
    }

    fn get(&self, name: &str) -> Option<(&String, &ProfileConfig)> {
        self.profiles.iter().find(|(k, _)| names_equal(k, name))
    }
}

/// Parses and validates the text of `config.toml`.
///
/// Errors are `E_CONFIG`; for syntax and schema errors `details` carries the
/// 1-based `line` and `column` when the parser reports a location (used by
/// the `config.parse` doctor check).
pub fn parse_profiles_toml(text: &str) -> Result<ProfilesConfig, NasError> {
    let config: ProfilesConfig = toml::from_str(text).map_err(|e| {
        let mut err = NasError::config(format!("{CONFIG_FILE}: {}", e.message().trim()))
            .with_detail("file", CONFIG_FILE)
            .with_detail("reason", "parse_error");
        if let Some(span) = e.span() {
            let (line, column) = line_column(text, span.start);
            err = err.with_detail("line", line).with_detail("column", column);
        }
        err
    })?;
    config.validate()?;
    Ok(config)
}

/// 1-based line and column (in characters) of byte offset `pos` in `text`.
fn line_column(text: &str, pos: usize) -> (usize, usize) {
    let before = text.get(..pos).unwrap_or(text);
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().map_or(0, |l| l.chars().count()) + 1;
    (line, column)
}

/// Path of `config.toml` under `state_dir`.
pub fn config_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CONFIG_FILE)
}

/// Directory of `profile` under `state_dir` (`<state_dir>/profiles/<profile>`).
pub fn profile_dir(state_dir: &Path, profile: &str) -> PathBuf {
    state_dir.join("profiles").join(profile)
}

/// Reads and parses `<state_dir>/config.toml`. A missing file is `Ok(None)`.
/// Never creates or modifies any file.
pub fn load_profiles_config(state_dir: &Path) -> Result<Option<ProfilesConfig>, NasError> {
    let path = config_path(state_dir);
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_profiles_toml(&text).map(Some),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(
            NasError::config(format!("cannot read {}: {e}", path.display()))
                .with_detail("file", path.display().to_string()),
        ),
    }
}

/// Outcome of profile resolution.
#[derive(Debug, Clone, PartialEq)]
pub struct ResolvedProfile {
    /// Effective profile.
    pub profile: Profile,
    /// Set when the config failed to parse and the read-only fallback is in
    /// effect; non-read requests must then fail with this `E_CONFIG` error.
    pub config_error: Option<NasError>,
}

/// Resolves the effective profile `name` from the result of
/// [`load_profiles_config`] (ADR-001 §5.1):
///
/// - config unparsable ⇒ built-in read-only profile named `name`, with
///   `config_error` set;
/// - profile defined in config ⇒ that profile (defaults: `max_risk = write`,
///   `allow = ["*"]`, `deny = []`);
/// - `default` not defined ⇒ built-in default;
/// - any other undefined name ⇒ `E_CONFIG`.
pub fn resolve_profile(
    name: &str,
    config: Result<Option<ProfilesConfig>, NasError>,
) -> Result<ResolvedProfile, NasError> {
    validate_profile_name(name)?;
    let config = match config.and_then(|c| match c {
        Some(c) => c.validate().map(|()| Some(c)),
        None => Ok(None),
    }) {
        Ok(c) => c,
        Err(e) => {
            return Ok(ResolvedProfile {
                profile: Profile::builtin_read_only(name),
                config_error: Some(e),
            });
        }
    };
    if let Some((key, p)) = config.as_ref().and_then(|c| c.get(name)) {
        return Ok(ResolvedProfile {
            profile: Profile {
                name: key.clone(),
                max_risk: p.max_risk.unwrap_or(Risk::Write),
                allow: p.allow.clone().unwrap_or_else(|| vec!["*".to_owned()]),
                deny: p.deny.clone().unwrap_or_default(),
            },
            config_error: None,
        });
    }
    if names_equal(name, DEFAULT_PROFILE) {
        return Ok(ResolvedProfile {
            profile: Profile::builtin_default(),
            config_error: None,
        });
    }
    Err(NasError::config(format!("profile `{name}` is not defined"))
        .with_detail("profile", name)
        .with_hint(format!("define [profiles.{name}] in {CONFIG_FILE}")))
}

// ---------------------------------------------------------------------------
// Policy decision
// ---------------------------------------------------------------------------

/// Inputs of one policy decision.
#[derive(Debug, Clone, Copy)]
pub struct PolicyRequest<'a> {
    /// Capability id.
    pub capability: &'a str,
    /// Capability risk.
    pub risk: Risk,
    /// Effective profile.
    pub profile: &'a Profile,
    /// Whether the profile is the read-only fallback of a broken config.
    pub config_degraded: bool,
    /// Capability ids supported by the backend.
    pub backend_supported: &'a [&'a str],
    /// Process-wide `--max-risk`.
    pub process_max_risk: Risk,
}

/// Result of a policy decision.
#[derive(Debug, Clone, PartialEq)]
pub enum PolicyDecision {
    /// The request may proceed.
    Allow,
    /// The request is refused with this error.
    Deny(NasError),
}

impl PolicyDecision {
    /// Converts into a `Result`.
    pub fn into_result(self) -> Result<(), NasError> {
        match self {
            PolicyDecision::Allow => Ok(()),
            PolicyDecision::Deny(e) => Err(e),
        }
    }

    /// Whether the request is allowed.
    pub fn is_allowed(&self) -> bool {
        matches!(self, PolicyDecision::Allow)
    }
}

fn denial(req: &PolicyRequest<'_>, code: ErrorCode, rule: &str, message: String) -> NasError {
    NasError::new(code, message)
        .with_detail("capability", req.capability)
        .with_detail("risk", req.risk.as_str())
        .with_detail("profile", req.profile.name.as_str())
        .with_detail("rule", rule)
}

fn deny(req: &PolicyRequest<'_>, code: ErrorCode, rule: &str, message: String) -> PolicyDecision {
    PolicyDecision::Deny(denial(req, code, rule, message))
}

/// Evaluates the policy for one dispatch (ADR-001 §5.1). Checks, in order:
///
/// 1. config fallback: non-read under a broken config — `E_CONFIG`;
/// 2. profile `max_risk` — `E_PERMISSION_DENIED`;
/// 3. profile `deny` (wins) and `allow` globs — `E_PERMISSION_DENIED`;
/// 4. process `--max-risk` — `E_PERMISSION_DENIED`;
/// 5. backend `supported` — `E_UNSUPPORTED`.
///
/// The first-batch hard cap on `destructive`/`admin` is gone (ADR-002 §9);
/// those risks additionally need a plan token and human approval, which the
/// invoker enforces (ADR-002 K7, §4.4).
pub fn evaluate(req: &PolicyRequest<'_>) -> PolicyDecision {
    let id = req.capability;
    if req.config_degraded && req.risk > Risk::Read {
        return deny(
            req,
            ErrorCode::Config,
            "config_fallback",
            format!("{CONFIG_FILE} is invalid; only read capabilities are allowed"),
        );
    }
    if req.risk > req.profile.max_risk {
        return deny(
            req,
            ErrorCode::PermissionDenied,
            "profile.max_risk",
            format!(
                "profile `{}` allows risk up to {}; `{id}` is {}",
                req.profile.name, req.profile.max_risk, req.risk
            ),
        );
    }
    if let Some(pattern) = req.profile.denying_pattern(id) {
        let err = denial(
            req,
            ErrorCode::PermissionDenied,
            "profile.deny",
            format!("`{id}` is denied by profile `{}`", req.profile.name),
        )
        .with_detail("pattern", pattern);
        return PolicyDecision::Deny(err);
    }
    if !req.profile.permits(id) {
        return deny(
            req,
            ErrorCode::PermissionDenied,
            "profile.allow",
            format!("`{id}` is not allowed by profile `{}`", req.profile.name),
        );
    }
    if req.risk > req.process_max_risk {
        return deny(
            req,
            ErrorCode::PermissionDenied,
            "process.max_risk",
            format!(
                "this process allows risk up to {}; `{id}` is {}",
                req.process_max_risk, req.risk
            ),
        );
    }
    if !req.backend_supported.contains(&id) {
        return deny(
            req,
            ErrorCode::Unsupported,
            "backend.supported",
            format!("`{id}` is not supported by this backend"),
        );
    }
    PolicyDecision::Allow
}

// ---------------------------------------------------------------------------
// State dir
// ---------------------------------------------------------------------------

fn non_empty(v: Option<OsString>) -> Option<OsString> {
    v.filter(|s| !s.is_empty())
}

/// Platform default state dir (ADR-001 §6): Windows `%LOCALAPPDATA%\nasone`;
/// elsewhere `$XDG_STATE_HOME/nasone`, else `~/.local/state/nasone`.
pub fn platform_default_state_dir(
    windows: bool,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Option<PathBuf> {
    if windows {
        return non_empty(env("LOCALAPPDATA")).map(|p| PathBuf::from(p).join("nasone"));
    }
    if let Some(x) = non_empty(env("XDG_STATE_HOME")) {
        return Some(PathBuf::from(x).join("nasone"));
    }
    non_empty(env("HOME")).map(|h| PathBuf::from(h).join(".local/state/nasone"))
}

/// Resolves the state dir: `--state-dir` → `NASONE_STATE_DIR` → platform
/// default. `env` looks up environment variables (empty values count as
/// unset). Never touches the filesystem.
pub fn resolve_state_dir(
    flag: Option<&Path>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, NasError> {
    if let Some(p) = flag.filter(|p| !p.as_os_str().is_empty()) {
        return Ok(p.to_path_buf());
    }
    if let Some(p) = non_empty(env(STATE_DIR_ENV)) {
        return Ok(PathBuf::from(p));
    }
    platform_default_state_dir(cfg!(windows), env).ok_or_else(|| {
        NasError::config("cannot determine the state directory")
            .with_hint(format!("pass --state-dir or set {STATE_DIR_ENV}"))
    })
}

/// [`resolve_state_dir`] using the process environment.
pub fn resolve_state_dir_from_env(flag: Option<&Path>) -> Result<PathBuf, NasError> {
    resolve_state_dir(flag, &|k| std::env::var_os(k))
}

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

const DEVICE_NAMES: [&str; 22] = [
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Case-insensitive (ASCII) name equality, used for uniqueness.
pub fn names_equal(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Why a name was rejected; `as_str` is the `details.reason` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameRejection {
    /// Empty.
    Empty,
    /// Contains `..`.
    Traversal,
    /// UNC path (`\\server\share`, `//server/share`).
    Unc,
    /// Drive letter (`C:`).
    DriveLetter,
    /// Absolute path (`/x`, `\x`).
    Absolute,
    /// Contains `/` or `\`.
    Separator,
    /// Longer than [`NAME_MAX_LEN`].
    TooLong,
    /// Does not start with `[A-Za-z0-9]`.
    InvalidStart,
    /// Contains a character outside `[A-Za-z0-9_-]`.
    InvalidChar,
    /// Windows device name (`CON`, `NUL`, `COM1`, ...).
    DeviceName,
}

impl NameRejection {
    /// Stable reason string.
    pub const fn as_str(self) -> &'static str {
        match self {
            NameRejection::Empty => "empty",
            NameRejection::Traversal => "traversal",
            NameRejection::Unc => "unc_path",
            NameRejection::DriveLetter => "drive_letter",
            NameRejection::Absolute => "absolute_path",
            NameRejection::Separator => "separator",
            NameRejection::TooLong => "too_long",
            NameRejection::InvalidStart => "invalid_start",
            NameRejection::InvalidChar => "invalid_char",
            NameRejection::DeviceName => "reserved_device_name",
        }
    }
}

/// Checks `^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$` and rejects Windows device names
/// (ADR-001 §6). Path-like inputs get a specific reason.
pub fn check_name(value: &str) -> Result<(), NameRejection> {
    let b = value.as_bytes();
    if b.is_empty() {
        return Err(NameRejection::Empty);
    }
    if value.contains("..") {
        return Err(NameRejection::Traversal);
    }
    if value.starts_with("\\\\") || value.starts_with("//") {
        return Err(NameRejection::Unc);
    }
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Err(NameRejection::DriveLetter);
    }
    if value.starts_with('/') || value.starts_with('\\') {
        return Err(NameRejection::Absolute);
    }
    if value.contains('/') || value.contains('\\') {
        return Err(NameRejection::Separator);
    }
    if b.len() > NAME_MAX_LEN {
        return Err(NameRejection::TooLong);
    }
    if !b[0].is_ascii_alphanumeric() {
        return Err(NameRejection::InvalidStart);
    }
    if !b
        .iter()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        return Err(NameRejection::InvalidChar);
    }
    if DEVICE_NAMES.iter().any(|d| d.eq_ignore_ascii_case(value)) {
        return Err(NameRejection::DeviceName);
    }
    Ok(())
}

/// [`check_name`] as an `E_VALIDATION` error naming `field`.
pub fn validate_name(field: &str, value: &str) -> Result<(), NasError> {
    check_name(value).map_err(|r| {
        NasError::validation(format!("invalid {field} name `{value}`: {}", r.as_str()))
            .with_detail("field", field)
            .with_detail("value", value)
            .with_detail("reason", r.as_str())
            .with_hint("names match ^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$ and are not device names")
    })
}

/// Validates a profile name.
pub fn validate_profile_name(name: &str) -> Result<(), NasError> {
    validate_name("profile", name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching() {
        assert!(glob_match("*", "share.create"));
        assert!(glob_match("share.*", "share.create"));
        assert!(glob_match("share.*", "share.permission.get"));
        assert!(!glob_match("share.*", "share"));
        assert!(!glob_match("share.*", "system.info"));
        assert!(glob_match("*.list", "share.list"));
        assert!(glob_match("share.*.get", "share.permission.get"));
        assert!(glob_match("s*e.c*", "share.create"));
        assert!(glob_match("share.list", "share.list"));
        assert!(!glob_match("share.list", "share.lis"));
        assert!(!glob_match("share.lis", "share.list"));
        assert!(glob_match("**", ""));
        assert!(!glob_match("", "a"));
    }

    #[test]
    fn deny_wins_over_allow() {
        let p = Profile {
            name: "ops".into(),
            max_risk: Risk::Write,
            allow: vec!["share.*".into(), "system.info".into()],
            deny: vec!["share.create".into()],
        };
        assert!(p.permits("share.list"));
        assert!(p.permits("system.info"));
        assert!(!p.permits("share.create"));
        assert!(!p.permits("doctor.run"));
        assert_eq!(p.denying_pattern("share.create"), Some("share.create"));
        let all_denied = Profile {
            deny: vec!["*".into()],
            ..Profile::builtin_default()
        };
        assert!(!all_denied.permits("share.list"));
    }

    #[test]
    fn glob_validation() {
        assert!(validate_glob("share.*").is_ok());
        assert!(validate_glob("").is_err());
        assert!(validate_glob("Share.*").is_err());
        assert!(validate_glob("share/x").is_err());
    }

    const SUPPORTED: &[&str] = &["share.list", "share.create", "share.delete"];

    fn decide(
        id: &str,
        risk: Risk,
        profile: &Profile,
        degraded: bool,
        process: Risk,
    ) -> Result<(), NasError> {
        evaluate(&PolicyRequest {
            capability: id,
            risk,
            profile,
            config_degraded: degraded,
            backend_supported: SUPPORTED,
            process_max_risk: process,
        })
        .into_result()
    }

    fn rule(r: Result<(), NasError>) -> (ErrorCode, String) {
        match r {
            Ok(()) => (ErrorCode::Internal, "allowed".into()),
            Err(e) => (
                e.code,
                e.details["rule"].as_str().unwrap_or_default().to_owned(),
            ),
        }
    }

    #[test]
    fn policy_allows_read_and_write_under_default() {
        let p = Profile::builtin_default();
        assert!(decide("share.list", Risk::Read, &p, false, Risk::Write).is_ok());
        assert!(decide("share.create", Risk::Write, &p, false, Risk::Write).is_ok());
    }

    #[test]
    fn policy_has_no_first_batch_cap() {
        let admin = Profile {
            max_risk: Risk::Admin,
            ..Profile::builtin_default()
        };
        for risk in [Risk::Destructive, Risk::Admin] {
            assert!(decide("share.delete", risk, &admin, false, Risk::Admin).is_ok());
            // still bounded by the profile and the process limit
            assert_eq!(
                rule(decide(
                    "share.delete",
                    risk,
                    &Profile::builtin_default(),
                    false,
                    Risk::Admin
                )),
                (ErrorCode::PermissionDenied, "profile.max_risk".into())
            );
            assert_eq!(
                rule(decide("share.delete", risk, &admin, false, Risk::Write)),
                (ErrorCode::PermissionDenied, "process.max_risk".into())
            );
        }
    }

    #[test]
    fn policy_rules() {
        let p = Profile::builtin_default();
        assert_eq!(
            rule(decide("share.create", Risk::Write, &p, true, Risk::Write)),
            (ErrorCode::Config, "config_fallback".into())
        );
        assert!(decide("share.list", Risk::Read, &p, true, Risk::Write).is_ok());

        let ro = Profile::builtin_read_only("ro");
        assert_eq!(
            rule(decide("share.create", Risk::Write, &ro, false, Risk::Write)),
            (ErrorCode::PermissionDenied, "profile.max_risk".into())
        );

        let denied = Profile {
            deny: vec!["share.c*".into()],
            ..Profile::builtin_default()
        };
        let r = decide("share.create", Risk::Write, &denied, false, Risk::Write);
        assert_eq!(
            r.as_ref().err().map(|e| e.details["pattern"].clone()),
            Some(serde_json::json!("share.c*"))
        );
        assert_eq!(
            rule(r),
            (ErrorCode::PermissionDenied, "profile.deny".into())
        );

        let narrow = Profile {
            allow: vec!["system.*".into()],
            ..Profile::builtin_default()
        };
        assert_eq!(
            rule(decide(
                "share.list",
                Risk::Read,
                &narrow,
                false,
                Risk::Write
            )),
            (ErrorCode::PermissionDenied, "profile.allow".into())
        );

        assert_eq!(
            rule(decide("share.create", Risk::Write, &p, false, Risk::Read)),
            (ErrorCode::PermissionDenied, "process.max_risk".into())
        );

        assert_eq!(
            rule(decide("system.info", Risk::Read, &p, false, Risk::Write)),
            (ErrorCode::Unsupported, "backend.supported".into())
        );
    }

    #[test]
    fn resolve_profiles() {
        let r = resolve_profile("default", Ok(None)).expect("default");
        assert_eq!(r.profile, Profile::builtin_default());
        assert!(r.config_error.is_none());

        let e = resolve_profile("ops", Ok(None)).expect_err("undefined");
        assert_eq!(e.code, ErrorCode::Config);

        let e = resolve_profile("CON", Ok(None)).expect_err("bad name");
        assert_eq!(e.code, ErrorCode::Validation);

        let r = resolve_profile("ops", Err(NasError::config("broken"))).expect("fallback");
        assert_eq!(r.profile.max_risk, Risk::Read);
        assert_eq!(r.profile.name, "ops");
        assert!(r.config_error.is_some());

        let mut cfg = ProfilesConfig::default();
        cfg.profiles.insert(
            "Ops".into(),
            ProfileConfig {
                max_risk: Some(Risk::Read),
                allow: None,
                deny: Some(vec!["share.*".into()]),
            },
        );
        let r = resolve_profile("ops", Ok(Some(cfg.clone()))).expect("ops");
        assert_eq!(r.profile.name, "Ops");
        assert_eq!(r.profile.max_risk, Risk::Read);
        assert_eq!(r.profile.allow, vec!["*".to_owned()]);
        assert_eq!(r.profile.deny, vec!["share.*".to_owned()]);
        let r = resolve_profile("default", Ok(Some(cfg.clone()))).expect("default");
        assert_eq!(r.profile, Profile::builtin_default());

        // invalid config content ⇒ read-only fallback with E_CONFIG
        cfg.profiles.insert(
            "bad".into(),
            ProfileConfig {
                allow: Some(vec!["Share/*".into()]),
                ..ProfileConfig::default()
            },
        );
        let r = resolve_profile("default", Ok(Some(cfg.clone()))).expect("fallback");
        assert_eq!(r.profile.max_risk, Risk::Read);
        assert_eq!(r.config_error.map(|e| e.code), Some(ErrorCode::Config));

        let mut dup = ProfilesConfig::default();
        dup.profiles.insert("ops".into(), ProfileConfig::default());
        dup.profiles.insert("OPS".into(), ProfileConfig::default());
        assert!(dup.validate().is_err());
    }

    #[test]
    fn config_parse_toml() {
        let text = concat!(
            "# profiles\n",
            "[profiles.default]\n",
            "max_risk = \"read\"\n",
            "\n",
            "[profiles.ops]\n",
            "allow = [\"share.*\"]\n",
            "deny = [\"share.create\"]\n",
        );
        let cfg = parse_profiles_toml(text).expect("valid");
        assert_eq!(cfg.profiles["default"].max_risk, Some(Risk::Read));
        assert_eq!(
            cfg.profiles["ops"].deny,
            Some(vec!["share.create".to_owned()])
        );
        let r = resolve_profile("ops", Ok(Some(cfg))).expect("ops");
        assert_eq!(r.profile.max_risk, Risk::Write);
        assert!(!r.profile.permits("share.create"));
        assert!(r.profile.permits("share.list"));

        assert_eq!(parse_profiles_toml(""), Ok(ProfilesConfig::default()));

        let e =
            parse_profiles_toml("[profiles.default]\nmax_risk = \"root\"\n").expect_err("bad risk");
        assert_eq!(e.code, ErrorCode::Config);
        assert_eq!(e.details["reason"], serde_json::json!("parse_error"));
        assert_eq!(e.details["line"], serde_json::json!(2));

        let e = parse_profiles_toml("[profiles.default\n").expect_err("syntax");
        assert_eq!(e.code, ErrorCode::Config);
        assert_eq!(e.details["line"], serde_json::json!(1));

        for (bad, why) in [
            ("[profiles.default]\nmax_rsk = \"read\"\n", "unknown key"),
            ("[other]\nx = 1\n", "unknown table"),
            ("[profiles.CON]\n", "device name"),
            ("[profiles.ops]\nallow = [\"Share/*\"]\n", "bad glob"),
        ] {
            let e = parse_profiles_toml(bad).expect_err(why);
            assert_eq!(e.code, ErrorCode::Config, "{why}");
        }
    }

    #[test]
    fn load_config_reads_file() {
        let dir = std::env::temp_dir().join(format!(
            "nasone-policy-cfg-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(config_path(&dir), "[profiles.ro]\nmax_risk = \"read\"\n").expect("write");
        let cfg = load_profiles_config(&dir).expect("load").expect("some");
        assert!(cfg.profiles.contains_key("ro"));
        std::fs::write(config_path(&dir), "not toml [").expect("write");
        let r = resolve_profile("default", load_profiles_config(&dir)).expect("fallback");
        assert_eq!(r.profile.max_risk, Risk::Read);
        assert_eq!(r.config_error.map(|e| e.code), Some(ErrorCode::Config));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn load_config_missing_file_is_none() {
        let dir = std::env::temp_dir().join(format!("nasone-policy-test-{}", std::process::id()));
        // the directory itself does not exist: still Ok(None), nothing created
        assert_eq!(load_profiles_config(&dir), Ok(None));
        assert!(!dir.exists());
    }

    fn env_of(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| OsString::from(*v))
        }
    }

    #[test]
    fn state_dir_resolution_order() {
        let env = env_of(&[(STATE_DIR_ENV, "/env/state"), ("LOCALAPPDATA", "C:\\L")]);
        assert_eq!(
            resolve_state_dir(Some(Path::new("/flag")), &env).ok(),
            Some(PathBuf::from("/flag"))
        );
        assert_eq!(
            resolve_state_dir(None, &env).ok(),
            Some(PathBuf::from("/env/state"))
        );
        let empty_env = env_of(&[(STATE_DIR_ENV, "")]);
        let none = resolve_state_dir(Some(Path::new("")), &empty_env);
        assert_eq!(none.map_err(|e| e.code), Err(ErrorCode::Config));
    }

    #[test]
    fn platform_defaults() {
        let env = env_of(&[("LOCALAPPDATA", "C:\\Users\\u\\AppData\\Local")]);
        assert_eq!(
            platform_default_state_dir(true, &env),
            Some(PathBuf::from("C:\\Users\\u\\AppData\\Local").join("nasone"))
        );
        let env = env_of(&[("XDG_STATE_HOME", "/x"), ("HOME", "/h")]);
        assert_eq!(
            platform_default_state_dir(false, &env),
            Some(PathBuf::from("/x").join("nasone"))
        );
        let env = env_of(&[("HOME", "/h")]);
        assert_eq!(
            platform_default_state_dir(false, &env),
            Some(PathBuf::from("/h").join(".local/state/nasone"))
        );
        assert_eq!(platform_default_state_dir(true, &env), None);
    }

    #[test]
    fn profile_paths() {
        let root = Path::new("root");
        assert_eq!(config_path(root), root.join("config.toml"));
        assert_eq!(
            profile_dir(root, "default"),
            root.join("profiles").join("default")
        );
    }

    #[test]
    fn valid_names() {
        for ok in [
            "a",
            "Media",
            "home-4bay",
            "a_b",
            "0",
            "CONSOLE",
            "COM10",
            "LPT0",
            &"a".repeat(32),
        ] {
            assert_eq!(check_name(ok), Ok(()), "{ok}");
        }
        assert!(validate_profile_name("default").is_ok());
        assert!(names_equal("Media", "MEDIA"));
        assert!(!names_equal("media", "medias"));
    }

    #[test]
    fn device_names_rejected_case_insensitive() {
        for bad in [
            "CON", "con", "Con", "PRN", "aux", "NUL", "nul", "COM1", "com9", "LPT1", "lpt9",
        ] {
            assert_eq!(check_name(bad), Err(NameRejection::DeviceName), "{bad}");
        }
    }

    #[test]
    fn path_like_names_rejected_with_specific_reasons() {
        let cases = [
            ("", NameRejection::Empty),
            ("..", NameRejection::Traversal),
            ("../etc", NameRejection::Traversal),
            ("a..b", NameRejection::Traversal),
            ("\\\\server\\share", NameRejection::Unc),
            ("//server/share", NameRejection::Unc),
            ("C:", NameRejection::DriveLetter),
            ("c:share", NameRejection::DriveLetter),
            ("C:\\x", NameRejection::DriveLetter),
            ("/abs", NameRejection::Absolute),
            ("\\abs", NameRejection::Absolute),
            ("a/b", NameRejection::Separator),
            ("a\\b", NameRejection::Separator),
            ("-a", NameRejection::InvalidStart),
            ("_a", NameRejection::InvalidStart),
            (".", NameRejection::InvalidStart),
            ("a.b", NameRejection::InvalidChar),
            ("a b", NameRejection::InvalidChar),
            ("ab:c", NameRejection::InvalidChar),
            ("名稱", NameRejection::InvalidStart),
        ];
        for (input, reason) in cases {
            assert_eq!(check_name(input), Err(reason), "{input:?}");
        }
        assert_eq!(check_name(&"a".repeat(33)), Err(NameRejection::TooLong));
        let e = validate_name("share", "NUL").expect_err("device");
        assert_eq!(e.code, ErrorCode::Validation);
        assert_eq!(
            e.details["reason"],
            serde_json::json!("reserved_device_name")
        );
        assert_eq!(e.details["field"], serde_json::json!("share"));
    }
}
