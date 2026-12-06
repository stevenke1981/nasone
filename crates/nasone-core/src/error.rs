//! Stable error codes, exit codes and the [`NasError`] type (ADR-001 §3.3).
//!
//! The string form of every [`ErrorCode`] (e.g. `"E_NOT_FOUND"`) and its exit
//! code are part of the `nasone/v1-draft` contract and are locked by tests.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// Every error code defined by ADR-001 §3.3.
///
/// Serialized as its stable string (`"E_NOT_FOUND"`).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
pub enum ErrorCode {
    /// Unexpected internal error.
    #[serde(rename = "E_INTERNAL")]
    Internal,
    /// Command-line usage error.
    #[serde(rename = "E_USAGE")]
    Usage,
    /// Capability input failed validation.
    #[serde(rename = "E_VALIDATION")]
    Validation,
    /// Configuration file error.
    #[serde(rename = "E_CONFIG")]
    Config,
    /// Resource or capability does not exist.
    #[serde(rename = "E_NOT_FOUND")]
    NotFound,
    /// Resource already exists.
    #[serde(rename = "E_ALREADY_EXISTS")]
    AlreadyExists,
    /// Conflicting state.
    #[serde(rename = "E_CONFLICT")]
    Conflict,
    /// Refused by policy.
    #[serde(rename = "E_PERMISSION_DENIED")]
    PermissionDenied,
    /// Confirmation (plan token) required; reserved for the second batch.
    #[serde(rename = "E_CONFIRMATION_REQUIRED")]
    ConfirmationRequired,
    /// Plan token no longer matches the current state; reserved.
    #[serde(rename = "E_PLAN_STALE")]
    PlanStale,
    /// Plan token is malformed or forged; reserved.
    #[serde(rename = "E_PLAN_INVALID")]
    PlanInvalid,
    /// Current state does not allow the operation.
    #[serde(rename = "E_PRECONDITION")]
    Precondition,
    /// State has not been initialized (`nas init`).
    #[serde(rename = "E_NOT_INITIALIZED")]
    NotInitialized,
    /// State file is corrupt.
    #[serde(rename = "E_STATE_CORRUPT")]
    StateCorrupt,
    /// State file was written by a newer version.
    #[serde(rename = "E_STATE_VERSION")]
    StateVersion,
    /// Operation not supported by this backend or platform.
    #[serde(rename = "E_UNSUPPORTED")]
    Unsupported,
    /// Backend failure.
    #[serde(rename = "E_BACKEND")]
    Backend,
    /// Lock held by another process.
    #[serde(rename = "E_BUSY")]
    Busy,
    /// Operation timed out.
    #[serde(rename = "E_TIMEOUT")]
    Timeout,
    /// Change committed but a later step failed (ADR-001 §5.3).
    #[serde(rename = "E_PARTIAL")]
    Partial,
}

impl ErrorCode {
    /// All codes, in the order of the ADR table.
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::Internal,
        ErrorCode::Usage,
        ErrorCode::Validation,
        ErrorCode::Config,
        ErrorCode::NotFound,
        ErrorCode::AlreadyExists,
        ErrorCode::Conflict,
        ErrorCode::PermissionDenied,
        ErrorCode::ConfirmationRequired,
        ErrorCode::PlanStale,
        ErrorCode::PlanInvalid,
        ErrorCode::Precondition,
        ErrorCode::NotInitialized,
        ErrorCode::StateCorrupt,
        ErrorCode::StateVersion,
        ErrorCode::Unsupported,
        ErrorCode::Backend,
        ErrorCode::Busy,
        ErrorCode::Timeout,
        ErrorCode::Partial,
    ];

    /// Stable string form, e.g. `"E_NOT_FOUND"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::Internal => "E_INTERNAL",
            ErrorCode::Usage => "E_USAGE",
            ErrorCode::Validation => "E_VALIDATION",
            ErrorCode::Config => "E_CONFIG",
            ErrorCode::NotFound => "E_NOT_FOUND",
            ErrorCode::AlreadyExists => "E_ALREADY_EXISTS",
            ErrorCode::Conflict => "E_CONFLICT",
            ErrorCode::PermissionDenied => "E_PERMISSION_DENIED",
            ErrorCode::ConfirmationRequired => "E_CONFIRMATION_REQUIRED",
            ErrorCode::PlanStale => "E_PLAN_STALE",
            ErrorCode::PlanInvalid => "E_PLAN_INVALID",
            ErrorCode::Precondition => "E_PRECONDITION",
            ErrorCode::NotInitialized => "E_NOT_INITIALIZED",
            ErrorCode::StateCorrupt => "E_STATE_CORRUPT",
            ErrorCode::StateVersion => "E_STATE_VERSION",
            ErrorCode::Unsupported => "E_UNSUPPORTED",
            ErrorCode::Backend => "E_BACKEND",
            ErrorCode::Busy => "E_BUSY",
            ErrorCode::Timeout => "E_TIMEOUT",
            ErrorCode::Partial => "E_PARTIAL",
        }
    }

    /// Parses the stable string form.
    pub fn parse(s: &str) -> Option<ErrorCode> {
        ErrorCode::ALL.iter().copied().find(|c| c.as_str() == s)
    }

    /// Process exit code for this error (ADR-001 §3.3).
    pub const fn exit_code(self) -> i32 {
        match self {
            ErrorCode::Internal => 1,
            ErrorCode::Usage | ErrorCode::Validation | ErrorCode::Config => 2,
            ErrorCode::NotFound => 3,
            ErrorCode::AlreadyExists | ErrorCode::Conflict => 4,
            ErrorCode::PermissionDenied => 5,
            ErrorCode::ConfirmationRequired | ErrorCode::PlanStale | ErrorCode::PlanInvalid => 6,
            ErrorCode::Precondition => 7,
            ErrorCode::NotInitialized
            | ErrorCode::StateCorrupt
            | ErrorCode::StateVersion
            | ErrorCode::Unsupported
            | ErrorCode::Backend => 8,
            ErrorCode::Busy | ErrorCode::Timeout => 9,
            ErrorCode::Partial => 10,
        }
    }

    /// Default value of `retryable` for errors with this code.
    pub const fn retryable_default(self) -> bool {
        matches!(self, ErrorCode::Busy | ErrorCode::Timeout)
    }

    /// One-line description for `nas help errors` and the catalog.
    pub const fn description(self) -> &'static str {
        match self {
            ErrorCode::Internal => "Unexpected internal error.",
            ErrorCode::Usage => "Invalid command-line usage.",
            ErrorCode::Validation => "Capability input failed validation.",
            ErrorCode::Config => "Configuration file is invalid or unusable.",
            ErrorCode::NotFound => "Resource or capability does not exist.",
            ErrorCode::AlreadyExists => "Resource already exists.",
            ErrorCode::Conflict => "Request conflicts with the current state.",
            ErrorCode::PermissionDenied => "Refused by policy (profile, deny list or max risk).",
            ErrorCode::ConfirmationRequired => "A plan token is required (reserved).",
            ErrorCode::PlanStale => "Plan token no longer matches the current state (reserved).",
            ErrorCode::PlanInvalid => "Plan token is malformed or invalid (reserved).",
            ErrorCode::Precondition => "Current state does not allow this operation.",
            ErrorCode::NotInitialized => "State is not initialized; run `nas init`.",
            ErrorCode::StateCorrupt => "State file is corrupt; it was left untouched.",
            ErrorCode::StateVersion => "State file was written by a newer version.",
            ErrorCode::Unsupported => "Not supported by this backend or platform.",
            ErrorCode::Backend => "Backend failure.",
            ErrorCode::Busy => "State is locked by another process; retry later.",
            ErrorCode::Timeout => "Operation timed out; retry later.",
            ErrorCode::Partial => "Change committed but a later step failed; do not retry.",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Process exit code for success (including dry-run).
pub const EXIT_OK: i32 = 0;
/// `nas doctor` exit code: at least one warn and no fail.
pub const EXIT_DOCTOR_WARN: i32 = 20;
/// `nas doctor` exit code: at least one fail.
pub const EXIT_DOCTOR_FAIL: i32 = 21;

/// Exit code of `nas doctor` given its warn and fail counts (ADR-001 §3.3).
pub const fn doctor_exit_code(warn: usize, fail: usize) -> i32 {
    if fail > 0 {
        EXIT_DOCTOR_FAIL
    } else if warn > 0 {
        EXIT_DOCTOR_WARN
    } else {
        EXIT_OK
    }
}

/// The error object carried in the envelope `error` field.
///
/// Shape: `{ code, message, details, hint, retryable }`. `details` defaults to
/// an empty object and `hint` serializes as `null` when absent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct NasError {
    /// Stable error code.
    pub code: ErrorCode,
    /// Human-readable message.
    pub message: String,
    /// Structured, machine-readable context (always an object by convention).
    pub details: Value,
    /// Suggested next step, if any.
    pub hint: Option<String>,
    /// Whether retrying the same request may succeed.
    pub retryable: bool,
}

impl NasError {
    /// Creates an error with empty details, no hint and the code's default
    /// `retryable`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            details: Value::Object(Map::new()),
            hint: None,
            retryable: code.retryable_default(),
        }
    }

    /// Replaces `details`.
    #[must_use]
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }

    /// Inserts one key into `details` (turning it into an object if needed).
    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        if !self.details.is_object() {
            self.details = Value::Object(Map::new());
        }
        if let Value::Object(map) = &mut self.details {
            map.insert(key.into(), value.into());
        }
        self
    }

    /// Sets the hint.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Overrides `retryable`.
    #[must_use]
    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    /// Process exit code for this error.
    pub fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    /// `E_INTERNAL`.
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
    /// `E_USAGE`.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Usage, message)
    }
    /// `E_VALIDATION`.
    pub fn validation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Validation, message)
    }
    /// `E_CONFIG`.
    pub fn config(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Config, message)
    }
    /// `E_NOT_FOUND`.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }
    /// `E_ALREADY_EXISTS`.
    pub fn already_exists(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::AlreadyExists, message)
    }
    /// `E_CONFLICT`.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Conflict, message)
    }
    /// `E_PERMISSION_DENIED`.
    pub fn permission_denied(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::PermissionDenied, message)
    }
    /// `E_PRECONDITION`.
    pub fn precondition(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Precondition, message)
    }
    /// `E_NOT_INITIALIZED`, with a hint to run `nas init`.
    pub fn not_initialized(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotInitialized, message).with_hint("run `nas init --seed <name>`")
    }
    /// `E_STATE_CORRUPT`.
    pub fn state_corrupt(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::StateCorrupt, message)
    }
    /// `E_STATE_VERSION`.
    pub fn state_version(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::StateVersion, message)
    }
    /// `E_UNSUPPORTED`.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unsupported, message)
    }
    /// `E_BACKEND`.
    pub fn backend(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Backend, message)
    }
    /// `E_BUSY` (retryable).
    pub fn busy(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Busy, message)
    }
    /// `E_TIMEOUT` (retryable).
    pub fn timeout(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Timeout, message)
    }
    /// `E_PARTIAL` per ADR-001 §5.3: `details` carries `committed: true`,
    /// `revision` and `request_id`; never retryable.
    pub fn partial(message: impl Into<String>, revision: u64, request_id: &str) -> Self {
        Self::new(ErrorCode::Partial, message)
            .with_detail("committed", true)
            .with_detail("revision", revision)
            .with_detail("request_id", request_id)
            .with_retryable(false)
    }
}

impl fmt::Display for NasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for NasError {}

/// Row of the error table exposed by the catalog and `nas help errors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ErrorInfo {
    /// Stable code.
    pub code: ErrorCode,
    /// Exit code.
    pub exit_code: i32,
    /// Default `retryable`.
    pub retryable: bool,
    /// One-line description.
    pub description: String,
}

/// The full error table, in ADR order.
pub fn error_table() -> Vec<ErrorInfo> {
    ErrorCode::ALL
        .iter()
        .map(|&code| ErrorInfo {
            code,
            exit_code: code.exit_code(),
            retryable: code.retryable_default(),
            description: code.description().to_owned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn exit_code_mapping_matches_adr_table() {
        let expected: &[(&str, i32)] = &[
            ("E_INTERNAL", 1),
            ("E_USAGE", 2),
            ("E_VALIDATION", 2),
            ("E_CONFIG", 2),
            ("E_NOT_FOUND", 3),
            ("E_ALREADY_EXISTS", 4),
            ("E_CONFLICT", 4),
            ("E_PERMISSION_DENIED", 5),
            ("E_CONFIRMATION_REQUIRED", 6),
            ("E_PLAN_STALE", 6),
            ("E_PLAN_INVALID", 6),
            ("E_PRECONDITION", 7),
            ("E_NOT_INITIALIZED", 8),
            ("E_STATE_CORRUPT", 8),
            ("E_STATE_VERSION", 8),
            ("E_UNSUPPORTED", 8),
            ("E_BACKEND", 8),
            ("E_BUSY", 9),
            ("E_TIMEOUT", 9),
            ("E_PARTIAL", 10),
        ];
        assert_eq!(expected.len(), ErrorCode::ALL.len());
        for (code, (s, exit)) in ErrorCode::ALL.iter().zip(expected) {
            assert_eq!(code.as_str(), *s);
            assert_eq!(code.exit_code(), *exit, "{s}");
            assert_eq!(ErrorCode::parse(s), Some(*code));
            assert_eq!(serde_json::to_value(code).ok(), Some(json!(s)));
            assert!(!code.description().is_empty());
        }
        assert_eq!(ErrorCode::parse("E_NOPE"), None);
    }

    #[test]
    fn doctor_exit_codes() {
        assert_eq!(doctor_exit_code(0, 0), 0);
        assert_eq!(doctor_exit_code(2, 0), 20);
        assert_eq!(doctor_exit_code(0, 1), 21);
        assert_eq!(doctor_exit_code(3, 1), 21);
    }

    #[test]
    fn retryable_defaults() {
        for code in ErrorCode::ALL {
            let expected = matches!(code, ErrorCode::Busy | ErrorCode::Timeout);
            assert_eq!(code.retryable_default(), expected, "{code}");
            assert_eq!(NasError::new(*code, "x").retryable, expected);
        }
    }

    #[test]
    fn nas_error_serializes_all_keys() {
        let e = NasError::not_found("share `x` not found");
        let v = serde_json::to_value(&e).unwrap_or_default();
        assert_eq!(
            v,
            json!({
                "code": "E_NOT_FOUND",
                "message": "share `x` not found",
                "details": {},
                "hint": null,
                "retryable": false
            })
        );
    }

    #[test]
    fn partial_error_details() {
        let e = NasError::partial("audit append failed", 7, "req-1");
        assert_eq!(e.exit_code(), 10);
        assert!(!e.retryable);
        assert_eq!(
            e.details,
            json!({"committed": true, "revision": 7, "request_id": "req-1"})
        );
    }

    #[test]
    fn with_detail_replaces_non_object_details() {
        let e = NasError::internal("x")
            .with_details(json!(5))
            .with_detail("k", "v");
        assert_eq!(e.details, json!({"k": "v"}));
        assert_eq!(e.to_string(), "E_INTERNAL: x");
    }

    #[test]
    fn error_table_is_complete() {
        let t = error_table();
        assert_eq!(t.len(), ErrorCode::ALL.len());
        assert!(t.iter().any(|r| r.code == ErrorCode::Busy && r.retryable));
    }
}
