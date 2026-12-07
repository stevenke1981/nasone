//! Stable error codes, exit codes and the [`NasError`] type (ADR-001 §3.3).
//!
//! The string form of every [`ErrorCode`] (e.g. `"E_NOT_FOUND"`) and its exit
//! code are part of the `nasone/v2-draft` contract and are locked by tests.
//! The stable `details.reason` strings of the plan-token errors (ADR-002
//! §4.2) live in [`reason`].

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
    /// Plan token or human approval missing (ADR-002 K7).
    #[serde(rename = "E_CONFIRMATION_REQUIRED")]
    ConfirmationRequired,
    /// Plan token expired or no longer matches state or policy.
    #[serde(rename = "E_PLAN_STALE")]
    PlanStale,
    /// Plan token is malformed, forged, replayed or bound to something else.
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
            ErrorCode::ConfirmationRequired => {
                "A plan token and human approval are required; dry-run first."
            }
            ErrorCode::PlanStale => {
                "Plan token expired or no longer matches the state or policy; dry-run again."
            }
            ErrorCode::PlanInvalid => {
                "Plan token is malformed, forged, replayed or for another request."
            }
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

    /// Sets `details.reason` to a stable reason string (see [`reason`]).
    #[must_use]
    pub fn with_reason(self, reason: &'static str) -> Self {
        self.with_detail("reason", reason)
    }

    /// The `details.reason` string, if any.
    pub fn reason(&self) -> Option<&str> {
        self.details.get("reason").and_then(Value::as_str)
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

/// Stable `details.reason` strings (ADR-002 §4.2, §6.4, §8).
///
/// These strings are part of the contract: agents branch on them. Use
/// [`NasError::with_reason`] to attach one and [`reasons_for`] to list the
/// reasons a code may carry.
pub mod reason {
    /// `E_CONFIRMATION_REQUIRED`: a high-risk request was sent without
    /// `confirm_token`.
    pub const TOKEN_MISSING: &str = "token_missing";
    /// `E_CONFIRMATION_REQUIRED`: the token is valid but no human approval
    /// matches it yet.
    pub const APPROVAL_PENDING: &str = "approval_pending";

    /// `E_PLAN_INVALID`: the token is not `nt1.<payload>.<mac>` or its payload
    /// does not decode.
    pub const MALFORMED: &str = "malformed";
    /// `E_PLAN_INVALID`: the MAC does not verify (forged, other profile, old
    /// key generation).
    pub const SIGNATURE: &str = "signature";
    /// `E_PLAN_INVALID`: the token was issued for another capability.
    pub const CAPABILITY: &str = "capability";
    /// `E_PLAN_INVALID`: the canonical input differs from the issued one.
    pub const INPUT: &str = "input";
    /// `E_PLAN_INVALID`: another front end (`via`) or OS user.
    pub const CALLER: &str = "caller";
    /// `E_PLAN_INVALID`: the token's nonce was already consumed.
    pub const REPLAYED: &str = "replayed";

    /// `E_PLAN_STALE`: the effective time reached `exp`.
    pub const EXPIRED: &str = "expired";
    /// `E_PLAN_STALE`: the re-planned fingerprint differs.
    pub const STATE_CHANGED: &str = "state_changed";
    /// `E_PLAN_STALE`: the effective policy hash differs.
    pub const POLICY_CHANGED: &str = "policy_changed";

    /// `E_PRECONDITION`: the profile's `token.key` is missing.
    pub const KEY_MISSING: &str = "key_missing";
    /// `E_PRECONDITION`: `token.key` failed the protection check.
    pub const KEY_UNPROTECTED: &str = "key_unprotected";
    /// `E_PRECONDITION`: the key file's generation differs from the state's.
    pub const KEY_GENERATION_MISMATCH: &str = "key_generation_mismatch";
    /// `E_PRECONDITION` (and warning reason): the audit chain tail is broken.
    pub const AUDIT_CHAIN_BROKEN: &str = "audit_chain_broken";

    /// `E_UNSUPPORTED`: high-risk operations are not verified on this platform.
    pub const PLATFORM_NOT_VERIFIED: &str = "platform_not_verified";
    /// `E_UNSUPPORTED`: the plan summary makes the confirmation token larger
    /// than `token::MAX_TOKEN_LEN`, so it could not be redeemed.
    pub const PLAN_TOO_LARGE: &str = "plan_too_large";

    /// `E_PERMISSION_DENIED`: a capability with secret input was called
    /// through MCP (ADR-002 §8).
    pub const SECRET_INPUT_NOT_ALLOWED_VIA_MCP: &str = "secret_input_not_allowed_via_mcp";
    /// `E_VALIDATION`: the input names a reserved field (`approval`, `actor`).
    pub const RESERVED_FIELD: &str = "reserved_field";
    /// `E_VALIDATION`: a transport field is not exposed by the capability.
    pub const TRANSPORT_FIELD_NOT_SUPPORTED: &str = "transport_field_not_supported";
    /// `E_VALIDATION`: a transport field was given twice with different values.
    pub const TRANSPORT_FIELD_CONFLICT: &str = "transport_field_conflict";

    /// Warning reason (`W_REFUSAL_NOT_RECORDED`): the audit tail is pending.
    pub const AUDIT_TAIL_PENDING: &str = "audit_tail_pending";

    // ---- ADR-003 §8 (batch 3: jobs and mock storage) ----

    /// `E_CONFLICT`: a resource the operation checks is claimed by a
    /// `running` job (ADR-003 §6.5); `details.job_id` is the smallest
    /// claiming job id. Takes precedence over `pool_in_use`/`volume_in_use`.
    pub const RESOURCE_BUSY: &str = "resource_busy";
    /// `E_PRECONDITION`: `job.settle` on a `running` job that is not due yet
    /// (`details.eta_secs`).
    pub const JOB_RUNNING: &str = "job_running";
    /// `E_PRECONDITION`: `job.cancel` on a finished job, or a `running` job
    /// that is already due; use `job.settle`.
    pub const JOB_FINISHED: &str = "job_finished";
    /// `E_PRECONDITION`: the pool still has volumes (no cascade, ADR-003 K23).
    pub const POOL_IN_USE: &str = "pool_in_use";
    /// `E_PRECONDITION`: the volume still has shares (no cascade, K23).
    pub const VOLUME_IN_USE: &str = "volume_in_use";
    /// `E_PRECONDITION`: the volume is `crashed` (`share.create`, M3-2).
    pub const VOLUME_UNAVAILABLE: &str = "volume_unavailable";
    /// `E_PRECONDITION`: `storage.pool.repair` on a pool that is not
    /// `degraded`.
    pub const POOL_NOT_DEGRADED: &str = "pool_not_degraded";
    /// `E_PRECONDITION`: the pool is `failed` (`storage.volume.create`).
    pub const POOL_FAILED: &str = "pool_failed";
    /// `E_PRECONDITION`: a pool member or replacement disk is not `unused`.
    pub const DISK_NOT_UNUSED: &str = "disk_not_unused";
    /// `E_PRECONDITION`: a pool member or replacement disk has
    /// `health = failing`.
    pub const DISK_UNHEALTHY: &str = "disk_unhealthy";
    /// `E_PRECONDITION`: `storage.smart.test` on a disk whose `status` is
    /// `failed`.
    pub const DISK_FAILED: &str = "disk_failed";
    /// `E_PRECONDITION`: the replacement disk is smaller than the smallest
    /// current member.
    pub const DISK_TOO_SMALL: &str = "disk_too_small";
    /// `E_PRECONDITION`: the number of disks does not fit the RAID level.
    pub const RAID_DISK_COUNT: &str = "raid_disk_count";
    /// `E_PRECONDITION`: the pool has no room for the requested volume size.
    pub const INSUFFICIENT_CAPACITY: &str = "insufficient_capacity";
    /// `E_PRECONDITION`: `nas migrate` v2→v3 found a `volumes` list it has no
    /// layout for.
    pub const UNKNOWN_VOLUME_LAYOUT: &str = "unknown_volume_layout";
    /// `E_PERMISSION_DENIED`: `job.cancel` where the policy does not also
    /// allow the job's origin capability, or that capability is no longer
    /// registered (ADR-003 K25). Not a K14 refusal: no refusal line.
    pub const JOB_ORIGIN_NOT_PERMITTED: &str = "job_origin_not_permitted";
}

/// The batch-3 `details.reason` strings each code may carry (ADR-003 §8
/// table). Kept apart from [`reasons_for`], whose plan-token table decides
/// which refusals are audited (ADR-002 K14): none of these is a refusal
/// reason. Codes outside the table return an empty slice.
pub const fn storage_reasons_for(code: ErrorCode) -> &'static [&'static str] {
    use reason::*;
    match code {
        ErrorCode::Conflict => &[RESOURCE_BUSY],
        ErrorCode::Precondition => &[
            JOB_RUNNING,
            JOB_FINISHED,
            POOL_IN_USE,
            VOLUME_IN_USE,
            VOLUME_UNAVAILABLE,
            POOL_NOT_DEGRADED,
            POOL_FAILED,
            DISK_NOT_UNUSED,
            DISK_UNHEALTHY,
            DISK_FAILED,
            DISK_TOO_SMALL,
            RAID_DISK_COUNT,
            INSUFFICIENT_CAPACITY,
            UNKNOWN_VOLUME_LAYOUT,
        ],
        ErrorCode::PermissionDenied => &[JOB_ORIGIN_NOT_PERMITTED],
        _ => &[],
    }
}

/// The stable plan-token reasons each code may carry (ADR-002 §4.2 table).
/// Codes outside that table return an empty slice.
pub const fn reasons_for(code: ErrorCode) -> &'static [&'static str] {
    use reason::*;
    match code {
        ErrorCode::ConfirmationRequired => &[TOKEN_MISSING, APPROVAL_PENDING],
        ErrorCode::PlanInvalid => &[MALFORMED, SIGNATURE, CAPABILITY, INPUT, CALLER, REPLAYED],
        ErrorCode::PlanStale => &[EXPIRED, STATE_CHANGED, POLICY_CHANGED],
        ErrorCode::Precondition => &[
            KEY_MISSING,
            KEY_UNPROTECTED,
            KEY_GENERATION_MISMATCH,
            AUDIT_CHAIN_BROKEN,
        ],
        ErrorCode::Unsupported => &[PLATFORM_NOT_VERIFIED, PLAN_TOO_LARGE],
        _ => &[],
    }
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
    fn plan_token_reasons_match_adr_table() {
        let flat: Vec<(&str, &str)> = ErrorCode::ALL
            .iter()
            .flat_map(|c| reasons_for(*c).iter().map(move |r| (c.as_str(), *r)))
            .collect();
        assert_eq!(
            flat,
            vec![
                ("E_CONFIRMATION_REQUIRED", "token_missing"),
                ("E_CONFIRMATION_REQUIRED", "approval_pending"),
                ("E_PLAN_STALE", "expired"),
                ("E_PLAN_STALE", "state_changed"),
                ("E_PLAN_STALE", "policy_changed"),
                ("E_PLAN_INVALID", "malformed"),
                ("E_PLAN_INVALID", "signature"),
                ("E_PLAN_INVALID", "capability"),
                ("E_PLAN_INVALID", "input"),
                ("E_PLAN_INVALID", "caller"),
                ("E_PLAN_INVALID", "replayed"),
                ("E_PRECONDITION", "key_missing"),
                ("E_PRECONDITION", "key_unprotected"),
                ("E_PRECONDITION", "key_generation_mismatch"),
                ("E_PRECONDITION", "audit_chain_broken"),
                ("E_UNSUPPORTED", "platform_not_verified"),
                ("E_UNSUPPORTED", "plan_too_large"),
            ]
        );
        let e = NasError::new(ErrorCode::PlanInvalid, "x").with_reason(reason::REPLAYED);
        assert_eq!(e.reason(), Some("replayed"));
        assert_eq!(e.details, json!({"reason": "replayed"}));
        assert_eq!(NasError::internal("x").reason(), None);
    }

    #[test]
    fn storage_reasons_match_adr_003_table() {
        let flat: Vec<(&str, &str)> = ErrorCode::ALL
            .iter()
            .flat_map(|c| {
                storage_reasons_for(*c)
                    .iter()
                    .map(move |r| (c.as_str(), *r))
            })
            .collect();
        assert_eq!(
            flat,
            vec![
                ("E_CONFLICT", "resource_busy"),
                ("E_PERMISSION_DENIED", "job_origin_not_permitted"),
                ("E_PRECONDITION", "job_running"),
                ("E_PRECONDITION", "job_finished"),
                ("E_PRECONDITION", "pool_in_use"),
                ("E_PRECONDITION", "volume_in_use"),
                ("E_PRECONDITION", "volume_unavailable"),
                ("E_PRECONDITION", "pool_not_degraded"),
                ("E_PRECONDITION", "pool_failed"),
                ("E_PRECONDITION", "disk_not_unused"),
                ("E_PRECONDITION", "disk_unhealthy"),
                ("E_PRECONDITION", "disk_failed"),
                ("E_PRECONDITION", "disk_too_small"),
                ("E_PRECONDITION", "raid_disk_count"),
                ("E_PRECONDITION", "insufficient_capacity"),
                ("E_PRECONDITION", "unknown_volume_layout"),
            ]
        );
        // Batch 3 adds no plan-token (refusal) reason and reuses no string.
        for code in ErrorCode::ALL {
            for r in storage_reasons_for(*code) {
                assert!(
                    ErrorCode::ALL.iter().all(|c| !reasons_for(*c).contains(r)),
                    "{r} must not be a plan-token reason"
                );
            }
        }
    }

    #[test]
    fn error_table_is_complete() {
        let t = error_table();
        assert_eq!(t.len(), ErrorCode::ALL.len());
        assert!(t.iter().any(|r| r.code == ErrorCode::Busy && r.retryable));
    }
}
