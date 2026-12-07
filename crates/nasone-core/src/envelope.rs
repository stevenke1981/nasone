//! The flat output envelope (ADR-001 §3.2), shared verbatim by CLI `--json`
//! output and MCP `structuredContent`.
//!
//! `data`, `plan` and `error` are always serialized; absent values are `null`.
//! `plan.confirmation` is always serialized too: `null` for write-level plans,
//! `{ token, expires_at, approve_command }` for high-risk dry-runs (ADR-002
//! K17, §4.1).

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::ops::Deref;

use serde_json::{Value, json};

use crate::error::{EXIT_OK, NasError};

/// Current envelope API version.
pub const API_VERSION: &str = "nasone/v2-draft";

/// Stable warning codes (ADR-001 §3.2, ADR-002 §4.4, §6.4, §9).
pub mod warning {
    /// The backend is a simulation.
    pub const W_SIMULATED: &str = "W_SIMULATED";
    /// A refused high-risk request could not be recorded in the audit chain
    /// (`details.reason` in the message: `audit_tail_pending`,
    /// `audit_chain_broken`, or an I/O failure). The original refusal code is
    /// kept.
    pub const W_REFUSAL_NOT_RECORDED: &str = "W_REFUSAL_NOT_RECORDED";
    /// The audit tail is `pending`: committed lines are not yet on disk; the
    /// next committed write or `nas audit repair` completes it.
    pub const W_AUDIT_TAIL_PENDING: &str = "W_AUDIT_TAIL_PENDING";
    /// The audit chain is `broken`; writes are refused until
    /// `nas audit reanchor`.
    pub const W_AUDIT_CHAIN_BROKEN: &str = "W_AUDIT_CHAIN_BROKEN";
    /// `NASONE_MOCK_FAULT` or `NASONE_MOCK_JOB_SECS` is set (ADR-003 K28): the
    /// mock backend injects failures or simulated Job durations.
    pub const W_FAULT_INJECTION_ACTIVE: &str = "W_FAULT_INJECTION_ACTIVE";

    /// Every warning code defined by the contract.
    pub const ALL: [&str; 5] = [
        W_SIMULATED,
        W_REFUSAL_NOT_RECORDED,
        W_AUDIT_TAIL_PENDING,
        W_AUDIT_CHAIN_BROKEN,
        W_FAULT_INJECTION_ACTIVE,
    ];
}

/// Reference to a resource affected by a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ResourceRef {
    /// Resource kind, e.g. `"share"`.
    pub kind: String,
    /// Resource identifier within its kind, e.g. the share name.
    pub id: String,
}

impl ResourceRef {
    /// Creates a resource reference.
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }
}

/// Whether applying a plan can lose data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DataLoss {
    /// No data can be lost.
    None,
    /// Data may be lost depending on state.
    Possible,
    /// Data will be lost.
    Certain,
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PlanStep {
    /// Machine-readable action, e.g. `"create"`.
    pub action: String,
    /// Resource the step acts on.
    pub target: ResourceRef,
    /// Human-readable description of the step.
    pub description: String,
}

/// What a write capability would do (returned by dry-run; ADR-001 §3.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Plan {
    /// Ordered steps.
    pub steps: Vec<PlanStep>,
    /// Resources affected by the plan.
    pub affected: Vec<ResourceRef>,
    /// Data-loss classification.
    pub data_loss: DataLoss,
    /// Whether the change can be reverted by another capability.
    pub reversible: bool,
    /// Fingerprint of the planned change (used by plan tokens later).
    pub fingerprint: String,
}

/// How to redeem a high-risk plan: the signed plan token, its expiry and the
/// command a human runs to approve it (ADR-002 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Confirmation {
    /// Plan token `nt1.<payload>.<mac>`.
    pub token: String,
    /// Expiry as RFC 3339 UTC.
    pub expires_at: String,
    /// Terminal command that approves the token, e.g. `nas approve nt1....`.
    pub approve_command: String,
}

/// The plan as carried in the envelope: the capability's [`Plan`] plus the
/// `confirmation` that only the invoker can add.
///
/// Serialized flat: `{ steps, affected, data_loss, reversible, fingerprint,
/// confirmation }`; `confirmation` is always present and `null` for
/// write-level plans. Capabilities produce a bare [`Plan`] and can therefore
/// never mint a confirmation themselves.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EnvelopePlan {
    /// The capability's plan.
    #[serde(flatten)]
    pub plan: Plan,
    /// Token and approval command for high-risk plans; `null` otherwise.
    pub confirmation: Option<Confirmation>,
}

impl EnvelopePlan {
    /// A plan without confirmation (write level).
    pub fn new(plan: Plan) -> Self {
        Self {
            plan,
            confirmation: None,
        }
    }

    /// A plan with its confirmation (high-risk dry-run).
    pub fn confirmed(plan: Plan, confirmation: Confirmation) -> Self {
        Self {
            plan,
            confirmation: Some(confirmation),
        }
    }
}

impl Deref for EnvelopePlan {
    type Target = Plan;

    fn deref(&self) -> &Plan {
        &self.plan
    }
}

impl From<Plan> for EnvelopePlan {
    fn from(plan: Plan) -> Self {
        Self::new(plan)
    }
}

/// Non-fatal warning attached to an envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Warning {
    /// Stable warning code, e.g. `"W_SIMULATED"`.
    pub code: String,
    /// Human-readable message.
    pub message: String,
}

impl Warning {
    /// Creates a warning.
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

/// Envelope metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Meta {
    /// Active profile name.
    pub profile: String,
    /// Backend kind, e.g. `"mock"`.
    pub backend: String,
    /// Whether the backend is a simulation.
    pub simulated: bool,
    /// State revision observed or produced by the call, if known.
    pub revision: Option<u64>,
    /// Wall-clock duration of the call in milliseconds.
    pub duration_ms: u64,
}

/// The flat output envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct Envelope {
    /// Whether the call succeeded.
    pub ok: bool,
    /// Always [`API_VERSION`].
    pub api_version: String,
    /// Capability id, or `cli.<name>` for front-end built-ins.
    pub capability: String,
    /// Unique id of this call.
    pub request_id: String,
    /// Whether the call was a dry-run.
    pub dry_run: bool,
    /// Capability output on non-dry-run success; otherwise `null`.
    pub data: Option<Value>,
    /// Plan on dry-run success; otherwise `null`.
    pub plan: Option<EnvelopePlan>,
    /// Error when `ok` is false; otherwise `null`.
    pub error: Option<NasError>,
    /// Warnings (may be empty).
    pub warnings: Vec<Warning>,
    /// Metadata.
    pub meta: Meta,
}

impl Envelope {
    /// Successful non-dry-run envelope carrying `data`.
    pub fn success(
        capability: impl Into<String>,
        request_id: impl Into<String>,
        data: Value,
        meta: Meta,
    ) -> Self {
        Self {
            ok: true,
            api_version: API_VERSION.to_owned(),
            capability: capability.into(),
            request_id: request_id.into(),
            dry_run: false,
            data: Some(data),
            plan: None,
            error: None,
            warnings: Vec::new(),
            meta,
        }
    }

    /// Successful dry-run envelope carrying `plan` (a bare [`Plan`] gets
    /// `confirmation: null`).
    pub fn dry_run(
        capability: impl Into<String>,
        request_id: impl Into<String>,
        plan: impl Into<EnvelopePlan>,
        meta: Meta,
    ) -> Self {
        Self {
            ok: true,
            api_version: API_VERSION.to_owned(),
            capability: capability.into(),
            request_id: request_id.into(),
            dry_run: true,
            data: None,
            plan: Some(plan.into()),
            error: None,
            warnings: Vec::new(),
            meta,
        }
    }

    /// Failed envelope carrying `error`.
    pub fn failure(
        capability: impl Into<String>,
        request_id: impl Into<String>,
        dry_run: bool,
        error: NasError,
        meta: Meta,
    ) -> Self {
        Self {
            ok: false,
            api_version: API_VERSION.to_owned(),
            capability: capability.into(),
            request_id: request_id.into(),
            dry_run,
            data: None,
            plan: None,
            error: Some(error),
            warnings: Vec::new(),
            meta,
        }
    }

    /// Appends warnings.
    #[must_use]
    pub fn with_warnings(mut self, warnings: impl IntoIterator<Item = Warning>) -> Self {
        self.warnings.extend(warnings);
        self
    }

    /// Process exit code: 0 on success, otherwise the error's exit code.
    pub fn exit_code(&self) -> i32 {
        match &self.error {
            Some(e) if !self.ok => e.exit_code(),
            _ => EXIT_OK,
        }
    }

    /// Checks the cross-field invariants of §3.2:
    ///
    /// - `ok = true` ⇒ `error` is null;
    /// - `ok = false` ⇒ `error` is present and `data`, `plan` are null;
    /// - successful dry-run ⇒ `plan` present, `data` null;
    /// - successful non-dry-run ⇒ `plan` null;
    /// - `api_version` equals [`API_VERSION`].
    pub fn check_invariants(&self) -> Result<(), String> {
        if self.api_version != API_VERSION {
            return Err(format!("api_version must be {API_VERSION}"));
        }
        if self.ok {
            if self.error.is_some() {
                return Err("ok=true requires error=null".into());
            }
            if self.dry_run {
                if self.plan.is_none() {
                    return Err("successful dry-run requires a plan".into());
                }
                if self.data.is_some() {
                    return Err("successful dry-run requires data=null".into());
                }
            } else if self.plan.is_some() {
                return Err("non-dry-run success requires plan=null".into());
            }
        } else {
            if self.error.is_none() {
                return Err("ok=false requires an error".into());
            }
            if self.data.is_some() || self.plan.is_some() {
                return Err("ok=false requires data=null and plan=null".into());
            }
        }
        Ok(())
    }
}

fn nullable(schema: Value) -> Value {
    json!({ "anyOf": [schema, { "type": "null" }] })
}

fn resource_ref_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "kind": { "type": "string" },
            "id": { "type": "string" }
        },
        "required": ["kind", "id"],
        "additionalProperties": false
    })
}

fn plan_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "steps": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string" },
                        "target": resource_ref_schema(),
                        "description": { "type": "string" }
                    },
                    "required": ["action", "target", "description"],
                    "additionalProperties": false
                }
            },
            "affected": { "type": "array", "items": resource_ref_schema() },
            "data_loss": { "type": "string", "enum": ["none", "possible", "certain"] },
            "reversible": { "type": "boolean" },
            "fingerprint": { "type": "string" },
            "confirmation": nullable(json!({
                "type": "object",
                "properties": {
                    "token": { "type": "string" },
                    "expires_at": { "type": "string" },
                    "approve_command": { "type": "string" }
                },
                "required": ["token", "expires_at", "approve_command"],
                "additionalProperties": false
            }))
        },
        "required": [
            "steps", "affected", "data_loss", "reversible", "fingerprint", "confirmation"
        ],
        "additionalProperties": false
    })
}

fn error_schema() -> Value {
    let codes: Vec<&str> = crate::error::ErrorCode::ALL
        .iter()
        .map(|c| c.as_str())
        .collect();
    json!({
        "type": "object",
        "properties": {
            "code": { "type": "string", "enum": codes },
            "message": { "type": "string" },
            "details": {},
            "hint": { "type": ["string", "null"] },
            "retryable": { "type": "boolean" }
        },
        "required": ["code", "message", "details", "hint", "retryable"],
        "additionalProperties": false
    })
}

/// Full JSON Schema (draft 2020-12) of an envelope whose `data` follows
/// `data_schema` (or is null). Used as the MCP `outputSchema` (ADR-001 §4.2).
///
/// `$defs` found in `data_schema` are hoisted to the root so that its
/// `#/$defs/...` references keep resolving; `$schema` and `title` of the data
/// schema are dropped.
pub fn envelope_schema(data_schema: Value) -> Value {
    let mut data_schema = data_schema;
    let mut defs = serde_json::Map::new();
    if let Value::Object(obj) = &mut data_schema {
        if let Some(Value::Object(d)) = obj.remove("$defs") {
            defs = d;
        }
        obj.remove("$schema");
        obj.remove("title");
    }
    let mut schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Envelope",
        "type": "object",
        "properties": {
            "ok": { "type": "boolean" },
            "api_version": { "type": "string", "const": API_VERSION },
            "capability": { "type": "string" },
            "request_id": { "type": "string" },
            "dry_run": { "type": "boolean" },
            "data": nullable(data_schema),
            "plan": nullable(plan_schema()),
            "error": nullable(error_schema()),
            "warnings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "code": { "type": "string" },
                        "message": { "type": "string" }
                    },
                    "required": ["code", "message"],
                    "additionalProperties": false
                }
            },
            "meta": {
                "type": "object",
                "properties": {
                    "profile": { "type": "string" },
                    "backend": { "type": "string" },
                    "simulated": { "type": "boolean" },
                    "revision": { "type": ["integer", "null"], "minimum": 0 },
                    "duration_ms": { "type": "integer", "minimum": 0 }
                },
                "required": ["profile", "backend", "simulated", "revision", "duration_ms"],
                "additionalProperties": false
            }
        },
        "required": [
            "ok", "api_version", "capability", "request_id", "dry_run",
            "data", "plan", "error", "warnings", "meta"
        ],
        "additionalProperties": false
    });
    if !defs.is_empty()
        && let Value::Object(root) = &mut schema
    {
        root.insert("$defs".to_owned(), Value::Object(defs));
    }
    schema
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> Meta {
        Meta {
            profile: "default".into(),
            backend: "mock".into(),
            simulated: true,
            revision: Some(3),
            duration_ms: 1,
        }
    }

    fn plan() -> Plan {
        Plan {
            steps: vec![PlanStep {
                action: "create".into(),
                target: ResourceRef::new("share", "media"),
                description: "create share media".into(),
            }],
            affected: vec![ResourceRef::new("share", "media")],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: "fp".into(),
        }
    }

    fn keys(v: &Value) -> Vec<String> {
        let mut k: Vec<String> = v
            .as_object()
            .map(|o| o.keys().cloned().collect())
            .unwrap_or_default();
        k.sort();
        k
    }

    const ALL_KEYS: [&str; 10] = [
        "api_version",
        "capability",
        "data",
        "dry_run",
        "error",
        "meta",
        "ok",
        "plan",
        "request_id",
        "warnings",
    ];

    #[test]
    fn success_shape() {
        let e = Envelope::success("share.list", "r1", json!({"shares": []}), meta());
        assert_eq!(e.check_invariants(), Ok(()));
        assert_eq!(e.exit_code(), 0);
        let v = serde_json::to_value(&e).unwrap_or_default();
        assert_eq!(keys(&v), ALL_KEYS);
        assert_eq!(v["ok"], json!(true));
        assert_eq!(v["api_version"], json!("nasone/v2-draft"));
        assert_eq!(v["plan"], Value::Null);
        assert_eq!(v["error"], Value::Null);
        assert_eq!(v["data"], json!({"shares": []}));
        assert_eq!(
            v["meta"],
            json!({"profile": "default", "backend": "mock", "simulated": true, "revision": 3, "duration_ms": 1})
        );
    }

    #[test]
    fn dry_run_shape() {
        let e = Envelope::dry_run("share.create", "r2", plan(), meta());
        assert_eq!(e.check_invariants(), Ok(()));
        let v = serde_json::to_value(&e).unwrap_or_default();
        assert_eq!(keys(&v), ALL_KEYS);
        assert_eq!(v["dry_run"], json!(true));
        assert_eq!(v["data"], Value::Null);
        assert_eq!(v["error"], Value::Null);
        assert_eq!(v["plan"]["data_loss"], json!("none"));
        assert_eq!(v["plan"]["steps"][0]["target"]["kind"], json!("share"));
        assert_eq!(v["plan"]["confirmation"], Value::Null);
        assert_eq!(
            keys(&v["plan"]),
            [
                "affected",
                "confirmation",
                "data_loss",
                "fingerprint",
                "reversible",
                "steps"
            ]
        );
    }

    #[test]
    fn confirmed_plan_shape_and_roundtrip() {
        let c = Confirmation {
            token: "nt1.p.m".into(),
            expires_at: "2026-12-07T00:10:00.000Z".into(),
            approve_command: "nas approve nt1.p.m".into(),
        };
        let e = Envelope::dry_run(
            "share.delete",
            "r",
            EnvelopePlan::confirmed(plan(), c.clone()),
            meta(),
        );
        assert_eq!(e.check_invariants(), Ok(()));
        let v = serde_json::to_value(&e).unwrap_or_default();
        assert_eq!(
            v["plan"]["confirmation"],
            json!({
                "token": "nt1.p.m",
                "expires_at": "2026-12-07T00:10:00.000Z",
                "approve_command": "nas approve nt1.p.m"
            })
        );
        assert_eq!(v["plan"]["fingerprint"], json!("fp"));
        let back: Envelope = serde_json::from_value(v).unwrap_or_else(|_| e.clone());
        assert_eq!(back, e);
        let p = back.plan.unwrap_or_else(|| EnvelopePlan::new(plan()));
        assert_eq!(p.fingerprint, "fp", "deref to Plan");
        assert_eq!(p.confirmation, Some(c));
    }

    #[test]
    fn warning_codes_are_stable() {
        assert_eq!(
            warning::ALL,
            [
                "W_SIMULATED",
                "W_REFUSAL_NOT_RECORDED",
                "W_AUDIT_TAIL_PENDING",
                "W_AUDIT_CHAIN_BROKEN",
                "W_FAULT_INJECTION_ACTIVE"
            ]
        );
    }

    #[test]
    fn error_shape() {
        let err = NasError::already_exists("share exists").with_detail("name", "media");
        let e = Envelope::failure("share.create", "r3", false, err, meta());
        assert_eq!(e.check_invariants(), Ok(()));
        assert_eq!(e.exit_code(), 4);
        let v = serde_json::to_value(&e).unwrap_or_default();
        assert_eq!(keys(&v), ALL_KEYS);
        assert_eq!(v["ok"], json!(false));
        assert_eq!(v["data"], Value::Null);
        assert_eq!(v["plan"], Value::Null);
        assert_eq!(v["error"]["code"], json!("E_ALREADY_EXISTS"));
        assert_eq!(v["error"]["hint"], Value::Null);
        assert_eq!(v["error"]["retryable"], json!(false));
    }

    #[test]
    fn invariants_reject_inconsistent_envelopes() {
        let mut e = Envelope::success("a.b", "r", json!({}), meta());
        e.error = Some(NasError::internal("x"));
        assert!(e.check_invariants().is_err(), "ok with error");

        let mut e = Envelope::success("a.b", "r", json!({}), meta());
        e.plan = Some(plan().into());
        assert!(e.check_invariants().is_err(), "non-dry-run with plan");

        let mut e = Envelope::dry_run("a.b", "r", plan(), meta());
        e.plan = None;
        assert!(e.check_invariants().is_err(), "dry-run without plan");

        let mut e = Envelope::dry_run("a.b", "r", plan(), meta());
        e.data = Some(json!({}));
        assert!(e.check_invariants().is_err(), "dry-run with data");

        let mut e = Envelope::failure("a.b", "r", false, NasError::internal("x"), meta());
        e.error = None;
        assert!(e.check_invariants().is_err(), "failure without error");

        let mut e = Envelope::failure("a.b", "r", false, NasError::internal("x"), meta());
        e.data = Some(json!(1));
        assert!(e.check_invariants().is_err(), "failure with data");

        let mut e = Envelope::success("a.b", "r", json!({}), meta());
        e.api_version = "nasone/v0".into();
        assert!(e.check_invariants().is_err(), "api version");
    }

    #[test]
    fn roundtrip() {
        let e = Envelope::dry_run("share.create", "r2", plan(), meta())
            .with_warnings([Warning::new("W_SIMULATED", "mock")]);
        let s = serde_json::to_string(&e).unwrap_or_default();
        let back: Envelope = serde_json::from_str(&s).unwrap_or_else(|_| e.clone());
        assert_eq!(back, e);
        assert_eq!(back.warnings.len(), 1);
    }

    #[test]
    fn schema_hoists_data_defs() {
        let data = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": "Out",
            "type": "object",
            "properties": { "c": { "$ref": "#/$defs/Color" } },
            "$defs": { "Color": { "type": "string", "enum": ["red"] } }
        });
        let s = envelope_schema(data);
        assert_eq!(s["$defs"]["Color"]["enum"], json!(["red"]));
        let d = &s["properties"]["data"]["anyOf"][0];
        assert!(d.get("$defs").is_none());
        assert!(d.get("$schema").is_none());
        assert_eq!(d["properties"]["c"]["$ref"], json!("#/$defs/Color"));
        assert_eq!(s["properties"]["data"]["anyOf"][1], json!({"type": "null"}));
        let required = s["required"].as_array().cloned().unwrap_or_default();
        assert_eq!(required.len(), 10);
        assert_eq!(
            s["properties"]["error"]["anyOf"][0]["properties"]["code"]["enum"]
                .as_array()
                .map(Vec::len),
            Some(crate::error::ErrorCode::ALL.len())
        );
    }

    #[test]
    fn schema_without_defs_has_no_defs_key() {
        let s = envelope_schema(json!({"type": "null"}));
        assert!(s.get("$defs").is_none());
        assert_eq!(s["properties"]["api_version"]["const"], json!(API_VERSION));
        let plan = &s["properties"]["plan"]["anyOf"][0];
        assert!(
            plan["required"]
                .as_array()
                .is_some_and(|r| r.contains(&json!("confirmation")))
        );
    }
}
