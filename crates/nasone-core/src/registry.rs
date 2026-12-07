//! Capability registry, registration checks, shared input validation and the
//! catalog (ADR-001 §3.1, §4.1, §4.2).
//!
//! Capabilities implement one of [`ProbeCapability`], [`ReadCapability`] or
//! [`WriteCapability`] and are registered with `register_probe/read/write`.
//! Registration erases the types into a [`CapabilityDescriptor`] (schemas,
//! validator; used by every check, input validation and the catalog) plus an
//! executable [`Handler`] used by `LocalInvoker`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use schemars::JsonSchema;
use schemars::generate::SchemaSettings;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::backend::{BackendInfo, Txn, View};
use crate::canon::{self, Basis};
use crate::envelope::{API_VERSION, Plan, envelope_schema};
use crate::error::{ErrorCode, ErrorInfo, NasError, error_table};
use crate::invoke::Ctx;

// ---------------------------------------------------------------------------
// Risk, stability, spec
// ---------------------------------------------------------------------------

/// Risk level of a capability. Ordered: `Read < Write < Destructive < Admin`.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    /// Reads state only.
    Read,
    /// Creates or modifies state without losing data.
    Write,
    /// May lose data; needs a plan token and human approval (ADR-002 K7).
    Destructive,
    /// Changes who can access data; needs a plan token and human approval.
    Admin,
}

impl Risk {
    /// Whether the risk is high (`destructive` or `admin`): such capabilities
    /// take `confirm_token` and need human approval (ADR-002 K7).
    pub const fn is_high(self) -> bool {
        matches!(self, Risk::Destructive | Risk::Admin)
    }

    /// All risks in ascending order.
    pub const ALL: [Risk; 4] = [Risk::Read, Risk::Write, Risk::Destructive, Risk::Admin];

    /// Lowercase name (`"read"`, ...).
    pub const fn as_str(self) -> &'static str {
        match self {
            Risk::Read => "read",
            Risk::Write => "write",
            Risk::Destructive => "destructive",
            Risk::Admin => "admin",
        }
    }

    /// Parses the lowercase name.
    pub fn parse(s: &str) -> Option<Risk> {
        Risk::ALL.into_iter().find(|r| r.as_str() == s)
    }
}

impl fmt::Display for Risk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// API stability of a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Stability {
    /// Covered by the compatibility contract.
    Stable,
    /// May change with notice.
    Beta,
    /// May change or disappear without notice.
    Experimental,
}

/// A documented example invocation of a capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Example {
    /// Short title.
    pub title: &'static str,
    /// Input as JSON object text, e.g. `{"name":"media","volume":"volume1"}`.
    /// Must validate against the capability input (checked at registration).
    pub args: &'static str,
    /// Optional note (empty string when none).
    pub note: &'static str,
}

/// Static description of a capability (ADR-001 §3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CapabilitySpec {
    /// Capability id, `<resource>.<verb>` (e.g. `"share.create"`).
    pub id: &'static str,
    /// One-line summary.
    pub summary: &'static str,
    /// When to use it and its side effects.
    pub description: &'static str,
    /// Risk level.
    pub risk: Risk,
    /// Whether repeating the call with the same input has no further effect.
    pub idempotent: bool,
    /// Stability.
    pub stability: Stability,
    /// Domain errors the capability may return.
    pub errors: &'static [ErrorCode],
    /// Examples (at least one).
    pub examples: &'static [Example],
    /// Input fields that may be given positionally on the CLI, in order.
    pub positional: &'static [&'static str],
    /// Free-form tags. [`JOB_TAG`] marks a Job-starting capability.
    pub tags: &'static [&'static str],
}

impl CapabilitySpec {
    /// Whether the spec carries [`JOB_TAG`] (ADR-003 K29).
    pub fn starts_job(&self) -> bool {
        self.tags.contains(&JOB_TAG)
    }
}

/// Which capability trait a capability implements.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CapabilityKind {
    /// Needs no readable state.
    Probe,
    /// Reads state inside `Backend::read`.
    Read,
    /// Plans and applies a change inside `Backend::write`.
    Write,
}

/// Empty input for capabilities that take no arguments.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoInput {}

// ---------------------------------------------------------------------------
// Naming
// ---------------------------------------------------------------------------

/// Transport fields stripped from input by the invoker (ADR-001 §4.1).
pub const RESERVED_FIELDS: [&str; 2] = ["dry_run", "confirm_token"];

/// Reserved input names that no external input may carry (ADR-002 K8,
/// §4.4): approval and actor come only from trusted front-end code. Present
/// in input → `E_VALIDATION` (`reserved_field`); no capability may declare
/// them.
pub const RESERVED_INPUT_FIELDS: [&str; 2] = ["approval", "actor"];

/// JSON Schema extension marking a secret input field
/// (`#[schemars(extend("x-nasone-secret" = true))]`, ADR-002 §8).
pub const SECRET_MARKER: &str = "x-nasone-secret";

/// Top-level CLI commands built into the front end; no capability path may
/// start with them. (`doctor` is not reserved: `nas doctor` is the alias of the
/// `doctor.run` capability group. `audit` is not reserved either: it is the
/// `audit.verify` group, which the CLI extends with the built-in `repair` and
/// `reanchor`; see [`RESERVED_LEAVES`].)
pub const RESERVED_COMMANDS: [&str; 6] = ["approve", "help", "init", "key", "migrate", "version"];

/// CLI paths of built-in commands inside a capability group (ADR-002 §6.2,
/// ADR-003 §3: `nas job wait`); no capability may use them.
pub const RESERVED_LEAVES: [&str; 3] = ["audit.repair", "audit.reanchor", "job.wait"];

/// Tag of a capability whose committed call starts a Job (ADR-003 K29).
/// Only write-kind capabilities may carry it, their `WriteCapability::STARTS_JOB`
/// must be `true`, and their Output must be exactly `{ job }`.
pub const JOB_TAG: &str = "job";

/// The single Output member of a Job-starting capability (ADR-003 §6.3).
pub const JOB_OUTPUT_FIELD: &str = "job";

/// The input field naming the Job of a [`JobTransition`] (ADR-003 §3).
pub const JOB_ID_FIELD: &str = "id";

/// Capability groups whose queries need a v3 state (ADR-003 §5.1): on an
/// older state they answer `E_STATE_VERSION` (`direction = "older"`).
pub const STATE_V3_GROUPS: [&str; 2] = ["storage", "job"];

/// The two Job transitions after the start (ADR-003 K18, §6.3), each tied
/// to its fixed capability id. The invoker runs their decision order
/// (find, origin, terminal and due shortcuts) before the capability's own
/// `plan`/`apply`; registration checks the shape the invoker relies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobTransition {
    /// `job.settle`: only its own write permission.
    Settle,
    /// `job.cancel`: also needs the permission to start the Job (K25).
    Cancel,
}

impl JobTransition {
    /// Every transition.
    pub const ALL: [JobTransition; 2] = [JobTransition::Settle, JobTransition::Cancel];

    /// The fixed capability id.
    pub const fn id(self) -> &'static str {
        match self {
            JobTransition::Settle => "job.settle",
            JobTransition::Cancel => "job.cancel",
        }
    }

    /// The transition of capability `id`, if it is one.
    pub fn for_id(id: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.id() == id)
    }
}

/// Maximum MCP tool-name length.
pub const MCP_TOOL_MAX_LEN: usize = 64;

/// A CLI global flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct GlobalFlag {
    /// Long flag, e.g. `"--profile"`.
    pub flag: &'static str,
    /// Value placeholder, if the flag takes a value.
    pub value: Option<&'static str>,
    /// Environment variable fallback, if any.
    pub env: Option<&'static str>,
    /// One-line description.
    pub description: &'static str,
}

/// CLI global flags (ADR-001 §4.1). Input field flags may not collide with them.
pub const GLOBAL_FLAGS: &[GlobalFlag] = &[
    GlobalFlag {
        flag: "--json",
        value: None,
        env: None,
        description: "Print exactly one JSON envelope on stdout (default when stdout is not a TTY).",
    },
    GlobalFlag {
        flag: "--dry-run",
        value: None,
        env: None,
        description: "Plan a write without changing anything; returns the plan.",
    },
    GlobalFlag {
        flag: "--yes",
        value: None,
        env: None,
        description: "Accepted but has no effect; never replaces a plan token or human approval.",
    },
    GlobalFlag {
        flag: "--profile",
        value: Some("<name>"),
        env: Some("NASONE_PROFILE"),
        description: "Policy profile to use.",
    },
    GlobalFlag {
        flag: "--state-dir",
        value: Some("<path>"),
        env: Some("NASONE_STATE_DIR"),
        description: "Root directory for configuration and state.",
    },
    GlobalFlag {
        flag: "--input",
        value: Some("<@file|-|json>"),
        env: None,
        description: "Whole input as JSON; mutually exclusive with field flags.",
    },
    GlobalFlag {
        flag: "--help",
        value: None,
        env: None,
        description: "Show help.",
    },
    GlobalFlag {
        flag: "--version",
        value: None,
        env: None,
        description: "Show version.",
    },
];

fn is_valid_segment(seg: &str) -> bool {
    let bytes = seg.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    if !first.is_ascii_lowercase() || seg.ends_with('_') || seg.contains("__") {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Checks the capability id format: at least two `.`-separated segments, each
/// matching `[a-z][a-z0-9]*(_[a-z0-9]+)*`.
pub fn validate_capability_id(id: &str) -> Result<(), String> {
    let segs: Vec<&str> = id.split('.').collect();
    if segs.len() < 2 {
        return Err("id must be `<resource>.<verb>` (at least two segments)".into());
    }
    if let Some(bad) = segs.iter().find(|s| !is_valid_segment(s)) {
        return Err(format!(
            "segment `{bad}` must match [a-z][a-z0-9]*(_[a-z0-9]+)*"
        ));
    }
    Ok(())
}

/// MCP tool name: `nas_` + id with `.` replaced by `_` (ADR-001 §4.2).
pub fn mcp_tool_name(id: &str) -> String {
    format!("nas_{}", id.replace('.', "_"))
}

/// Checks an MCP tool name: `[a-z0-9_]`, at most 64 characters.
pub fn validate_mcp_tool_name(name: &str) -> Result<(), String> {
    if name.len() > MCP_TOOL_MAX_LEN {
        return Err(format!(
            "tool name is {} characters (max {MCP_TOOL_MAX_LEN})",
            name.len()
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err("tool name must match [a-z0-9_]".into());
    }
    Ok(())
}

/// CLI path: id split on `.`, with `_` in segments shown as `-`
/// (`share.create` → `["share", "create"]`).
pub fn cli_path(id: &str) -> Vec<String> {
    id.split('.').map(|s| s.replace('_', "-")).collect()
}

/// CLI flag for an input field (`volume_name` → `--volume-name`).
pub fn field_flag(field: &str) -> String {
    format!("--{}", field.replace('_', "-"))
}

/// CLI negated flag for a boolean field (`force` → `--no-force`).
pub fn negated_field_flag(field: &str) -> String {
    format!("--no-{}", field.replace('_', "-"))
}

/// CLI flag reading a secret field from stdin (`password` →
/// `--password-stdin`, ADR-002 §8).
pub fn secret_stdin_flag(field: &str) -> String {
    format!("--{}-stdin", field.replace('_', "-"))
}

/// CLI flag reading a secret field from a file (`password` →
/// `--password-file`, ADR-002 §8).
pub fn secret_file_flag(field: &str) -> String {
    format!("--{}-file", field.replace('_', "-"))
}

fn is_valid_field_name(name: &str) -> bool {
    is_valid_segment(name)
}

// ---------------------------------------------------------------------------
// Input schema analysis (flat rule)
// ---------------------------------------------------------------------------

/// Value kind of a flat input field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase", tag = "type", content = "values")]
pub enum FieldKind {
    /// JSON string.
    String,
    /// JSON integer.
    Integer,
    /// JSON number.
    Number,
    /// JSON boolean.
    Boolean,
    /// One of a fixed set of strings.
    Enum(Vec<String>),
}

impl FieldKind {
    fn matches(&self, v: &Value) -> bool {
        match self {
            FieldKind::String => v.is_string(),
            FieldKind::Integer => v.is_i64() || v.is_u64(),
            FieldKind::Number => v.is_number(),
            FieldKind::Boolean => v.is_boolean(),
            FieldKind::Enum(values) => v.as_str().is_some_and(|s| values.iter().any(|x| x == s)),
        }
    }

    fn expected(&self) -> String {
        match self {
            FieldKind::String => "string".into(),
            FieldKind::Integer => "integer".into(),
            FieldKind::Number => "number".into(),
            FieldKind::Boolean => "boolean".into(),
            FieldKind::Enum(values) => format!("one of {}", values.join(", ")),
        }
    }
}

/// One field of a flat capability input, derived from its JSON Schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InputField {
    /// Field name (snake_case).
    pub name: String,
    /// Element kind.
    pub kind: FieldKind,
    /// Whether the field is an array of `kind`.
    pub array: bool,
    /// Whether the field must be present.
    pub required: bool,
    /// Whether `null` is accepted (an `Option`).
    pub nullable: bool,
    /// Field description from doc comments, if any.
    pub description: Option<String>,
    /// Whether the field is secret (`x-nasone-secret: true`, ADR-002 §8):
    /// never a valued flag, never positional, never echoed.
    pub secret: bool,
}

impl InputField {
    /// CLI flags this field occupies: `--x`, plus `--no-x` for booleans; a
    /// secret field has no valued flag and occupies `--x-stdin` and
    /// `--x-file` instead.
    pub fn flags(&self) -> Vec<String> {
        if self.secret {
            return vec![secret_stdin_flag(&self.name), secret_file_flag(&self.name)];
        }
        let mut flags = vec![field_flag(&self.name)];
        if self.kind == FieldKind::Boolean && !self.array {
            flags.push(negated_field_flag(&self.name));
        }
        flags
    }

    fn check(&self, v: &Value) -> bool {
        if v.is_null() {
            return self.nullable;
        }
        if self.array {
            v.as_array()
                .is_some_and(|items| items.iter().all(|i| self.kind.matches(i)))
        } else {
            self.kind.matches(v)
        }
    }

    fn expected(&self) -> String {
        let base = if self.array {
            format!("array of {}", self.kind.expected())
        } else {
            self.kind.expected()
        };
        if self.nullable {
            format!("{base} or null")
        } else {
            base
        }
    }
}

/// Failure of the flat-input rule: offending field (if any) and reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlatError {
    /// Offending field, or `None` for the root.
    pub field: Option<String>,
    /// Reason.
    pub reason: String,
}

const MAX_REF_DEPTH: usize = 16;

fn resolve_ref<'a>(root: &'a Value, mut schema: &'a Value) -> Result<&'a Value, String> {
    for _ in 0..MAX_REF_DEPTH {
        let Some(r) = schema.get("$ref").and_then(Value::as_str) else {
            return Ok(schema);
        };
        let Some(name) = r.strip_prefix("#/$defs/") else {
            return Err(format!("unsupported $ref `{r}`"));
        };
        schema = root
            .get("$defs")
            .and_then(|d| d.get(name))
            .ok_or_else(|| format!("unresolved $ref `{r}`"))?;
    }
    Err("$ref chain too deep".into())
}

fn string_values(schema: &Value) -> Option<Vec<String>> {
    if let Some(c) = schema.get("const") {
        return c.as_str().map(|s| vec![s.to_owned()]);
    }
    let values = schema.get("enum")?.as_array()?;
    values
        .iter()
        .map(|v| v.as_str().map(str::to_owned))
        .collect()
}

fn is_null_schema(schema: &Value) -> bool {
    schema.get("type").and_then(Value::as_str) == Some("null")
}

/// Analyses one property schema: returns (kind, array, nullable).
fn analyze_property(
    root: &Value,
    schema: &Value,
    allow_array: bool,
) -> Result<(FieldKind, bool, bool), String> {
    let schema = resolve_ref(root, schema)?;
    if let Some(values) = string_values(schema) {
        return Ok((FieldKind::Enum(values), false, false));
    }
    for key in ["anyOf", "oneOf"] {
        let Some(branches) = schema.get(key).and_then(Value::as_array) else {
            continue;
        };
        let resolved: Vec<&Value> = branches
            .iter()
            .map(|b| resolve_ref(root, b))
            .collect::<Result<_, _>>()?;
        // A union of string constants is an enum.
        let all_values: Option<Vec<Vec<String>>> =
            resolved.iter().map(|b| string_values(b)).collect();
        if let Some(all) = all_values {
            return Ok((FieldKind::Enum(all.concat()), false, false));
        }
        let non_null: Vec<&Value> = resolved
            .iter()
            .copied()
            .filter(|b| !is_null_schema(b))
            .collect();
        let has_null = non_null.len() != resolved.len();
        return match non_null.as_slice() {
            [single] => {
                let (kind, array, nullable) = analyze_property(root, single, allow_array)?;
                Ok((kind, array, nullable || has_null))
            }
            _ => Err(format!("`{key}` unions are not allowed in flat input")),
        };
    }
    let mut types: Vec<&str> = match schema.get("type") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => return Err("field schema has no type".into()),
    };
    let nullable = types.contains(&"null");
    types.retain(|t| *t != "null");
    let [ty] = types.as_slice() else {
        return Err("field must have exactly one non-null type".into());
    };
    let kind = match *ty {
        "string" => FieldKind::String,
        "integer" => FieldKind::Integer,
        "number" => FieldKind::Number,
        "boolean" => FieldKind::Boolean,
        "array" if allow_array => {
            let items = schema
                .get("items")
                .ok_or_else(|| "array field has no `items`".to_owned())?;
            let (kind, _, item_nullable) =
                analyze_property(root, items, false).map_err(|e| format!("array items: {e}"))?;
            if item_nullable {
                return Err("array items may not be null".into());
            }
            return Ok((kind, true, nullable));
        }
        "array" => return Err("nested arrays are not allowed".into()),
        "object" => return Err("nested objects are not allowed".into()),
        other => return Err(format!("type `{other}` is not allowed")),
    };
    Ok((kind, false, nullable))
}

fn is_secret_schema(schema: &Value) -> bool {
    schema.get(SECRET_MARKER) == Some(&Value::Bool(true))
}

/// JSON pointer of the first `x-nasone-secret: true` anywhere in `schema`
/// (including `$defs`), if any.
fn find_secret_marker(schema: &Value, path: &mut Vec<String>) -> Option<String> {
    match schema {
        Value::Object(obj) => {
            if is_secret_schema(schema) {
                return Some(format!("/{}", path.join("/")));
            }
            for (k, v) in obj {
                path.push(k.replace('~', "~0").replace('/', "~1"));
                let found = find_secret_marker(v, path);
                path.pop();
                if found.is_some() {
                    return found;
                }
            }
            None
        }
        Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                path.push(i.to_string());
                let found = find_secret_marker(v, path);
                path.pop();
                if found.is_some() {
                    return found;
                }
            }
            None
        }
        _ => None,
    }
}

/// Applies the flat-input rule (ADR-001 §3.1) to an input JSON Schema and
/// returns its fields in schema order.
///
/// The root must be an object with `additionalProperties: false` (use
/// `#[serde(deny_unknown_fields)]`); fields may be string, integer, number,
/// boolean, string enum, arrays of those, and `Option` of any of them.
pub fn analyze_input_schema(schema: &Value) -> Result<Vec<InputField>, FlatError> {
    let root_err = |reason: &str| FlatError {
        field: None,
        reason: reason.to_owned(),
    };
    if schema.get("type").and_then(Value::as_str) != Some("object") {
        return Err(root_err("input must be a JSON object type"));
    }
    if schema.get("additionalProperties") != Some(&Value::Bool(false)) {
        return Err(root_err(
            "input must reject unknown fields (add #[serde(deny_unknown_fields)])",
        ));
    }
    let empty = Map::new();
    let props = match schema.get("properties") {
        None => &empty,
        Some(Value::Object(p)) => p,
        Some(_) => return Err(root_err("`properties` must be an object")),
    };
    let required: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|r| r.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    props
        .iter()
        .map(|(name, prop)| {
            let (kind, array, nullable) =
                analyze_property(schema, prop, true).map_err(|reason| FlatError {
                    field: Some(name.clone()),
                    reason,
                })?;
            Ok(InputField {
                name: name.clone(),
                kind,
                array,
                required: required.contains(name.as_str()),
                nullable,
                description: prop
                    .get("description")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                secret: is_secret_schema(prop),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Transport fields and input validation
// ---------------------------------------------------------------------------

/// Transport fields removed from the input before validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransportFields {
    /// `dry_run`, if present (always a boolean; `null` is rejected).
    pub dry_run: Option<bool>,
    /// `confirm_token`, if present (always a string; `null` is rejected).
    pub confirm_token: Option<String>,
}

impl TransportFields {
    /// Whether a dry-run was requested.
    pub fn is_dry_run(&self) -> bool {
        self.dry_run == Some(true)
    }
}

fn transport_type_error(field: &str, expected: &str) -> NasError {
    NasError::validation(format!("`{field}` must be a {expected}"))
        .with_detail("field", field)
        .with_detail("reason", "type_mismatch")
        .with_detail("expected", expected)
}

/// Removes `dry_run` and `confirm_token` from a JSON object input and returns
/// them. Types are strict: `dry_run` must be a boolean and `confirm_token` a
/// string; an explicit `null` or any other type is `E_VALIDATION` (it never
/// defaults to executing). An explicit `"dry_run": false` is kept as
/// `Some(false)` so read/probe capabilities can reject it.
///
/// The reserved names `approval` and `actor` (ADR-002 K8) are rejected with
/// `E_VALIDATION` (`reserved_field`) whatever their value.
///
/// Non-object input is left untouched (validation rejects it later). Whether
/// the capability accepts the fields at all is checked by
/// [`RegisteredCapability::check_transport`].
pub fn strip_transport_fields(input: &mut Value) -> Result<TransportFields, NasError> {
    let mut out = TransportFields::default();
    let Value::Object(obj) = input else {
        return Ok(out);
    };
    if let Some(field) = RESERVED_INPUT_FIELDS.iter().find(|f| obj.contains_key(**f)) {
        return Err(NasError::validation(format!(
            "`{field}` is reserved and cannot be given as input"
        ))
        .with_detail("field", *field)
        .with_reason(crate::error::reason::RESERVED_FIELD));
    }
    match obj.remove("dry_run") {
        None => {}
        Some(Value::Bool(b)) => out.dry_run = Some(b),
        Some(_) => return Err(transport_type_error("dry_run", "boolean")),
    }
    match obj.remove("confirm_token") {
        None => {}
        Some(Value::String(s)) => out.confirm_token = Some(s),
        Some(_) => return Err(transport_type_error("confirm_token", "string")),
    }
    Ok(out)
}

fn transport_not_supported(capability: &str, field: &str, why: &str) -> NasError {
    validation_error(
        capability,
        format!("`{capability}` does not accept `{field}`: {why}"),
        crate::error::reason::TRANSPORT_FIELD_NOT_SUPPORTED,
    )
    .with_detail("field", field)
}

/// Checks which transport fields a capability exposes (ADR-002 §3, §9):
/// `dry_run` (any value, including `false`) only on write-kind capabilities;
/// `confirm_token` only on high-risk (`destructive`/`admin`) ones.
fn check_transport_for(
    capability: &str,
    kind: CapabilityKind,
    risk: Risk,
    t: &TransportFields,
) -> Result<(), NasError> {
    if t.dry_run.is_some() && kind != CapabilityKind::Write {
        return Err(transport_not_supported(
            capability,
            "dry_run",
            "dry-run applies only to write capabilities",
        ));
    }
    if t.confirm_token.is_some() && !risk.is_high() {
        return Err(transport_not_supported(
            capability,
            "confirm_token",
            "plan tokens apply only to destructive and admin capabilities",
        ));
    }
    Ok(())
}

/// Deserialization check against the typed input.
pub type InputValidator = fn(&Value) -> Result<(), String>;

fn serde_validator<I: DeserializeOwned>(v: &Value) -> Result<(), String> {
    I::deserialize(v).map(|_| ()).map_err(|e| e.to_string())
}

fn input_schema_for<I: JsonSchema>() -> Value {
    SchemaSettings::draft2020_12()
        .for_deserialize()
        .into_generator()
        .into_root_schema_for::<I>()
        .to_value()
}

fn output_schema_for<O: JsonSchema>() -> Value {
    SchemaSettings::draft2020_12()
        .for_serialize()
        .into_generator()
        .into_root_schema_for::<O>()
        .to_value()
}

fn validation_error(capability: &str, message: String, reason: &str) -> NasError {
    NasError::validation(message)
        .with_detail("capability", capability)
        .with_detail("reason", reason)
}

/// Replaces a validation error of a capability with secret input by a fixed
/// message whose details carry only `capability` and `reason` (ADR-002 §8:
/// nothing from the input is echoed, not even unknown field names).
fn redact_validation(capability: &str, e: NasError) -> NasError {
    let reason = e.reason().unwrap_or("invalid_value").to_owned();
    NasError::new(
        e.code,
        format!(
            "input of `{capability}` is invalid; details are withheld because it takes secret input"
        ),
    )
    .with_detail("capability", capability)
    .with_detail("reason", reason)
    .with_hint(format!("see `nas help schema {capability}`"))
}

/// Validates `input` (transport fields already stripped) against fields and
/// the typed deserializer. Shared by CLI and MCP through [`Registry`].
/// Errors of capabilities with secret fields are redacted.
fn validate_against(
    capability: &str,
    fields: &[InputField],
    validator: InputValidator,
    input: &Value,
) -> Result<(), NasError> {
    let r = validate_fields(capability, fields, validator, input);
    if fields.iter().any(|f| f.secret) {
        r.map_err(|e| redact_validation(capability, e))
    } else {
        r
    }
}

fn validate_fields(
    capability: &str,
    fields: &[InputField],
    validator: InputValidator,
    input: &Value,
) -> Result<(), NasError> {
    let Value::Object(obj) = input else {
        return Err(validation_error(
            capability,
            "input must be a JSON object".into(),
            "not_object",
        )
        .with_hint(format!("see `nas help schema {capability}`")));
    };
    for (key, value) in obj {
        let Some(field) = fields.iter().find(|f| &f.name == key) else {
            let allowed: Vec<&str> = fields.iter().map(|f| f.name.as_str()).collect();
            return Err(validation_error(
                capability,
                format!("unknown field `{key}`"),
                "unknown_field",
            )
            .with_detail("field", key.as_str())
            .with_detail("allowed", allowed)
            .with_hint(format!("see `nas help schema {capability}`")));
        };
        if !field.check(value) {
            let reason = match (&field.kind, value) {
                (FieldKind::Enum(_), Value::String(_)) => "invalid_enum",
                _ => "type_mismatch",
            };
            let mut err = validation_error(
                capability,
                format!("field `{key}` must be {}", field.expected()),
                reason,
            )
            .with_detail("field", key.as_str())
            .with_detail("expected", field.expected());
            if let FieldKind::Enum(values) = &field.kind {
                err = err.with_detail("allowed", values.clone());
            }
            return Err(err);
        }
    }
    if let Some(missing) = fields
        .iter()
        .find(|f| f.required && !obj.contains_key(&f.name))
    {
        return Err(validation_error(
            capability,
            format!("missing required field `{}`", missing.name),
            "missing_field",
        )
        .with_detail("field", missing.name.as_str()));
    }
    validator(input).map_err(|msg| {
        validation_error(capability, format!("invalid input: {msg}"), "invalid_value")
    })
}

// ---------------------------------------------------------------------------
// Typed capabilities and their type-erased handlers
// ---------------------------------------------------------------------------

/// A capability that needs no readable state (e.g. `system.info`).
pub trait ProbeCapability: Send + Sync + 'static {
    /// Flat input; use `#[serde(deny_unknown_fields)]`.
    type Input: DeserializeOwned + JsonSchema;
    /// Output placed in `data`.
    type Output: Serialize + JsonSchema;
    /// Static spec.
    const SPEC: CapabilitySpec;
    /// Runs the probe.
    fn run(&self, cx: &Ctx<'_>, input: Self::Input) -> Result<Self::Output, NasError>;
}

/// A capability that reads state inside `Backend::read`.
pub trait ReadCapability: Send + Sync + 'static {
    /// Flat input; use `#[serde(deny_unknown_fields)]`.
    type Input: DeserializeOwned + JsonSchema;
    /// Output placed in `data`.
    type Output: Serialize + JsonSchema;
    /// Static spec (risk must be `read`).
    const SPEC: CapabilitySpec;
    /// Reads from the loaded view.
    fn read(
        &self,
        cx: &Ctx<'_>,
        view: &dyn View,
        input: Self::Input,
    ) -> Result<Self::Output, NasError>;
}

/// A capability that changes state; it always has a plan.
pub trait WriteCapability: Send + Sync + 'static {
    /// Flat input; use `#[serde(deny_unknown_fields)]`.
    type Input: DeserializeOwned + JsonSchema;
    /// Output placed in `data`.
    type Output: Serialize + JsonSchema;
    /// Static spec (risk above `read`).
    const SPEC: CapabilitySpec;
    /// Plans against the freshly loaded state (under the write lock). Domain
    /// errors such as `E_ALREADY_EXISTS` are reported here.
    fn plan(&self, cx: &Ctx<'_>, view: &dyn View, input: &Self::Input) -> Result<Plan, NasError>;
    /// Stages the change in `txn`; runs right after a successful `plan` in the
    /// same lock.
    fn apply(
        &self,
        cx: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: Self::Input,
    ) -> Result<Self::Output, NasError>;

    /// Job declaration (ADR-003 K29, §8): `true` when a committed call starts
    /// a Job. Must agree with [`JOB_TAG`] in `SPEC.tags`, and the Output must
    /// then be exactly `{ job }` (checked at registration).
    const STARTS_JOB: bool = false;

    /// Closed list of `summary.facts` keys (ADR-003 §7.1). Non-empty declares
    /// a plan basis: only high-risk capabilities may, their
    /// [`basis`](Self::basis) then supplies the fingerprint and facts, and
    /// their `plan()` must leave `Plan::fingerprint` empty.
    const FACT_KEYS: &'static [&'static str] = &[];

    /// The plan basis `{ target, dependents, semantics }` on the same view
    /// and input as [`plan`](Self::plan), called right after it succeeds and
    /// only when [`FACT_KEYS`](Self::FACT_KEYS) is non-empty. Core seals it
    /// ([`crate::canon::seal_basis`]); a capability never computes its own
    /// fingerprint or facts.
    fn basis(
        &self,
        _cx: &Ctx<'_>,
        _view: &dyn View,
        _input: &Self::Input,
    ) -> Result<Basis, NasError> {
        Err(NasError::internal(format!(
            "`{}` declares no plan basis",
            Self::SPEC.id
        )))
    }
}

/// Type-erased probe.
pub trait ErasedProbe: Send + Sync {
    /// Decodes `input`, runs, encodes the output.
    fn run(&self, cx: &Ctx<'_>, input: &Value) -> Result<Value, NasError>;
}

/// Type-erased read.
pub trait ErasedRead: Send + Sync {
    /// Decodes `input`, reads, encodes the output.
    fn read(&self, cx: &Ctx<'_>, view: &dyn View, input: &Value) -> Result<Value, NasError>;
}

/// Type-erased write.
pub trait ErasedWrite: Send + Sync {
    /// Decodes `input` and plans.
    fn plan(&self, cx: &Ctx<'_>, view: &dyn View, input: &Value) -> Result<Plan, NasError>;
    /// Decodes `input`, applies, encodes the output.
    fn apply(&self, cx: &Ctx<'_>, txn: &mut dyn Txn, input: &Value) -> Result<Value, NasError>;
    /// Decodes `input` and builds the plan basis (ADR-003 §7.1).
    fn basis(&self, cx: &Ctx<'_>, view: &dyn View, input: &Value) -> Result<Basis, NasError>;
}

/// Executable form of a registered capability.
#[derive(Clone)]
pub enum Handler {
    /// Probe.
    Probe(Arc<dyn ErasedProbe>),
    /// Read.
    Read(Arc<dyn ErasedRead>),
    /// Write.
    Write(Arc<dyn ErasedWrite>),
}

impl fmt::Debug for Handler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Handler::Probe(_) => "Handler::Probe",
            Handler::Read(_) => "Handler::Read",
            Handler::Write(_) => "Handler::Write",
        })
    }
}

fn decode<I: DeserializeOwned + JsonSchema>(id: &str, input: &Value) -> Result<I, NasError> {
    I::deserialize(input).map_err(|e| {
        let err = validation_error(id, format!("invalid input: {e}"), "invalid_value");
        let schema = input_schema_for::<I>();
        if find_secret_marker(&schema, &mut Vec::new()).is_some() {
            redact_validation(id, err)
        } else {
            err
        }
    })
}

fn encode<O: Serialize>(id: &str, output: &O) -> Result<Value, NasError> {
    serde_json::to_value(output).map_err(|e| {
        NasError::internal(format!("cannot serialize output of `{id}`: {e}"))
            .with_detail("capability", id)
    })
}

struct ProbeAdapter<C>(C);
struct ReadAdapter<C>(C);
struct WriteAdapter<C>(C);

impl<C: ProbeCapability> ErasedProbe for ProbeAdapter<C> {
    fn run(&self, cx: &Ctx<'_>, input: &Value) -> Result<Value, NasError> {
        let id = C::SPEC.id;
        let out = self.0.run(cx, decode(id, input)?)?;
        encode(id, &out)
    }
}

impl<C: ReadCapability> ErasedRead for ReadAdapter<C> {
    fn read(&self, cx: &Ctx<'_>, view: &dyn View, input: &Value) -> Result<Value, NasError> {
        let id = C::SPEC.id;
        let out = self.0.read(cx, view, decode(id, input)?)?;
        encode(id, &out)
    }
}

impl<C: WriteCapability> ErasedWrite for WriteAdapter<C> {
    fn plan(&self, cx: &Ctx<'_>, view: &dyn View, input: &Value) -> Result<Plan, NasError> {
        let typed: C::Input = decode(C::SPEC.id, input)?;
        self.0.plan(cx, view, &typed)
    }

    fn apply(&self, cx: &Ctx<'_>, txn: &mut dyn Txn, input: &Value) -> Result<Value, NasError> {
        let id = C::SPEC.id;
        let out = self.0.apply(cx, txn, decode(id, input)?)?;
        encode(id, &out)
    }

    fn basis(&self, cx: &Ctx<'_>, view: &dyn View, input: &Value) -> Result<Basis, NasError> {
        let typed: C::Input = decode(C::SPEC.id, input)?;
        self.0.basis(cx, view, &typed)
    }
}

// ---------------------------------------------------------------------------
// Descriptors and registry
// ---------------------------------------------------------------------------

/// Type-erased description of a capability, built from its typed Input and
/// Output.
#[derive(Debug, Clone)]
pub struct CapabilityDescriptor {
    /// Static spec.
    pub spec: CapabilitySpec,
    /// Capability trait kind.
    pub kind: CapabilityKind,
    /// JSON Schema (draft 2020-12) of the input.
    pub input_schema: Value,
    /// JSON Schema (draft 2020-12) of the output (`data`).
    pub output_schema: Value,
    /// Typed deserialization check.
    pub validator: InputValidator,
}

impl CapabilityDescriptor {
    /// Builds a descriptor from typed `I` (input) and `O` (output).
    /// `I` should use `#[serde(deny_unknown_fields)]`.
    pub fn new<I, O>(spec: CapabilitySpec, kind: CapabilityKind) -> Self
    where
        I: DeserializeOwned + JsonSchema,
        O: JsonSchema,
    {
        Self {
            spec,
            kind,
            input_schema: input_schema_for::<I>(),
            output_schema: output_schema_for::<O>(),
            validator: serde_validator::<I>,
        }
    }
}

/// A capability that passed all registration checks.
#[derive(Debug, Clone)]
pub struct RegisteredCapability {
    descriptor: CapabilityDescriptor,
    fields: Vec<InputField>,
    cli_path: Vec<String>,
    mcp_tool: String,
    handler: Option<Handler>,
    fact_keys: &'static [&'static str],
}

impl RegisteredCapability {
    /// Whether a committed call starts a Job ([`JOB_TAG`], ADR-003 K29).
    pub fn starts_job(&self) -> bool {
        self.spec().starts_job()
    }

    /// The Job transition this capability performs (`job.settle`,
    /// `job.cancel`), if any (ADR-003 §6.3).
    pub fn job_transition(&self) -> Option<JobTransition> {
        JobTransition::for_id(self.id())
    }

    /// Whether the capability needs a v3 state (ADR-003 §5.1): the
    /// `storage.*` and `job.*` groups. Every write needs one too; this marks
    /// the queries that are refused on an older state.
    pub fn requires_state_v3(&self) -> bool {
        cli_path(self.id())
            .first()
            .is_some_and(|group| STATE_V3_GROUPS.contains(&group.as_str()))
    }

    /// The closed `summary.facts` key list; empty when the capability
    /// declares no plan basis.
    pub fn fact_keys(&self) -> &'static [&'static str] {
        self.fact_keys
    }

    /// Whether `plan()` is followed by a basis that core seals into the
    /// fingerprint and `summary.facts` (ADR-003 §7.1).
    pub fn declares_basis(&self) -> bool {
        !self.fact_keys.is_empty()
    }

    /// Static spec.
    pub fn spec(&self) -> &CapabilitySpec {
        &self.descriptor.spec
    }
    /// Capability id.
    pub fn id(&self) -> &'static str {
        self.descriptor.spec.id
    }
    /// Capability trait kind.
    pub fn kind(&self) -> CapabilityKind {
        self.descriptor.kind
    }
    /// Input JSON Schema.
    pub fn input_schema(&self) -> &Value {
        &self.descriptor.input_schema
    }
    /// Output (`data`) JSON Schema.
    pub fn output_schema(&self) -> &Value {
        &self.descriptor.output_schema
    }
    /// Flat input fields.
    pub fn fields(&self) -> &[InputField] {
        &self.fields
    }
    /// CLI path segments.
    pub fn cli_path(&self) -> &[String] {
        &self.cli_path
    }
    /// MCP tool name.
    pub fn mcp_tool(&self) -> &str {
        &self.mcp_tool
    }

    /// MCP `inputSchema`: the input schema, plus an optional boolean `dry_run`
    /// for write capabilities (ADR-001 §4.2) and an optional string
    /// `confirm_token` for high-risk ones (ADR-002 §3).
    pub fn mcp_input_schema(&self) -> Value {
        let mut schema = self.descriptor.input_schema.clone();
        if self.kind() != CapabilityKind::Write {
            return schema;
        }
        if !matches!(schema.get("properties"), Some(Value::Object(_)))
            && let Value::Object(root) = &mut schema
        {
            root.insert("properties".to_owned(), Value::Object(Map::new()));
        }
        if let Some(Value::Object(props)) = schema.get_mut("properties") {
            let dry_run = if self.is_high_risk() {
                "Plan only: return the plan and a confirmation token without changing anything."
            } else {
                "Plan only: return the plan without changing anything."
            };
            props.insert(
                "dry_run".to_owned(),
                json!({ "type": "boolean", "description": dry_run }),
            );
            if self.is_high_risk() {
                props.insert(
                    "confirm_token".to_owned(),
                    json!({
                        "type": "string",
                        "description": "Plan token from `plan.confirmation.token` of a dry-run. \
                            Executing also needs a human approval (`nas approve <token>`)."
                    }),
                );
            }
        }
        schema
    }

    /// Whether the capability is `destructive` or `admin`.
    pub fn is_high_risk(&self) -> bool {
        self.spec().risk.is_high()
    }

    /// Whether any input field is secret. Such capabilities are CLI-only
    /// (ADR-002 K12).
    pub fn has_secret_input(&self) -> bool {
        self.fields.iter().any(|f| f.secret)
    }

    /// MCP `outputSchema`: the flat envelope with this capability's `data`.
    pub fn mcp_output_schema(&self) -> Value {
        envelope_schema(self.descriptor.output_schema.clone())
    }

    /// Executable handler; `None` for catalog-only descriptors.
    pub fn handler(&self) -> Option<&Handler> {
        self.handler.as_ref()
    }

    /// Rejects transport fields this capability does not expose
    /// (`E_VALIDATION`, reason `transport_field_not_supported`).
    pub fn check_transport(&self, t: &TransportFields) -> Result<(), NasError> {
        check_transport_for(self.id(), self.kind(), self.spec().risk, t)
    }

    /// Whether the capability has an executable handler. Only executable
    /// capabilities are listed by [`Registry::iter`] and the catalog.
    pub fn is_executable(&self) -> bool {
        self.handler.is_some()
    }

    /// Validates input whose transport fields were already stripped.
    pub fn validate_input(&self, input: &Value) -> Result<(), NasError> {
        validate_against(self.id(), &self.fields, self.descriptor.validator, input)
    }
}

/// A registration check failure (ADR-001 §3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// The id is malformed.
    InvalidId {
        /// Capability id.
        id: String,
        /// Reason.
        reason: String,
    },
    /// The id is already registered.
    DuplicateId {
        /// Capability id.
        id: String,
    },
    /// The derived MCP tool name is invalid.
    InvalidMcpTool {
        /// Capability id.
        id: String,
        /// Derived tool name.
        tool: String,
        /// Reason.
        reason: String,
    },
    /// Two ids map to the same MCP tool name.
    McpToolCollision {
        /// Capability id.
        id: String,
        /// Already registered id.
        other: String,
        /// Tool name.
        tool: String,
    },
    /// The CLI path collides with a registered capability or built-in command.
    CliPathCollision {
        /// Capability id.
        id: String,
        /// Colliding capability id or `builtin:<command>`.
        other: String,
        /// CLI path of the new capability.
        path: String,
    },
    /// Risk does not fit the capability kind (probe/read must be `read`,
    /// write must be above `read`).
    KindRiskMismatch {
        /// Capability id.
        id: String,
        /// Kind.
        kind: CapabilityKind,
        /// Risk.
        risk: Risk,
    },
    /// An input field uses a reserved transport name.
    ReservedField {
        /// Capability id.
        id: String,
        /// Field.
        field: String,
    },
    /// An input field name is not snake_case `[a-z][a-z0-9]*(_[a-z0-9]+)*`.
    InvalidFieldName {
        /// Capability id.
        id: String,
        /// Field.
        field: String,
    },
    /// The input violates the flat rule.
    NotFlat {
        /// Capability id.
        id: String,
        /// Offending field, if any.
        field: Option<String>,
        /// Reason.
        reason: String,
    },
    /// Two fields, or a field and a global flag, map to the same CLI flag.
    FlagCollision {
        /// Capability id.
        id: String,
        /// Flag.
        flag: String,
        /// Field producing the flag.
        field: String,
        /// Other field, or `global`.
        other: String,
    },
    /// A positional name is not an input field.
    UnknownPositional {
        /// Capability id.
        id: String,
        /// Positional name.
        name: String,
    },
    /// A secret field is not a plain (non-array) string.
    InvalidSecretField {
        /// Capability id.
        id: String,
        /// Field.
        field: String,
    },
    /// A secret field is listed as positional.
    SecretPositional {
        /// Capability id.
        id: String,
        /// Field.
        field: String,
    },
    /// The output schema marks something secret; secrets never leave.
    SecretInOutput {
        /// Capability id.
        id: String,
        /// JSON pointer of the marker in the output schema.
        pointer: String,
    },
    /// A write-kind capability (write, destructive or admin) has a
    /// non-integer number field. Every committed change is audited and its
    /// input is token-bound as canonical JSON `c1`, which admits integers
    /// only (ADR-002 §4.3, §6.1).
    NonIntegerNumber {
        /// Capability id.
        id: String,
        /// Field.
        field: String,
    },
    /// The spec has no example.
    NoExamples {
        /// Capability id.
        id: String,
    },
    /// An example does not validate against the input.
    InvalidExample {
        /// Capability id.
        id: String,
        /// Example title.
        title: String,
        /// Reason.
        reason: String,
    },
    /// The Job declaration is inconsistent (ADR-003 K29, §8): the
    /// [`JOB_TAG`] on a non-write capability, `STARTS_JOB` disagreeing with
    /// the tag, or an Output other than exactly `{ job }`.
    JobDeclaration {
        /// Capability id.
        id: String,
        /// Reason.
        reason: String,
    },
    /// The plan-basis declaration is invalid (ADR-003 §7.1, §8): a basis on
    /// a capability that is not high-risk, or a bad fact-key list.
    BasisDeclaration {
        /// Capability id.
        id: String,
        /// Reason.
        reason: String,
    },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistryError::InvalidId { id, reason } => write!(f, "invalid id `{id}`: {reason}"),
            RegistryError::DuplicateId { id } => write!(f, "duplicate capability id `{id}`"),
            RegistryError::InvalidMcpTool { id, tool, reason } => {
                write!(f, "`{id}`: invalid MCP tool name `{tool}`: {reason}")
            }
            RegistryError::McpToolCollision { id, other, tool } => {
                write!(f, "`{id}`: MCP tool `{tool}` collides with `{other}`")
            }
            RegistryError::CliPathCollision { id, other, path } => {
                write!(f, "`{id}`: CLI path `{path}` collides with `{other}`")
            }
            RegistryError::KindRiskMismatch { id, kind, risk } => {
                write!(f, "`{id}`: risk `{risk}` does not fit kind `{kind:?}`")
            }
            RegistryError::ReservedField { id, field } => {
                write!(
                    f,
                    "`{id}`: input field `{field}` is a reserved transport field"
                )
            }
            RegistryError::InvalidFieldName { id, field } => {
                write!(f, "`{id}`: input field `{field}` is not snake_case")
            }
            RegistryError::NotFlat { id, field, reason } => match field {
                Some(field) => write!(f, "`{id}`: input field `{field}` is not flat: {reason}"),
                None => write!(f, "`{id}`: input is not flat: {reason}"),
            },
            RegistryError::FlagCollision {
                id,
                flag,
                field,
                other,
            } => write!(
                f,
                "`{id}`: flag `{flag}` of field `{field}` collides with `{other}`"
            ),
            RegistryError::UnknownPositional { id, name } => {
                write!(f, "`{id}`: positional `{name}` is not an input field")
            }
            RegistryError::InvalidSecretField { id, field } => {
                write!(f, "`{id}`: secret field `{field}` must be a string")
            }
            RegistryError::SecretPositional { id, field } => {
                write!(f, "`{id}`: secret field `{field}` may not be positional")
            }
            RegistryError::SecretInOutput { id, pointer } => {
                write!(f, "`{id}`: output schema marks `{pointer}` secret")
            }
            RegistryError::NonIntegerNumber { id, field } => write!(
                f,
                "`{id}`: input field `{field}` of a write capability may not be a non-integer number"
            ),
            RegistryError::NoExamples { id } => write!(f, "`{id}`: at least one example required"),
            RegistryError::InvalidExample { id, title, reason } => {
                write!(f, "`{id}`: example `{title}` is invalid: {reason}")
            }
            RegistryError::JobDeclaration { id, reason } => {
                write!(f, "`{id}`: invalid Job declaration: {reason}")
            }
            RegistryError::BasisDeclaration { id, reason } => {
                write!(f, "`{id}`: invalid plan basis declaration: {reason}")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// The capability registry: single source for CLI, MCP, help and xtask.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    entries: BTreeMap<&'static str, RegisteredCapability>,
}

impl Registry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs every registration check against the current registry without
    /// registering. Used by `register_descriptor` and `registry.selfcheck`.
    pub fn check(&self, d: &CapabilityDescriptor) -> Result<RegisteredCapability, RegistryError> {
        let id = d.spec.id;
        let sid = || id.to_owned();
        validate_capability_id(id)
            .map_err(|reason| RegistryError::InvalidId { id: sid(), reason })?;
        if self.entries.contains_key(id) {
            return Err(RegistryError::DuplicateId { id: sid() });
        }
        let tool = mcp_tool_name(id);
        validate_mcp_tool_name(&tool).map_err(|reason| RegistryError::InvalidMcpTool {
            id: sid(),
            tool: tool.clone(),
            reason,
        })?;
        if let Some(other) = self.entries.values().find(|e| e.mcp_tool == tool) {
            return Err(RegistryError::McpToolCollision {
                id: sid(),
                other: other.id().to_owned(),
                tool,
            });
        }
        let path = cli_path(id);
        let path_str = path.join(" ");
        if let Some(first) = path.first()
            && RESERVED_COMMANDS.contains(&first.as_str())
        {
            return Err(RegistryError::CliPathCollision {
                id: sid(),
                other: format!("builtin:{first}"),
                path: path_str,
            });
        }
        if let Some(leaf) = RESERVED_LEAVES.iter().find(|l| {
            path_str == l.replace('.', " ")
                || path_str.starts_with(&format!("{} ", l.replace('.', " ")))
        }) {
            return Err(RegistryError::CliPathCollision {
                id: sid(),
                other: format!("builtin:{}", leaf.replace('.', " ")),
                path: path_str,
            });
        }
        // Equal paths, or one being a prefix of the other (leaf vs group).
        if let Some(other) = self.entries.values().find(|e| {
            let n = e.cli_path.len().min(path.len());
            e.cli_path[..n] == path[..n]
        }) {
            return Err(RegistryError::CliPathCollision {
                id: sid(),
                other: other.id().to_owned(),
                path: path_str,
            });
        }
        let risk_ok = match d.kind {
            CapabilityKind::Probe | CapabilityKind::Read => d.spec.risk == Risk::Read,
            CapabilityKind::Write => d.spec.risk > Risk::Read,
        };
        if !risk_ok {
            return Err(RegistryError::KindRiskMismatch {
                id: sid(),
                kind: d.kind,
                risk: d.spec.risk,
            });
        }
        // Reserved and malformed names first, so they get specific errors.
        if let Some(props) = d.input_schema.get("properties").and_then(Value::as_object) {
            for name in props.keys() {
                if RESERVED_FIELDS.contains(&name.as_str())
                    || RESERVED_INPUT_FIELDS.contains(&name.as_str())
                {
                    return Err(RegistryError::ReservedField {
                        id: sid(),
                        field: name.clone(),
                    });
                }
                if !is_valid_field_name(name) {
                    return Err(RegistryError::InvalidFieldName {
                        id: sid(),
                        field: name.clone(),
                    });
                }
            }
        }
        let fields = analyze_input_schema(&d.input_schema).map_err(|e| RegistryError::NotFlat {
            id: sid(),
            field: e.field,
            reason: e.reason,
        })?;
        for field in &fields {
            if field.secret && (field.kind != FieldKind::String || field.array) {
                return Err(RegistryError::InvalidSecretField {
                    id: sid(),
                    field: field.name.clone(),
                });
            }
            if field.secret && d.spec.positional.contains(&field.name.as_str()) {
                return Err(RegistryError::SecretPositional {
                    id: sid(),
                    field: field.name.clone(),
                });
            }
            if d.spec.risk > Risk::Read && field.kind == FieldKind::Number {
                return Err(RegistryError::NonIntegerNumber {
                    id: sid(),
                    field: field.name.clone(),
                });
            }
        }
        if let Some(pointer) = find_secret_marker(&d.output_schema, &mut Vec::new()) {
            return Err(RegistryError::SecretInOutput { id: sid(), pointer });
        }
        if d.spec.starts_job() {
            check_job_output(d)
                .map_err(|reason| RegistryError::JobDeclaration { id: sid(), reason })?;
        }
        if JobTransition::for_id(id).is_some() {
            check_job_transition(d, &fields)
                .map_err(|reason| RegistryError::JobDeclaration { id: sid(), reason })?;
        }
        let mut flags: BTreeMap<String, String> = GLOBAL_FLAGS
            .iter()
            .map(|g| (g.flag.to_owned(), "global".to_owned()))
            .collect();
        for field in &fields {
            for flag in field.flags() {
                if let Some(other) = flags.get(&flag) {
                    return Err(RegistryError::FlagCollision {
                        id: sid(),
                        flag,
                        field: field.name.clone(),
                        other: other.clone(),
                    });
                }
                flags.insert(flag, field.name.clone());
            }
        }
        if let Some(name) = d
            .spec
            .positional
            .iter()
            .find(|p| !fields.iter().any(|f| f.name == **p))
        {
            return Err(RegistryError::UnknownPositional {
                id: sid(),
                name: (*name).to_owned(),
            });
        }
        if d.spec.examples.is_empty() {
            return Err(RegistryError::NoExamples { id: sid() });
        }
        for ex in d.spec.examples {
            let invalid = |reason: String| RegistryError::InvalidExample {
                id: sid(),
                title: ex.title.to_owned(),
                reason,
            };
            let mut args: Value =
                serde_json::from_str(ex.args).map_err(|e| invalid(format!("not JSON: {e}")))?;
            let transport = strip_transport_fields(&mut args).map_err(|e| invalid(e.message))?;
            check_transport_for(id, d.kind, d.spec.risk, &transport)
                .map_err(|e| invalid(e.message))?;
            // Examples are published (help, catalog, MCP): they never carry a
            // secret value. Secret fields are validated with a placeholder.
            if let Value::Object(obj) = &mut args {
                for field in fields.iter().filter(|f| f.secret) {
                    if obj.contains_key(&field.name) {
                        return Err(invalid(format!(
                            "example carries secret field `{}`",
                            field.name
                        )));
                    }
                    obj.insert(field.name.clone(), json!("[redacted]"));
                }
            }
            validate_against(id, &fields, d.validator, &args).map_err(|e| invalid(e.message))?;
        }
        Ok(RegisteredCapability {
            descriptor: d.clone(),
            fields,
            cli_path: path,
            mcp_tool: tool,
            handler: None,
            fact_keys: &[],
        })
    }

    /// Checks and registers a descriptor without an executable handler. Such
    /// entries take part in registration checks and [`Registry::get`] but are
    /// never listed: [`Registry::iter`], [`Registry::by_mcp_tool`],
    /// [`Registry::by_cli_path`] and [`Registry::catalog`] skip them, and
    /// invoking one yields `E_INTERNAL`. Front ends must use
    /// `register_probe/read/write`.
    #[doc(hidden)]
    pub fn register_descriptor(&mut self, d: CapabilityDescriptor) -> Result<(), RegistryError> {
        self.insert(d, None)
    }

    fn insert(
        &mut self,
        d: CapabilityDescriptor,
        handler: Option<Handler>,
    ) -> Result<(), RegistryError> {
        let mut entry = self.check(&d)?;
        entry.handler = handler;
        self.entries.insert(d.spec.id, entry);
        Ok(())
    }

    /// Registers a probe capability after all registration checks.
    pub fn register_probe<C: ProbeCapability>(&mut self, c: C) -> Result<(), RegistryError> {
        let d = CapabilityDescriptor::new::<C::Input, C::Output>(C::SPEC, CapabilityKind::Probe);
        self.insert(d, Some(Handler::Probe(Arc::new(ProbeAdapter(c)))))
    }

    /// Registers a read capability after all registration checks.
    pub fn register_read<C: ReadCapability>(&mut self, c: C) -> Result<(), RegistryError> {
        let d = CapabilityDescriptor::new::<C::Input, C::Output>(C::SPEC, CapabilityKind::Read);
        self.insert(d, Some(Handler::Read(Arc::new(ReadAdapter(c)))))
    }

    /// Registers a write capability after all registration checks, plus the
    /// ADR-003 declarations: `STARTS_JOB` must agree with [`JOB_TAG`], and a
    /// non-empty `FACT_KEYS` (a plan basis) needs a high-risk capability and
    /// a valid closed key list.
    pub fn register_write<C: WriteCapability>(&mut self, c: C) -> Result<(), RegistryError> {
        let id = C::SPEC.id;
        if C::STARTS_JOB != C::SPEC.starts_job() {
            return Err(RegistryError::JobDeclaration {
                id: id.to_owned(),
                reason: format!(
                    "STARTS_JOB is {} but the `{JOB_TAG}` tag is {}",
                    C::STARTS_JOB,
                    if C::SPEC.starts_job() {
                        "present"
                    } else {
                        "absent"
                    }
                ),
            });
        }
        if !C::FACT_KEYS.is_empty() {
            let basis_err = |reason: String| RegistryError::BasisDeclaration {
                id: id.to_owned(),
                reason,
            };
            if !C::SPEC.risk.is_high() {
                return Err(basis_err(format!(
                    "a plan basis needs a destructive or admin capability, not `{}`",
                    C::SPEC.risk
                )));
            }
            canon::check_fact_keys(C::FACT_KEYS).map_err(|e| basis_err(e.to_string()))?;
        }
        let d = CapabilityDescriptor::new::<C::Input, C::Output>(C::SPEC, CapabilityKind::Write);
        let mut entry = self.check(&d)?;
        entry.handler = Some(Handler::Write(Arc::new(WriteAdapter(c))));
        entry.fact_keys = C::FACT_KEYS;
        self.entries.insert(id, entry);
        Ok(())
    }

    /// The origin capability of a Job, by the id its record keeps (ADR-003
    /// K25, §6.3 cancel step 2): registered, executable and Job-starting.
    /// `None` means the cancel is refused with `job_origin_not_permitted`;
    /// the policy intersection itself is [`crate::invoke::check_job_origin`].
    pub fn job_origin(&self, id: &str) -> Option<&RegisteredCapability> {
        self.get(id)
            .filter(|c| c.is_executable() && c.kind() == CapabilityKind::Write && c.starts_job())
    }

    /// Looks up a capability by id.
    pub fn get(&self, id: &str) -> Option<&RegisteredCapability> {
        self.entries.get(id)
    }

    /// Looks up a capability by MCP tool name.
    pub fn by_mcp_tool(&self, tool: &str) -> Option<&RegisteredCapability> {
        self.iter().find(|e| e.mcp_tool == tool)
    }

    /// Looks up a capability by exact CLI path.
    pub fn by_cli_path<S: AsRef<str>>(&self, path: &[S]) -> Option<&RegisteredCapability> {
        self.iter().find(|e| {
            e.cli_path.len() == path.len()
                && e.cli_path.iter().zip(path).all(|(a, b)| a == b.as_ref())
        })
    }

    /// Executable capabilities, ordered by id (the source for help, MCP
    /// tools/list and xtask).
    pub fn iter(&self) -> impl Iterator<Item = &RegisteredCapability> {
        self.entries.values().filter(|e| e.is_executable())
    }

    /// Number of registered entries, including descriptor-only ones.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no capability is registered.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Shared input pipeline for CLI and MCP: look up `id` (`E_NOT_FOUND`),
    /// strip transport fields, validate (`E_VALIDATION`). Returns the cleaned
    /// input and the transport fields.
    pub fn prepare_input(
        &self,
        id: &str,
        mut input: Value,
    ) -> Result<(Value, TransportFields), NasError> {
        let cap = self.get(id).ok_or_else(|| {
            NasError::not_found(format!("unknown capability `{id}`"))
                .with_detail("capability", id)
                .with_hint("see `nas help`")
        })?;
        let transport = strip_transport_fields(&mut input)?;
        cap.check_transport(&transport)?;
        cap.validate_input(&input)?;
        Ok((input, transport))
    }

    /// Builds the catalog for the given backend (ADR-001 §4 help).
    pub fn catalog(&self, backend: &BackendInfo) -> Catalog {
        let capabilities = self
            .iter()
            .map(|e| {
                let spec = e.spec();
                let mut availability = BTreeMap::new();
                availability.insert(
                    backend.kind.to_owned(),
                    backend.supported.contains(&spec.id),
                );
                CatalogCapability {
                    id: spec.id.to_owned(),
                    kind: e.kind(),
                    cli: format!("nas {}", e.cli_path.join(" ")),
                    mcp_tool: e.mcp_tool.clone(),
                    summary: spec.summary.to_owned(),
                    description: spec.description.to_owned(),
                    risk: spec.risk,
                    idempotent: spec.idempotent,
                    stability: spec.stability,
                    errors: spec.errors.to_vec(),
                    examples: spec
                        .examples
                        .iter()
                        .map(|ex| CatalogExample {
                            title: ex.title.to_owned(),
                            args: serde_json::from_str(ex.args).unwrap_or(Value::Null),
                            note: ex.note.to_owned(),
                        })
                        .collect(),
                    positional: spec.positional.iter().map(|s| (*s).to_owned()).collect(),
                    tags: spec.tags.iter().map(|s| (*s).to_owned()).collect(),
                    fields: e.fields.clone(),
                    availability,
                }
            })
            .collect();
        Catalog {
            api_version: API_VERSION.to_owned(),
            backend: CatalogBackend {
                kind: backend.kind.to_owned(),
                simulated: backend.simulated,
            },
            capabilities,
            global_flags: GLOBAL_FLAGS.to_vec(),
            errors: error_table(),
        }
    }
}

/// ADR-003 §8: a capability tagged [`JOB_TAG`] is write-kind and its Output
/// is an object with exactly one property, `job`, which is required.
fn check_job_output(d: &CapabilityDescriptor) -> Result<(), String> {
    if d.kind != CapabilityKind::Write {
        return Err(format!(
            "the `{JOB_TAG}` tag needs a write capability, not {:?}",
            d.kind
        ));
    }
    check_job_object(&d.output_schema)
}

/// ADR-003 §6.3: `job.settle` and `job.cancel` are write-kind, `write`
/// risk, do not start a Job, take the Job as a required integer `id`
/// (read by the invoker before the capability runs) and answer `{ job }`
/// (the invoker answers an idempotent terminal reply itself).
fn check_job_transition(d: &CapabilityDescriptor, fields: &[InputField]) -> Result<(), String> {
    if d.kind != CapabilityKind::Write || d.spec.risk != Risk::Write {
        return Err(format!(
            "a Job transition is a write capability of risk `write`, not {:?}/`{}`",
            d.kind, d.spec.risk
        ));
    }
    if d.spec.starts_job() {
        return Err(format!(
            "a Job transition may not carry the `{JOB_TAG}` tag"
        ));
    }
    let id_ok = fields.iter().any(|f| {
        f.name == JOB_ID_FIELD
            && f.kind == FieldKind::Integer
            && !f.array
            && f.required
            && !f.nullable
    });
    if !id_ok {
        return Err(format!(
            "a Job transition needs a required integer input `{JOB_ID_FIELD}`"
        ));
    }
    check_job_object(&d.output_schema)
}

/// The Output schema is an object with exactly one required property `job`.
fn check_job_object(schema: &Value) -> Result<(), String> {
    let props = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or("the Output must be an object `{ job }`")?;
    let names: Vec<&str> = props.keys().map(String::as_str).collect();
    if names != [JOB_OUTPUT_FIELD] {
        return Err(format!(
            "the Output must have exactly the property `{JOB_OUTPUT_FIELD}`, found {names:?}"
        ));
    }
    let required = schema
        .get("required")
        .and_then(Value::as_array)
        .is_some_and(|r| r.iter().any(|v| v == JOB_OUTPUT_FIELD));
    if !required {
        return Err(format!(
            "the Output property `{JOB_OUTPUT_FIELD}` must be required"
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// Backend summary in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CatalogBackend {
    /// Backend kind.
    pub kind: String,
    /// Whether the backend is simulated.
    pub simulated: bool,
}

/// Example in the catalog, with parsed `args`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CatalogExample {
    /// Title.
    pub title: String,
    /// Input object.
    pub args: Value,
    /// Note (may be empty).
    pub note: String,
}

/// One capability in the catalog.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CatalogCapability {
    /// Capability id.
    pub id: String,
    /// Kind.
    pub kind: CapabilityKind,
    /// CLI invocation prefix, e.g. `"nas share create"`.
    pub cli: String,
    /// MCP tool name.
    pub mcp_tool: String,
    /// One-line summary.
    pub summary: String,
    /// Description.
    pub description: String,
    /// Risk.
    pub risk: Risk,
    /// Idempotency.
    pub idempotent: bool,
    /// Stability.
    pub stability: Stability,
    /// Possible domain errors.
    pub errors: Vec<ErrorCode>,
    /// Examples.
    pub examples: Vec<CatalogExample>,
    /// Positional fields.
    pub positional: Vec<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// Flat input fields.
    pub fields: Vec<InputField>,
    /// Availability per backend kind.
    pub availability: BTreeMap<String, bool>,
}

/// The catalog: single data source for `nas help`, MCP and xtask.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Catalog {
    /// Envelope API version.
    pub api_version: String,
    /// Backend summary.
    pub backend: CatalogBackend,
    /// Capabilities ordered by id.
    pub capabilities: Vec<CatalogCapability>,
    /// CLI global flags.
    pub global_flags: Vec<GlobalFlag>,
    /// Error table.
    pub errors: Vec<ErrorInfo>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize, JsonSchema)]
    #[serde(rename_all = "lowercase")]
    #[allow(dead_code)]
    enum Mode {
        Fast,
        Safe,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct CreateInput {
        /// Share name.
        name: String,
        volume: String,
        description: Option<String>,
        quota_gb: Option<u32>,
        mode: Option<Mode>,
        tags: Option<Vec<String>>,
        readonly: Option<bool>,
    }

    #[derive(Serialize, JsonSchema)]
    struct Out {
        name: String,
    }

    const EX_CREATE: &[Example] = &[Example {
        title: "create",
        args: r#"{"name":"media","volume":"volume1","mode":"fast","tags":["a"]}"#,
        note: "",
    }];
    const EX_EMPTY: &[Example] = &[Example {
        title: "list",
        args: "{}",
        note: "",
    }];

    const fn spec(id: &'static str, risk: Risk, examples: &'static [Example]) -> CapabilitySpec {
        CapabilitySpec {
            id,
            summary: "s",
            description: "d",
            risk,
            idempotent: false,
            stability: Stability::Beta,
            errors: &[ErrorCode::AlreadyExists],
            examples,
            positional: &[],
            tags: &[],
        }
    }

    fn list(id: &'static str) -> CapabilityDescriptor {
        CapabilityDescriptor::new::<NoInput, Out>(
            spec(id, Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        )
    }

    fn registry() -> Registry {
        let mut r = Registry::new();
        assert_eq!(r.register_write(TWrite), Ok(()));
        assert_eq!(r.register_read(TRead), Ok(()));
        r
    }

    #[test]
    fn risk_ordering_and_serde() {
        assert!(Risk::Read < Risk::Write);
        assert!(Risk::Write < Risk::Destructive);
        assert!(Risk::Destructive < Risk::Admin);
        assert_eq!(
            serde_json::to_value(Risk::Destructive).ok(),
            Some(json!("destructive"))
        );
        assert_eq!(
            serde_json::from_value::<Risk>(json!("admin")).ok(),
            Some(Risk::Admin)
        );
        assert_eq!(Risk::parse("write"), Some(Risk::Write));
        assert_eq!(Risk::parse("Write"), None);
        assert_eq!(
            serde_json::to_value(Stability::Experimental).ok(),
            Some(json!("experimental"))
        );
    }

    #[test]
    fn naming_helpers() {
        assert_eq!(mcp_tool_name("share.create"), "nas_share_create");
        assert_eq!(
            cli_path("share.permission_set"),
            ["share", "permission-set"]
        );
        assert_eq!(field_flag("quota_gb"), "--quota-gb");
        assert!(validate_capability_id("share.create").is_ok());
        for bad in [
            "share",
            "Share.create",
            "share..create",
            "share.create_",
            "1a.b",
            "a.b-c",
            "a__b.c",
            "",
        ] {
            assert!(validate_capability_id(bad).is_err(), "{bad}");
        }
        assert!(validate_mcp_tool_name(&"a".repeat(65)).is_err());
        assert!(validate_mcp_tool_name("nas_A").is_err());
    }

    #[test]
    fn registers_valid_capabilities() {
        let r = registry();
        assert_eq!(r.len(), 2);
        let c = r.get("share.create").expect("registered");
        assert_eq!(c.mcp_tool(), "nas_share_create");
        assert_eq!(c.cli_path(), ["share", "create"]);
        assert!(r.by_mcp_tool("nas_share_list").is_some());
        assert!(r.by_cli_path(&["share", "list"]).is_some());
        assert!(r.by_cli_path(&["share"]).is_none());
        let names: Vec<&str> = c.fields().iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names.len(), 7);
        let mode = c.fields().iter().find(|f| f.name == "mode").expect("mode");
        assert_eq!(
            mode.kind,
            FieldKind::Enum(vec!["fast".into(), "safe".into()])
        );
        assert!(mode.nullable && !mode.required);
        let tags = c.fields().iter().find(|f| f.name == "tags").expect("tags");
        assert!(tags.array);
        let name = c.fields().iter().find(|f| f.name == "name").expect("name");
        assert!(name.required);
        assert_eq!(name.description.as_deref(), Some("Share name."));
        let readonly = c
            .fields()
            .iter()
            .find(|f| f.name == "readonly")
            .expect("ro");
        assert_eq!(readonly.flags(), ["--readonly", "--no-readonly"]);
    }

    #[test]
    fn rejects_invalid_id() {
        let mut r = Registry::new();
        assert!(matches!(
            r.register_descriptor(list("Share.list")),
            Err(RegistryError::InvalidId { .. })
        ));
    }

    #[test]
    fn rejects_duplicate_id() {
        let mut r = registry();
        assert_eq!(
            r.register_descriptor(list("share.list")),
            Err(RegistryError::DuplicateId {
                id: "share.list".into()
            })
        );
    }

    #[test]
    fn rejects_mcp_tool_too_long() {
        let mut r = Registry::new();
        let id: &'static str = "abcdefghij.abcdefghij.abcdefghij.abcdefghij.abcdefghij.abcdefghij";
        assert!(matches!(
            r.register_descriptor(list(id)),
            Err(RegistryError::InvalidMcpTool { .. })
        ));
    }

    #[test]
    fn rejects_mcp_tool_collision() {
        let mut r = Registry::new();
        assert_eq!(r.register_descriptor(list("share_acl.get")), Ok(()));
        assert!(matches!(
            r.register_descriptor(list("share.acl_get")),
            Err(RegistryError::McpToolCollision { tool, .. }) if tool == "nas_share_acl_get"
        ));
    }

    #[test]
    fn rejects_cli_path_collision_leaf_vs_group() {
        let mut r = Registry::new();
        assert_eq!(r.register_descriptor(list("share.permission")), Ok(()));
        assert!(matches!(
            r.register_descriptor(list("share.permission.get")),
            Err(RegistryError::CliPathCollision { other, .. }) if other == "share.permission"
        ));
        // and the reverse order
        let mut r = Registry::new();
        assert_eq!(r.register_descriptor(list("share.permission.get")), Ok(()));
        assert!(matches!(
            r.register_descriptor(list("share.permission")),
            Err(RegistryError::CliPathCollision { .. })
        ));
    }

    #[test]
    fn rejects_cli_path_collision_with_builtin() {
        let mut r = Registry::new();
        assert!(matches!(
            r.register_descriptor(list("help.show")),
            Err(RegistryError::CliPathCollision { other, .. }) if other == "builtin:help"
        ));
    }

    #[test]
    fn rejects_kind_risk_mismatch() {
        let mut r = Registry::new();
        let d = CapabilityDescriptor::new::<NoInput, Out>(
            spec("share.list", Risk::Write, EX_EMPTY),
            CapabilityKind::Read,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::KindRiskMismatch { .. })
        ));
        let d = CapabilityDescriptor::new::<CreateInput, Out>(
            spec("share.create", Risk::Read, EX_CREATE),
            CapabilityKind::Write,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::KindRiskMismatch { .. })
        ));
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct DryRunField {
        dry_run: bool,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct ConfirmField {
        confirm_token: Option<String>,
    }

    #[test]
    fn rejects_reserved_fields() {
        let mut r = Registry::new();
        let d = CapabilityDescriptor::new::<DryRunField, Out>(
            spec("a.b", Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        );
        assert_eq!(
            r.register_descriptor(d),
            Err(RegistryError::ReservedField {
                id: "a.b".into(),
                field: "dry_run".into()
            })
        );
        let d = CapabilityDescriptor::new::<ConfirmField, Out>(
            spec("a.b", Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::ReservedField { .. })
        ));
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code, non_snake_case)]
    struct BadName {
        Name: String,
    }

    #[test]
    fn rejects_invalid_field_name() {
        let mut r = Registry::new();
        let d = CapabilityDescriptor::new::<BadName, Out>(
            spec("a.b", Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::InvalidFieldName { .. })
        ));
    }

    #[derive(Deserialize, JsonSchema)]
    #[allow(dead_code)]
    struct AllowsUnknown {
        name: String,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Inner {
        x: u32,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Nested {
        inner: Inner,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct ArrayOfArrays {
        grid: Vec<Vec<u8>>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct ArrayOfObjects {
        items: Vec<Inner>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(untagged)]
    #[allow(dead_code)]
    enum StrOrNum {
        S(String),
        N(u32),
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Union {
        v: StrOrNum,
    }

    fn not_flat<I: DeserializeOwned + JsonSchema>() -> RegistryError {
        let mut r = Registry::new();
        let d = CapabilityDescriptor::new::<I, Out>(
            spec("a.b", Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        );
        r.register_descriptor(d)
            .err()
            .unwrap_or(RegistryError::NoExamples { id: "ok".into() })
    }

    #[test]
    fn rejects_non_flat_inputs() {
        assert!(matches!(
            not_flat::<AllowsUnknown>(),
            RegistryError::NotFlat { field: None, .. }
        ));
        assert!(matches!(
            not_flat::<u32>(),
            RegistryError::NotFlat { field: None, .. }
        ));
        assert!(matches!(
            not_flat::<()>(),
            RegistryError::NotFlat { field: None, .. }
        ));
        for (err, field) in [
            (not_flat::<Nested>(), "inner"),
            (not_flat::<ArrayOfArrays>(), "grid"),
            (not_flat::<ArrayOfObjects>(), "items"),
            (not_flat::<Union>(), "v"),
        ] {
            assert!(
                matches!(&err, RegistryError::NotFlat { field: Some(f), .. } if f == field),
                "{err}"
            );
        }
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct GlobalClash {
        profile: Option<String>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct NegClash {
        force: Option<bool>,
        no_force: Option<bool>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct JsonClash {
        json: Option<bool>,
    }

    #[test]
    fn rejects_flag_collisions() {
        let mut r = Registry::new();
        let d = CapabilityDescriptor::new::<GlobalClash, Out>(
            spec("a.b", Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::FlagCollision { flag, other, .. }) if flag == "--profile" && other == "global"
        ));
        let d = CapabilityDescriptor::new::<JsonClash, Out>(
            spec("a.b", Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::FlagCollision { flag, .. }) if flag == "--json"
        ));
        let d = CapabilityDescriptor::new::<NegClash, Out>(
            spec("a.b", Risk::Read, EX_EMPTY),
            CapabilityKind::Read,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::FlagCollision { flag, .. }) if flag == "--no-force"
        ));
    }

    #[test]
    fn rejects_unknown_positional() {
        let mut r = Registry::new();
        let mut s = spec("share.create", Risk::Write, EX_CREATE);
        s.positional = &["nope"];
        let d = CapabilityDescriptor::new::<CreateInput, Out>(s, CapabilityKind::Write);
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::UnknownPositional { .. })
        ));
        let mut s = spec("share.create", Risk::Write, EX_CREATE);
        s.positional = &["name"];
        let d = CapabilityDescriptor::new::<CreateInput, Out>(s, CapabilityKind::Write);
        assert_eq!(r.register_descriptor(d), Ok(()));
    }

    #[test]
    fn rejects_missing_examples() {
        let mut r = Registry::new();
        let d = CapabilityDescriptor::new::<NoInput, Out>(
            spec("share.list", Risk::Read, &[]),
            CapabilityKind::Read,
        );
        assert_eq!(
            r.register_descriptor(d),
            Err(RegistryError::NoExamples {
                id: "share.list".into()
            })
        );
    }

    #[test]
    fn rejects_invalid_examples() {
        const BAD: &[(&str, &str)] = &[
            ("not json", "{"),
            ("unknown field", r#"{"name":"a","volume":"v","bogus":1}"#),
            ("missing field", r#"{"name":"a"}"#),
            ("type mismatch", r#"{"name":1,"volume":"v"}"#),
            ("bad enum", r#"{"name":"a","volume":"v","mode":"slow"}"#),
            ("not object", r#"["a"]"#),
            (
                "bad dry_run",
                r#"{"name":"a","volume":"v","dry_run":"yes"}"#,
            ),
        ];
        for &(title, args) in BAD {
            let examples: &'static [Example] = Box::leak(Box::new([Example {
                title,
                args,
                note: "",
            }]));
            let mut r = Registry::new();
            let d = CapabilityDescriptor::new::<CreateInput, Out>(
                spec("share.create", Risk::Write, examples),
                CapabilityKind::Write,
            );
            assert!(
                matches!(
                    r.register_descriptor(d),
                    Err(RegistryError::InvalidExample { .. })
                ),
                "{title}"
            );
        }
        // transport fields are accepted on write examples but not on reads
        let ok: &'static [Example] = &[Example {
            title: "dry",
            args: r#"{"name":"a","volume":"v","dry_run":true}"#,
            note: "",
        }];
        let mut r = Registry::new();
        let d = CapabilityDescriptor::new::<CreateInput, Out>(
            spec("share.create", Risk::Write, ok),
            CapabilityKind::Write,
        );
        assert_eq!(r.register_descriptor(d), Ok(()));
        let bad_read: &'static [Example] = &[Example {
            title: "dry read",
            args: r#"{"dry_run":true}"#,
            note: "",
        }];
        let d = CapabilityDescriptor::new::<NoInput, Out>(
            spec("share.list", Risk::Read, bad_read),
            CapabilityKind::Read,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::InvalidExample { .. })
        ));
    }

    fn reason(e: &NasError) -> &str {
        e.details
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("")
    }

    #[test]
    fn prepare_input_strips_and_validates() {
        let r = registry();
        let (input, t) = r
            .prepare_input(
                "share.create",
                json!({"name":"m","volume":"v","dry_run":true}),
            )
            .expect("valid");
        assert_eq!(input, json!({"name":"m","volume":"v"}));
        assert!(t.is_dry_run());
        assert_eq!(t.confirm_token, None);

        let e = r
            .prepare_input("share.nope", json!({}))
            .expect_err("not found");
        assert_eq!(e.code, ErrorCode::NotFound);

        let cases = [
            (json!({"name":"m","volume":"v","x":1}), "unknown_field"),
            (json!({"name":1,"volume":"v"}), "type_mismatch"),
            (
                json!({"name":"m","volume":"v","mode":"slow"}),
                "invalid_enum",
            ),
            (json!({"name":"m","volume":"v","tags":"a"}), "type_mismatch"),
            (json!({"name":"m","volume":"v","tags":[1]}), "type_mismatch"),
            (json!({"name":"m"}), "missing_field"),
            (json!({"name":null,"volume":"v"}), "type_mismatch"),
            (
                json!({"name":"m","volume":"v","quota_gb":-1}),
                "invalid_value",
            ),
            (json!("m"), "not_object"),
        ];
        for (input, expected) in cases {
            let e = r
                .prepare_input("share.create", input.clone())
                .expect_err("invalid");
            assert_eq!(e.code, ErrorCode::Validation, "{input}");
            assert_eq!(reason(&e), expected, "{input}");
            assert_eq!(e.exit_code(), 2);
        }
        // nullable optional field accepts null
        assert!(
            r.prepare_input(
                "share.create",
                json!({"name":"m","volume":"v","description":null})
            )
            .is_ok()
        );
        let e = r
            .prepare_input("share.create", json!({"name":"m","volume":"v","dry_run":1}))
            .expect_err("bad dry_run");
        assert_eq!(e.code, ErrorCode::Validation);
    }

    #[test]
    fn transport_fields_are_locked_down() {
        let r = registry();
        // dry_run on a write: booleans only; null never defaults to executing
        for bad in [json!(null), json!(1), json!("true"), json!([])] {
            let e = r
                .prepare_input(
                    "share.create",
                    json!({"name":"m","volume":"v","dry_run": bad}),
                )
                .expect_err("bad dry_run");
            assert_eq!(e.code, ErrorCode::Validation, "{bad}");
            assert_eq!(reason(&e), "type_mismatch", "{bad}");
        }
        let (_, t) = r
            .prepare_input(
                "share.create",
                json!({"name":"m","volume":"v","dry_run":false}),
            )
            .expect("explicit false");
        assert_eq!(t.dry_run, Some(false));
        // confirm_token is exposed only by high-risk capabilities
        for (id, input) in [
            (
                "share.create",
                json!({"name":"m","volume":"v","confirm_token":"t"}),
            ),
            ("share.list", json!({"confirm_token":"t"})),
        ] {
            let e = r.prepare_input(id, input).expect_err("token");
            assert_eq!(e.code, ErrorCode::Validation, "{id}");
            assert_eq!(reason(&e), "transport_field_not_supported", "{id}");
            assert_eq!(e.details["field"], json!("confirm_token"));
        }
        // dry_run (even false) is not exposed by read capabilities
        for v in [json!(true), json!(false)] {
            let e = r
                .prepare_input("share.list", json!({"dry_run": v}))
                .expect_err("read dry_run");
            assert_eq!(reason(&e), "transport_field_not_supported", "{v}");
            assert_eq!(e.details["field"], json!("dry_run"));
        }
    }

    #[test]
    fn descriptor_only_entries_are_not_listed() {
        let mut r = registry();
        assert_eq!(r.register_descriptor(list("system.ghost")), Ok(()));
        // still subject to registration checks
        assert!(matches!(
            r.register_probe(GhostProbe),
            Err(RegistryError::DuplicateId { .. })
        ));
        assert!(r.get("system.ghost").is_some());
        assert!(r.iter().all(|c| c.id() != "system.ghost"));
        assert!(r.by_mcp_tool("nas_system_ghost").is_none());
        assert!(r.by_cli_path(&["system", "ghost"]).is_none());
        let cat = r.catalog(&BackendInfo {
            kind: "mock",
            simulated: true,
            supported: &["system.ghost"],
        });
        let ids: Vec<&str> = cat.capabilities.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["share.create", "share.list"]);
    }

    struct GhostProbe;
    impl ProbeCapability for GhostProbe {
        type Input = NoInput;
        type Output = Out;
        const SPEC: CapabilitySpec = spec("system.ghost", Risk::Read, EX_EMPTY);
        fn run(&self, _: &Ctx<'_>, _: NoInput) -> Result<Out, NasError> {
            Err(NasError::internal("unused"))
        }
    }

    #[test]
    fn unknown_field_details_name_field() {
        let r = registry();
        let e = r
            .prepare_input("share.list", json!({"verbose": true}))
            .expect_err("invalid");
        assert_eq!(e.details["field"], json!("verbose"));
        assert_eq!(e.details["capability"], json!("share.list"));
        assert_eq!(e.details["allowed"], json!([]));
    }

    #[test]
    fn mcp_schemas() {
        let r = registry();
        let c = r.get("share.create").expect("c");
        assert_eq!(
            c.mcp_input_schema()["properties"]["dry_run"]["type"],
            json!("boolean")
        );
        assert!(c.input_schema()["properties"].get("dry_run").is_none());
        let l = r.get("share.list").expect("l");
        assert!(l.mcp_input_schema()["properties"].get("dry_run").is_none());
        let out = c.mcp_output_schema();
        assert_eq!(
            out["properties"]["data"]["anyOf"][0]["properties"]["name"]["type"],
            json!("string")
        );
    }

    #[test]
    fn catalog_contents() {
        let r = registry();
        let cat = r.catalog(&BackendInfo {
            kind: "mock",
            simulated: true,
            supported: &["share.list"],
        });
        assert_eq!(cat.api_version, API_VERSION);
        assert_eq!(cat.capabilities.len(), 2);
        let c = &cat.capabilities[0];
        assert_eq!(c.id, "share.create");
        assert_eq!(c.cli, "nas share create");
        assert_eq!(c.mcp_tool, "nas_share_create");
        assert_eq!(c.availability.get("mock"), Some(&false));
        assert_eq!(cat.capabilities[1].availability.get("mock"), Some(&true));
        assert_eq!(c.examples[0].args["name"], json!("media"));
        assert_eq!(cat.global_flags.len(), 8);
        assert_eq!(cat.errors.len(), ErrorCode::ALL.len());
        let v = serde_json::to_value(&cat).unwrap_or_default();
        assert_eq!(v["capabilities"][0]["risk"], json!("write"));
        assert_eq!(v["capabilities"][0]["errors"], json!(["E_ALREADY_EXISTS"]));
        assert_eq!(v["global_flags"][3]["env"], json!("NASONE_PROFILE"));
        assert_eq!(v["errors"][4]["code"], json!("E_NOT_FOUND"));
        assert_eq!(v["errors"][4]["exit_code"], json!(3));
    }

    struct TProbe;
    impl ProbeCapability for TProbe {
        type Input = NoInput;
        type Output = Out;
        const SPEC: CapabilitySpec = spec("system.info", Risk::Read, EX_EMPTY);
        fn run(&self, _: &Ctx<'_>, _: NoInput) -> Result<Out, NasError> {
            Ok(Out { name: "x".into() })
        }
    }

    struct TRead;
    impl ReadCapability for TRead {
        type Input = NoInput;
        type Output = Out;
        const SPEC: CapabilitySpec = spec("share.list", Risk::Read, EX_EMPTY);
        fn read(&self, _: &Ctx<'_>, _: &dyn View, _: NoInput) -> Result<Out, NasError> {
            Ok(Out { name: "x".into() })
        }
    }

    struct TWrite;
    impl WriteCapability for TWrite {
        type Input = CreateInput;
        type Output = Out;
        const SPEC: CapabilitySpec = spec("share.create", Risk::Write, EX_CREATE);
        fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &CreateInput) -> Result<Plan, NasError> {
            Err(NasError::internal("unused"))
        }
        fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: CreateInput) -> Result<Out, NasError> {
            Err(NasError::internal("unused"))
        }
    }

    struct ReadAsWrite;
    impl ReadCapability for ReadAsWrite {
        type Input = NoInput;
        type Output = Out;
        const SPEC: CapabilitySpec = spec("share.bad", Risk::Write, EX_EMPTY);
        fn read(&self, _: &Ctx<'_>, _: &dyn View, _: NoInput) -> Result<Out, NasError> {
            Err(NasError::internal("unused"))
        }
    }

    #[test]
    fn typed_registration() {
        let mut r = Registry::new();
        assert_eq!(r.register_probe(TProbe), Ok(()));
        assert_eq!(r.register_read(TRead), Ok(()));
        assert_eq!(r.register_write(TWrite), Ok(()));
        assert!(matches!(
            r.get("system.info").and_then(|c| c.handler()),
            Some(Handler::Probe(_))
        ));
        assert!(matches!(
            r.get("share.list").and_then(|c| c.handler()),
            Some(Handler::Read(_))
        ));
        let w = r.get("share.create").expect("write");
        assert_eq!(w.kind(), CapabilityKind::Write);
        assert!(matches!(w.handler(), Some(Handler::Write(_))));
        assert_eq!(format!("{:?}", w.handler()), "Some(Handler::Write)");
        assert!(matches!(
            r.register_read(ReadAsWrite),
            Err(RegistryError::KindRiskMismatch { .. })
        ));
        assert!(matches!(
            r.register_probe(TProbe),
            Err(RegistryError::DuplicateId { .. })
        ));
        let mut d = Registry::new();
        assert_eq!(d.register_descriptor(list("share.list")), Ok(()));
        assert!(d.get("share.list").and_then(|c| c.handler()).is_none());
    }

    // --- ADR-002 registration checks and projection ----------------------

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct PasswordInput {
        /// User name.
        name: String,
        /// New password.
        #[schemars(extend("x-nasone-secret" = true))]
        password: String,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct OptionalSecretInput {
        name: String,
        #[schemars(extend("x-nasone-secret" = true))]
        token: Option<String>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct SecretNumber {
        name: String,
        #[schemars(extend("x-nasone-secret" = true))]
        pin: u32,
    }

    #[derive(Serialize, JsonSchema)]
    struct SecretOut {
        name: String,
        #[schemars(extend("x-nasone-secret" = true))]
        hash: String,
    }

    #[derive(Serialize, JsonSchema)]
    struct NestedSecretOut {
        user: SecretOut,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct FloatInput {
        name: String,
        ratio: Option<f64>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct IntInput {
        name: String,
        count: Option<u32>,
        ids: Option<Vec<i64>>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct ApprovalField {
        approval: Option<String>,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct ActorField {
        actor: Option<String>,
    }

    const EX_NAME: &[Example] = &[Example {
        title: "by name",
        args: r#"{"name":"alice"}"#,
        note: "",
    }];
    const EX_NAME_DRY: &[Example] = &[Example {
        title: "plan",
        args: r#"{"name":"alice","dry_run":true}"#,
        note: "",
    }];
    const EX_LEAKS_SECRET: &[Example] = &[Example {
        title: "leaks",
        args: r#"{"name":"alice","password":"hunter2"}"#,
        note: "",
    }];

    fn write_desc<I: DeserializeOwned + JsonSchema, O: JsonSchema>(
        id: &'static str,
        risk: Risk,
        examples: &'static [Example],
    ) -> CapabilityDescriptor {
        CapabilityDescriptor::new::<I, O>(spec(id, risk, examples), CapabilityKind::Write)
    }

    #[test]
    fn risk_is_high() {
        assert!(!Risk::Read.is_high());
        assert!(!Risk::Write.is_high());
        assert!(Risk::Destructive.is_high());
        assert!(Risk::Admin.is_high());
    }

    #[test]
    fn secret_fields_are_detected() {
        let mut r = Registry::new();
        let d = write_desc::<PasswordInput, Out>("user.password.set", Risk::Admin, EX_NAME);
        assert_eq!(r.register_descriptor(d), Ok(()));
        let c = r.get("user.password.set").expect("registered");
        let pw = c
            .fields()
            .iter()
            .find(|f| f.name == "password")
            .expect("pw");
        assert!(pw.secret && pw.required);
        assert_eq!(pw.flags(), ["--password-stdin", "--password-file"]);
        assert!(!c.fields()[0].secret);
        assert!(c.has_secret_input());
        assert!(c.is_high_risk());

        let d = write_desc::<OptionalSecretInput, Out>("a.b", Risk::Write, EX_NAME);
        assert_eq!(r.register_descriptor(d), Ok(()));
        let f = &r.get("a.b").expect("a.b").fields()[1];
        assert!(f.secret && f.nullable && !f.required);
    }

    #[test]
    fn secret_validation_errors_echo_nothing() {
        let mut r = Registry::new();
        let d = write_desc::<PasswordInput, Out>("user.password.set", Risk::Admin, EX_NAME);
        assert_eq!(r.register_descriptor(d), Ok(()));
        for bad in [
            json!({"name": "alice", "password": 1234}),
            json!({"name": "alice", "password": "hunter2", "hunter2x": 1}),
            json!({"password": "hunter2"}),
            json!("hunter2"),
        ] {
            let e = r
                .prepare_input("user.password.set", bad.clone())
                .expect_err("invalid");
            assert_eq!(e.code, ErrorCode::Validation, "{bad}");
            let text = serde_json::to_string(&e).unwrap_or_default();
            assert!(!text.contains("hunter2"), "{text}");
            assert!(!text.contains("1234"), "{text}");
            let keys: Vec<&String> = e
                .details
                .as_object()
                .map(|o| o.keys().collect())
                .unwrap_or_default();
            assert_eq!(keys, ["capability", "reason"], "{bad}");
        }
        r.prepare_input(
            "user.password.set",
            json!({"name": "alice", "password": "hunter2"}),
        )
        .expect("valid");
    }

    #[test]
    fn secret_registration_checks() {
        let r = Registry::new();
        // positional secret
        let mut sp = spec("user.password.set", Risk::Admin, EX_NAME);
        sp.positional = &["name", "password"];
        let d = CapabilityDescriptor::new::<PasswordInput, Out>(sp, CapabilityKind::Write);
        assert_eq!(
            r.check(&d).map(|_| ()),
            Err(RegistryError::SecretPositional {
                id: "user.password.set".into(),
                field: "password".into()
            })
        );
        // non-string secret
        let d = write_desc::<SecretNumber, Out>("a.b", Risk::Write, EX_NAME);
        assert!(matches!(
            r.check(&d),
            Err(RegistryError::InvalidSecretField { .. })
        ));
        // secret in output, directly and through $defs
        let d = write_desc::<NoInput, SecretOut>("a.b", Risk::Write, EX_EMPTY);
        assert!(matches!(
            r.check(&d),
            Err(RegistryError::SecretInOutput { ref pointer, .. }) if pointer.ends_with("/hash")
        ));
        let d = write_desc::<NoInput, NestedSecretOut>("a.b", Risk::Write, EX_EMPTY);
        assert!(matches!(
            r.check(&d),
            Err(RegistryError::SecretInOutput { .. })
        ));
        // published examples never carry a secret value
        let d = write_desc::<PasswordInput, Out>("a.b", Risk::Admin, EX_LEAKS_SECRET);
        assert!(matches!(
            r.check(&d),
            Err(RegistryError::InvalidExample { ref reason, .. }) if reason.contains("secret")
        ));
    }

    #[test]
    fn write_inputs_are_integer_only() {
        let r = Registry::new();
        for risk in [Risk::Write, Risk::Destructive, Risk::Admin] {
            let d = write_desc::<FloatInput, Out>("a.b", risk, EX_NAME);
            assert_eq!(
                r.check(&d).map(|_| ()),
                Err(RegistryError::NonIntegerNumber {
                    id: "a.b".into(),
                    field: "ratio".into()
                }),
                "{risk}"
            );
            let d = write_desc::<IntInput, Out>("a.b", risk, EX_NAME);
            assert!(r.check(&d).is_ok(), "{risk}");
        }
        // read capabilities are never audited and may keep them
        let d = CapabilityDescriptor::new::<FloatInput, Out>(
            spec("a.b", Risk::Read, EX_NAME),
            CapabilityKind::Read,
        );
        assert!(r.check(&d).is_ok());
        assert_eq!(
            RegistryError::NonIntegerNumber {
                id: "a.b".into(),
                field: "ratio".into()
            }
            .to_string(),
            "`a.b`: input field `ratio` of a write capability may not be a non-integer number"
        );
    }

    #[test]
    fn approval_and_actor_are_reserved() {
        let r = Registry::new();
        for d in [
            CapabilityDescriptor::new::<ApprovalField, Out>(
                spec("a.b", Risk::Read, EX_EMPTY),
                CapabilityKind::Read,
            ),
            CapabilityDescriptor::new::<ActorField, Out>(
                spec("a.b", Risk::Read, EX_EMPTY),
                CapabilityKind::Read,
            ),
        ] {
            assert!(matches!(
                r.check(&d),
                Err(RegistryError::ReservedField { .. })
            ));
        }
        let reg = registry();
        for input in [
            json!({"approval": "yes"}),
            json!({"actor": {"kind": "human"}}),
        ] {
            let e = reg
                .prepare_input("share.list", input)
                .expect_err("reserved");
            assert_eq!(reason(&e), "reserved_field");
        }
    }

    #[test]
    fn high_risk_transport_and_projection() {
        let mut r = registry();
        for (id, risk) in [
            ("share.delete", Risk::Destructive),
            ("group.delete", Risk::Admin),
        ] {
            let d = write_desc::<IntInput, Out>(id, risk, EX_NAME_DRY);
            assert_eq!(r.register_descriptor(d), Ok(()), "{id}");
            let c = r.get(id).expect("registered");
            let schema = c.mcp_input_schema();
            assert_eq!(schema["properties"]["dry_run"]["type"], json!("boolean"));
            assert_eq!(
                schema["properties"]["confirm_token"]["type"],
                json!("string")
            );
            assert!(
                c.input_schema()["properties"]
                    .get("confirm_token")
                    .is_none()
            );
            let (input, t) = r
                .prepare_input(id, json!({"name": "a", "confirm_token": "nt1.p.m"}))
                .expect("token accepted");
            assert_eq!(input, json!({"name": "a"}));
            assert_eq!(t.confirm_token.as_deref(), Some("nt1.p.m"));
            let e = r
                .prepare_input(id, json!({"name": "a", "confirm_token": null}))
                .expect_err("null token");
            assert_eq!(reason(&e), "type_mismatch");
        }
        // write level: dry_run but no confirm_token
        let c = r.get("share.create").expect("c");
        assert!(
            c.mcp_input_schema()["properties"]
                .get("confirm_token")
                .is_none()
        );
        assert!(!c.is_high_risk() && !c.has_secret_input());
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct EmptyStruct {}

    #[test]
    fn high_risk_projection_without_properties() {
        let mut r = Registry::new();
        let d = write_desc::<EmptyStruct, Out>("system.reset", Risk::Admin, EX_EMPTY);
        assert_eq!(r.register_descriptor(d), Ok(()));
        let schema = r.get("system.reset").expect("reg").mcp_input_schema();
        assert_eq!(
            schema["properties"]["confirm_token"]["type"],
            json!("string")
        );
        assert_eq!(schema["additionalProperties"], json!(false));
    }

    #[test]
    fn registry_error_display() {
        let e = RegistryError::FlagCollision {
            id: "a.b".into(),
            flag: "--json".into(),
            field: "json".into(),
            other: "global".into(),
        };
        assert_eq!(
            e.to_string(),
            "`a.b`: flag `--json` of field `json` collides with `global`"
        );
    }

    // --- ADR-003: Job declaration, plan basis, reserved leaves ------------

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct DiskInput {
        disk: String,
    }

    #[derive(Serialize, JsonSchema)]
    struct JobRef {
        id: u64,
    }

    #[derive(Serialize, JsonSchema)]
    struct JobOut {
        job: JobRef,
    }

    #[derive(Serialize, JsonSchema)]
    struct JobAndMore {
        job: JobRef,
        extra: u32,
    }

    const EX_DISK: &[Example] = &[Example {
        title: "test",
        args: r#"{"disk":"disk1"}"#,
        note: "",
    }];
    const EX_DISK_HIGH: &[Example] = &[Example {
        title: "repair",
        args: r#"{"disk":"disk1","dry_run":true}"#,
        note: "",
    }];

    const fn job_spec(
        id: &'static str,
        risk: Risk,
        tags: &'static [&'static str],
    ) -> CapabilitySpec {
        CapabilitySpec {
            id,
            summary: "s",
            description: "d",
            risk,
            idempotent: false,
            stability: Stability::Beta,
            errors: &[],
            examples: if risk.is_high() {
                EX_DISK_HIGH
            } else {
                EX_DISK
            },
            positional: &[],
            tags,
        }
    }

    /// A write capability with configurable declarations.
    macro_rules! test_write {
        ($name:ident, $out:ty, $spec:expr, $starts:expr, $keys:expr) => {
            struct $name;
            impl WriteCapability for $name {
                type Input = DiskInput;
                type Output = $out;
                const SPEC: CapabilitySpec = $spec;
                const STARTS_JOB: bool = $starts;
                const FACT_KEYS: &'static [&'static str] = $keys;
                fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &DiskInput) -> Result<Plan, NasError> {
                    Err(NasError::internal("unused"))
                }
                fn apply(
                    &self,
                    _: &Ctx<'_>,
                    _: &mut dyn Txn,
                    _: DiskInput,
                ) -> Result<$out, NasError> {
                    Err(NasError::internal("unused"))
                }
            }
        };
    }

    test_write!(
        SmartTest,
        JobOut,
        job_spec("storage.smart.test", Risk::Write, &["storage", "job"]),
        true,
        &[]
    );
    test_write!(
        PoolRepair,
        JobOut,
        job_spec("storage.pool.repair", Risk::Destructive, &["job"]),
        true,
        &["target.name", "dependents.disks.id"]
    );
    test_write!(
        UntaggedJob,
        JobOut,
        job_spec("storage.a.b", Risk::Write, &[]),
        true,
        &[]
    );
    test_write!(
        TagWithoutConst,
        JobOut,
        job_spec("storage.c.d", Risk::Write, &["job"]),
        false,
        &[]
    );
    test_write!(
        WideOutput,
        JobAndMore,
        job_spec("storage.e.f", Risk::Write, &["job"]),
        true,
        &[]
    );
    test_write!(
        NoJobOutput,
        Out,
        job_spec("storage.g.h", Risk::Write, &["job"]),
        true,
        &[]
    );
    test_write!(
        WriteBasis,
        Out,
        job_spec("storage.i.j", Risk::Write, &[]),
        false,
        &["target.name"]
    );
    test_write!(
        BadKeys,
        Out,
        job_spec("storage.k.l", Risk::Destructive, &[]),
        false,
        &["name"]
    );
    test_write!(
        JobWait,
        Out,
        job_spec("job.wait", Risk::Write, &[]),
        false,
        &[]
    );
    test_write!(
        JobWaitSub,
        Out,
        job_spec("job.wait.all", Risk::Write, &[]),
        false,
        &[]
    );
    test_write!(
        SettleWithoutId,
        JobOut,
        job_spec("job.settle", Risk::Write, &[]),
        false,
        &[]
    );

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct JobIdInput {
        id: u64,
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct OptionalIdInput {
        id: Option<u64>,
    }

    const EX_ID: &[Example] = &[Example {
        title: "by id",
        args: r#"{"id":7}"#,
        note: "",
    }];

    /// A Job transition with configurable input, output and spec.
    macro_rules! transition {
        ($name:ident, $input:ty, $out:ty, $spec:expr) => {
            struct $name;
            impl WriteCapability for $name {
                type Input = $input;
                type Output = $out;
                const SPEC: CapabilitySpec = $spec;
                fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &$input) -> Result<Plan, NasError> {
                    Err(NasError::internal("unused"))
                }
                fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, _: $input) -> Result<$out, NasError> {
                    Err(NasError::internal("unused"))
                }
            }
        };
    }

    const fn transition_spec(id: &'static str, risk: Risk) -> CapabilitySpec {
        CapabilitySpec {
            idempotent: true,
            examples: EX_ID,
            ..job_spec(id, risk, &[])
        }
    }

    transition!(
        JobSettle,
        JobIdInput,
        JobOut,
        transition_spec("job.settle", Risk::Write)
    );
    transition!(
        JobCancel,
        JobIdInput,
        JobOut,
        transition_spec("job.cancel", Risk::Write)
    );
    transition!(
        CancelOptionalId,
        OptionalIdInput,
        JobOut,
        transition_spec("job.cancel", Risk::Write)
    );
    transition!(
        CancelWideOutput,
        JobIdInput,
        JobAndMore,
        transition_spec("job.cancel", Risk::Write)
    );
    transition!(
        CancelDestructive,
        JobIdInput,
        JobOut,
        CapabilitySpec {
            examples: &[Example {
                title: "by id",
                args: r#"{"id":7,"dry_run":true}"#,
                note: "",
            }],
            ..transition_spec("job.cancel", Risk::Destructive)
        }
    );
    transition!(
        CancelTagged,
        JobIdInput,
        JobOut,
        CapabilitySpec {
            tags: &["job"],
            ..transition_spec("job.cancel", Risk::Write)
        }
    );

    struct TaggedRead;
    impl ReadCapability for TaggedRead {
        type Input = NoInput;
        type Output = JobOut;
        const SPEC: CapabilitySpec = CapabilitySpec {
            tags: &["job"],
            ..spec("job.get", Risk::Read, EX_EMPTY)
        };
        fn read(&self, _: &Ctx<'_>, _: &dyn View, _: NoInput) -> Result<JobOut, NasError> {
            Err(NasError::internal("unused"))
        }
    }

    fn reason_of(r: Result<(), RegistryError>) -> String {
        match r {
            Err(RegistryError::JobDeclaration { reason, .. })
            | Err(RegistryError::BasisDeclaration { reason, .. }) => reason,
            other => panic!("expected a declaration error, got {other:?}"),
        }
    }

    #[test]
    fn job_declarations_are_checked() {
        let mut r = Registry::new();
        assert_eq!(r.register_write(SmartTest), Ok(()));
        assert_eq!(r.register_write(PoolRepair), Ok(()));
        let c = r.get("storage.smart.test").expect("registered");
        assert!(c.starts_job() && c.spec().starts_job() && !c.declares_basis());
        let p = r.get("storage.pool.repair").expect("registered");
        assert!(p.starts_job() && p.declares_basis());
        assert_eq!(p.fact_keys(), &["target.name", "dependents.disks.id"]);
        assert!(
            !r.get("storage.smart.test")
                .unwrap()
                .fact_keys()
                .iter()
                .any(|_| true)
        );

        assert!(reason_of(r.register_write(UntaggedJob)).contains("tag is absent"));
        assert!(reason_of(r.register_write(TagWithoutConst)).contains("tag is present"));
        assert!(reason_of(r.register_write(WideOutput)).contains("exactly the property `job`"));
        assert!(reason_of(r.register_write(NoJobOutput)).contains("exactly the property `job`"));
        assert!(reason_of(r.register_read(TaggedRead)).contains("needs a write capability"));
        assert!(reason_of(r.register_write(WriteBasis)).contains("destructive or admin"));
        assert!(reason_of(r.register_write(BadKeys)).contains("`name`"));
        // Failed registrations leave nothing behind.
        for id in [
            "storage.a.b",
            "storage.c.d",
            "storage.e.f",
            "storage.g.h",
            "job.get",
        ] {
            assert!(r.get(id).is_none(), "{id}");
        }
        // The descriptor path applies the same tag checks.
        let d = CapabilityDescriptor::new::<DiskInput, Out>(
            job_spec("storage.m.n", Risk::Write, &["job"]),
            CapabilityKind::Write,
        );
        assert!(matches!(
            r.register_descriptor(d),
            Err(RegistryError::JobDeclaration { .. })
        ));
        // Existing capabilities do not start Jobs.
        assert!(!registry().get("share.create").unwrap().starts_job());
    }

    #[test]
    fn job_origin_lookup() {
        let mut r = registry();
        assert_eq!(r.register_write(SmartTest), Ok(()));
        assert_eq!(r.register_write(JobSettle), Ok(()));
        assert_eq!(
            r.job_origin("storage.smart.test").map(|c| c.id()),
            Some("storage.smart.test")
        );
        // Registered but not Job-starting, unknown, or descriptor-only.
        assert!(r.job_origin("share.create").is_none());
        assert!(r.job_origin("job.settle").is_none());
        assert!(r.job_origin("storage.pool.repair").is_none());
        let mut d = Registry::new();
        let desc = CapabilityDescriptor::new::<DiskInput, JobOut>(
            job_spec("storage.smart.test", Risk::Write, &["job"]),
            CapabilityKind::Write,
        );
        assert_eq!(d.register_descriptor(desc), Ok(()));
        assert!(d.job_origin("storage.smart.test").is_none());
    }

    #[test]
    fn job_transitions_are_checked() {
        let mut r = Registry::new();
        for (e, why) in [
            (
                r.register_write(SettleWithoutId),
                "required integer input `id`",
            ),
            (
                r.register_write(CancelOptionalId),
                "required integer input `id`",
            ),
            (
                r.register_write(CancelWideOutput),
                "exactly the property `job`",
            ),
            (r.register_write(CancelDestructive), "risk `write`"),
            (r.register_write(CancelTagged), "tag is present"),
        ] {
            assert!(reason_of(e).contains(why), "{why}");
        }
        // The descriptor path applies the same checks.
        let tagged = CapabilityDescriptor::new::<JobIdInput, JobOut>(
            CancelTagged::SPEC,
            CapabilityKind::Write,
        );
        assert!(reason_of(r.register_descriptor(tagged)).contains("may not carry the `job` tag"));
        assert!(r.get("job.settle").is_none() && r.get("job.cancel").is_none());
        assert_eq!(r.register_write(JobSettle), Ok(()));
        assert_eq!(r.register_write(JobCancel), Ok(()));
        assert_eq!(r.register_write(SmartTest), Ok(()));
        let transition = |id: &str| r.get(id).and_then(RegisteredCapability::job_transition);
        assert_eq!(transition("job.settle"), Some(JobTransition::Settle));
        assert_eq!(transition("job.cancel"), Some(JobTransition::Cancel));
        assert_eq!(transition("storage.smart.test"), None);
        for t in JobTransition::ALL {
            assert_eq!(JobTransition::for_id(t.id()), Some(t));
        }
        assert_eq!(JobTransition::for_id("job.get"), None);
        // The queries of the storage and job groups need a v3 state.
        assert!(r.get("job.settle").unwrap().requires_state_v3());
        assert!(r.get("storage.smart.test").unwrap().requires_state_v3());
        assert!(!registry().get("share.create").unwrap().requires_state_v3());
    }

    #[test]
    fn job_wait_is_a_reserved_leaf() {
        let mut r = Registry::new();
        for e in [r.register_write(JobWait), r.register_write(JobWaitSub)] {
            assert!(
                matches!(&e, Err(RegistryError::CliPathCollision { other, .. }) if other == "builtin:job wait"),
                "{e:?}"
            );
        }
        // The rest of the `job` group stays available.
        assert_eq!(r.register_write(JobSettle), Ok(()));
        assert_eq!(
            RESERVED_LEAVES,
            ["audit.repair", "audit.reanchor", "job.wait"]
        );
    }
}
