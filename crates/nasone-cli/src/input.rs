//! Raw input construction from field flags or `--input` (ADR-001 §4.1).
//!
//! The CLI only shapes the raw JSON object; all validation of values,
//! unknown fields and transport fields happens in core (shared with MCP).
//! The CLI-specific rules enforced here are: `--input` excludes field flags,
//! and a non-array field may be given only once.

use std::io::Read;

use clap::ArgMatches;
use nasone_core::error::NasError;
use nasone_core::registry::{FieldKind, InputField, RegisteredCapability};

use crate::json::{self, Json};
use crate::tree::{field_arg_id, negated_arg_id, positional_arg_id};

fn count(m: &ArgMatches, id: &str) -> u8 {
    m.try_get_one::<u8>(id).ok().flatten().copied().unwrap_or(0)
}

fn values(m: &ArgMatches, id: &str) -> Vec<String> {
    m.try_get_many::<String>(id)
        .ok()
        .flatten()
        .map(|v| v.cloned().collect())
        .unwrap_or_default()
}

fn is_positional(cap: &RegisteredCapability, field: &InputField) -> bool {
    cap.spec().positional.contains(&field.name.as_str())
}

/// Field flags (and positionals) that were given on the command line, as
/// they were spelled (`--name`, `--no-force`, `<name>`).
pub fn used_field_args(cap: &RegisteredCapability, m: &ArgMatches) -> Vec<String> {
    let mut used = Vec::new();
    for f in cap.fields() {
        let long = f.name.replace('_', "-");
        let flag_used = if f.kind == FieldKind::Boolean && !f.array {
            count(m, &field_arg_id(&f.name)) > 0
        } else {
            !values(m, &field_arg_id(&f.name)).is_empty()
        };
        if flag_used {
            used.push(format!("--{long}"));
        }
        if count(m, &negated_arg_id(&f.name)) > 0 {
            used.push(format!("--no-{long}"));
        }
        if is_positional(cap, f) && !values(m, &positional_arg_id(&f.name)).is_empty() {
            used.push(format!("<{}>", f.name));
        }
    }
    used
}

/// Converts one command-line value to JSON. Values that do not fit the kind
/// stay strings, so core reports the same `E_VALIDATION` as for MCP.
fn convert(kind: &FieldKind, raw: &str) -> Json {
    match kind {
        FieldKind::Integer | FieldKind::Number => match json::parse(raw.trim()) {
            Ok(v) if v.is_number() => v,
            _ => Json::from(raw),
        },
        FieldKind::Boolean => match raw {
            "true" => Json::Bool(true),
            "false" => Json::Bool(false),
            _ => Json::from(raw),
        },
        FieldKind::String | FieldKind::Enum(_) => Json::from(raw),
    }
}

fn repeated(cap: &RegisteredCapability, field: &InputField) -> NasError {
    NasError::validation(format!("field `{}` was given more than once", field.name))
        .with_detail("capability", cap.id())
        .with_detail("field", field.name.as_str())
        .with_detail("reason", "repeated_flag")
        .with_hint("only array fields may be repeated")
}

/// Builds the raw input object from field flags and positionals. Omitted
/// fields (including unset booleans) are absent.
pub fn from_args(cap: &RegisteredCapability, m: &ArgMatches) -> Result<Json, NasError> {
    let mut input = json::object();
    for f in cap.fields() {
        if f.kind == FieldKind::Boolean && !f.array {
            let yes = count(m, &field_arg_id(&f.name));
            let no = count(m, &negated_arg_id(&f.name));
            let pos = if is_positional(cap, f) {
                values(m, &positional_arg_id(&f.name))
            } else {
                Vec::new()
            };
            if usize::from(yes) + usize::from(no) + pos.len() > 1 {
                return Err(repeated(cap, f));
            }
            if yes == 1 {
                json::insert(&mut input, f.name.as_str(), Json::Bool(true));
            } else if no == 1 {
                json::insert(&mut input, f.name.as_str(), Json::Bool(false));
            } else if let Some(v) = pos.first() {
                json::insert(&mut input, f.name.as_str(), convert(&f.kind, v));
            }
            continue;
        }
        let mut raw = Vec::new();
        if is_positional(cap, f) {
            raw.extend(values(m, &positional_arg_id(&f.name)));
        }
        raw.extend(values(m, &field_arg_id(&f.name)));
        if raw.is_empty() {
            continue;
        }
        if f.array {
            let items = raw.iter().map(|v| convert(&f.kind, v)).collect();
            json::insert(&mut input, f.name.as_str(), Json::Array(items));
        } else if let [one] = raw.as_slice() {
            json::insert(&mut input, f.name.as_str(), convert(&f.kind, one));
        } else {
            return Err(repeated(cap, f));
        }
    }
    Ok(input)
}

fn input_error(message: String, reason: &str) -> NasError {
    NasError::validation(message)
        .with_detail("field", "--input")
        .with_detail("reason", reason)
}

/// Reads `--input`: `@file`, `-` (stdin) or inline JSON.
pub fn read_input(spec: &str, stdin: &mut dyn Read) -> Result<Json, NasError> {
    let (text, source) = if spec == "-" {
        let mut text = String::new();
        stdin.read_to_string(&mut text).map_err(|e| {
            input_error(format!("cannot read --input from stdin: {e}"), "unreadable")
        })?;
        (text, "stdin".to_owned())
    } else if let Some(path) = spec.strip_prefix('@') {
        let text = std::fs::read_to_string(path).map_err(|e| {
            input_error(
                format!("cannot read --input file {path}: {e}"),
                "unreadable",
            )
            .with_detail("file", path)
        })?;
        (text, path.to_owned())
    } else {
        (spec.to_owned(), "argument".to_owned())
    };
    json::parse(&text).map_err(|e| {
        input_error(format!("--input is not valid JSON: {e}"), "invalid_json")
            .with_detail("source", source)
    })
}

/// `--input` together with field flags (ADR-001 §4.1).
pub fn input_with_flags(cap: &RegisteredCapability, used: &[String]) -> NasError {
    NasError::validation("--input cannot be combined with field flags")
        .with_detail("capability", cap.id())
        .with_detail("field", "--input")
        .with_detail("reason", "input_with_flags")
        .with_detail("flags", used.to_vec())
        .with_hint("put every field in the --input JSON, or use flags only")
}
