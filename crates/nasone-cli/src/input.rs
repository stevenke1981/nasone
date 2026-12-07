//! Raw input construction from field flags or `--input` (ADR-001 §4.1).
//!
//! The CLI only shapes the raw JSON object; all validation of values,
//! unknown fields and transport fields happens in core (shared with MCP).
//! The CLI-specific rules enforced here are: `--input` excludes field flags,
//! and a non-array field may be given only once.
//!
//! Secret fields (ADR-002 §8) are read here and nowhere else: from stdin
//! (`--<field>-stdin`), from a file (`--<field>-file <path>`), or from a whole
//! `--input @file` / `--input -` document. They never come from argv.
//! Every error about a capability with secret input uses fixed messages and
//! details that carry no input content.

use std::io::Read;

use clap::ArgMatches;
use nasone_core::canon::{self, StrictParseError};
use nasone_core::error::NasError;
use nasone_core::registry::{FieldKind, InputField, RegisteredCapability};

use crate::json::{self, Json};
use crate::tree::{
    field_arg_id, negated_arg_id, positional_arg_id, secret_file_arg_id, secret_stdin_arg_id,
};

/// Maximum length of one secret in bytes, after the line ending is removed.
pub const MAX_SECRET_BYTES: usize = 256;
/// Maximum size of a whole `--input` document for a capability with secret
/// input.
pub const MAX_SECRET_INPUT_BYTES: usize = 64 * 1024;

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
        if f.secret {
            if count(m, &secret_stdin_arg_id(&f.name)) > 0 {
                used.push(format!("--{long}-stdin"));
            }
            if !values(m, &secret_file_arg_id(&f.name)).is_empty() {
                used.push(format!("--{long}-file"));
            }
            continue;
        }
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
    from_args_with(cap, m, &mut std::io::empty())
}

/// [`from_args`] that can also read secret fields from `stdin` or a file.
pub fn from_args_with(
    cap: &RegisteredCapability,
    m: &ArgMatches,
    stdin: &mut dyn Read,
) -> Result<Json, NasError> {
    let mut input = json::object();
    check_secret_sources(cap, m)?;
    for f in cap.fields() {
        if f.secret {
            if let Some(value) = read_secret_field(cap, f, m, stdin)? {
                json::insert(&mut input, f.name.as_str(), Json::from(value));
            }
            continue;
        }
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
    read_input_text(spec, stdin, None)
}

/// [`read_input`] for `cap`. For a capability with secret input the document
/// is size-limited, inline JSON may not carry secret fields, errors never
/// echo content, and secret values get the checks of the other channels.
pub fn read_input_for(
    cap: &RegisteredCapability,
    spec: &str,
    stdin: &mut dyn Read,
) -> Result<Json, NasError> {
    if !cap.has_secret_input() {
        return read_input(spec, stdin);
    }
    let value = read_input_text(spec, stdin, Some(cap))?;
    if let Json::Object(map) = &value {
        for f in cap.fields().iter().filter(|f| f.secret) {
            let Some(v) = map.get(&f.name) else { continue };
            if spec != "-" && !spec.starts_with('@') {
                return Err(secret_error(
                    cap,
                    &f.name,
                    "secret_inline_input",
                    "secret fields cannot be given in inline --input JSON",
                )
                .with_hint("use --input @FILE or --input -, or --<field>-stdin / --<field>-file"));
            }
            if let Json::String(text) = v {
                check_secret_text(text).map_err(|r| secret_value_error(cap, &f.name, r))?;
            }
        }
    }
    Ok(value)
}

fn read_input_text(
    spec: &str,
    stdin: &mut dyn Read,
    secret_cap: Option<&RegisteredCapability>,
) -> Result<Json, NasError> {
    let limit = secret_cap.map(|_| MAX_SECRET_INPUT_BYTES);
    let too_large = |source: &str| {
        input_error(
            format!("--input is larger than {MAX_SECRET_INPUT_BYTES} bytes"),
            "input_too_large",
        )
        .with_detail("source", source)
    };
    let (bytes, source) = if spec == "-" {
        let (bytes, over) = read_limited(stdin, limit).map_err(|e| {
            input_error(format!("cannot read --input from stdin: {e}"), "unreadable")
        })?;
        if over {
            return Err(too_large("stdin"));
        }
        (bytes, "stdin".to_owned())
    } else if let Some(path) = spec.strip_prefix('@') {
        let read = std::fs::File::open(path)
            .and_then(|mut f| read_limited(&mut f, limit))
            .map_err(|e| {
                input_error(
                    format!("cannot read --input file {path}: {e}"),
                    "unreadable",
                )
                .with_detail("file", path)
            })?;
        if read.1 {
            return Err(too_large(path));
        }
        (read.0, path.to_owned())
    } else {
        (spec.as_bytes().to_vec(), "argument".to_owned())
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return Err(input_error(
            "--input is not valid UTF-8".to_owned(),
            "invalid_utf8",
        ));
    };
    let Some(cap) = secret_cap else {
        return json::parse(&text).map_err(|e| {
            input_error(format!("--input is not valid JSON: {e}"), "invalid_json")
                .with_detail("source", source)
        });
    };
    // Secret input must be unambiguous: a repeated key is an error, not
    // "the last one wins" (ADR-002 §8). Neither message quotes input.
    canon::parse_strict(&text).map_err(|e| match e {
        StrictParseError::DuplicateKey { key, depth } => {
            let mut err = input_error("--input has a duplicate key".to_owned(), "duplicate_key")
                .with_detail("capability", cap.id())
                .with_detail("source", source);
            // Name the key only when it is one of the capability's own
            // fields: any other key is user text and may be a secret.
            if depth == 0 && cap.fields().iter().any(|f| f.name == key) {
                err = err.with_detail("key", key);
            }
            err.with_hint("give each field once")
        }
        StrictParseError::Syntax(_) => {
            input_error("--input is not valid JSON".to_owned(), "invalid_json")
                .with_detail("source", source)
        }
    })
}

/// Reads at most `limit` bytes (`None`: everything); the flag says whether
/// more would have followed.
fn read_limited(r: &mut dyn Read, limit: Option<usize>) -> std::io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    match limit {
        None => {
            r.read_to_end(&mut buf)?;
            Ok((buf, false))
        }
        Some(max) => {
            r.take(max as u64 + 1).read_to_end(&mut buf)?;
            let over = buf.len() > max;
            Ok((buf, over))
        }
    }
}

// ---------------------------------------------------------------------------
// Secrets (ADR-002 §8)
// ---------------------------------------------------------------------------

fn secret_error(cap: &RegisteredCapability, field: &str, reason: &str, message: &str) -> NasError {
    NasError::validation(message.to_owned())
        .with_detail("capability", cap.id())
        .with_detail("field", field)
        .with_detail("reason", reason)
}

fn secret_value_error(cap: &RegisteredCapability, field: &str, reason: &'static str) -> NasError {
    let message = match reason {
        "secret_empty" => "secret value is empty",
        "secret_too_long" => "secret value is longer than 256 bytes",
        "secret_invalid_utf8" => "secret value is not valid UTF-8",
        _ => "secret value contains a line break or NUL",
    };
    secret_error(cap, field, reason, message)
}

fn conflict(cap: &RegisteredCapability, field: &str, reason: &str, message: &str) -> NasError {
    NasError::usage(message.to_owned())
        .with_detail("capability", cap.id())
        .with_detail("field", field)
        .with_detail("reason", reason)
}

/// Rejects ambiguous secret sources before anything is read: both forms for
/// one field, a repeated form, or stdin claimed twice.
fn check_secret_sources(cap: &RegisteredCapability, m: &ArgMatches) -> Result<(), NasError> {
    let mut stdin_users = 0usize;
    for f in cap.fields().iter().filter(|f| f.secret) {
        let stdin = usize::from(count(m, &secret_stdin_arg_id(&f.name)));
        let files = values(m, &secret_file_arg_id(&f.name)).len();
        if stdin > 1 {
            return Err(conflict(
                cap,
                &f.name,
                "stdin_used_twice",
                "stdin can supply only one secret",
            ));
        }
        if stdin + files > 1 {
            return Err(conflict(
                cap,
                &f.name,
                "secret_source_conflict",
                "give a secret once: --<field>-stdin or --<field>-file, not both or repeated",
            ));
        }
        stdin_users += stdin;
    }
    if stdin_users > 1 {
        return Err(conflict(
            cap,
            "",
            "stdin_used_twice",
            "stdin can supply only one secret",
        ));
    }
    Ok(())
}

/// Checks a secret that already is text (no line ending is removed).
fn check_secret_text(text: &str) -> Result<(), &'static str> {
    if text.is_empty() {
        return Err("secret_empty");
    }
    if text.len() > MAX_SECRET_BYTES {
        return Err("secret_too_long");
    }
    if text.contains(['\n', '\r', '\0']) {
        return Err("secret_invalid_chars");
    }
    Ok(())
}

/// Decodes the raw bytes of a stdin/file secret: removes one trailing `\n`
/// or `\r\n` (a lone `\r` is kept and then rejected), then applies the
/// same checks as [`check_secret_text`].
fn decode_secret(mut bytes: Vec<u8>, over: bool) -> Result<String, &'static str> {
    if over {
        return Err("secret_too_long");
    }
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(bytes.len() - 1);
    }
    if bytes.len() > MAX_SECRET_BYTES {
        return Err("secret_too_long");
    }
    let text = String::from_utf8(bytes).map_err(|_| "secret_invalid_utf8")?;
    check_secret_text(&text)?;
    Ok(text)
}

fn read_secret_field(
    cap: &RegisteredCapability,
    f: &InputField,
    m: &ArgMatches,
    stdin: &mut dyn Read,
) -> Result<Option<String>, NasError> {
    // Longest legal raw secret: the value plus CRLF; one more byte detects
    // overflow without reading an unbounded stream.
    let max_raw = MAX_SECRET_BYTES + 2;
    let (bytes, over) = if count(m, &secret_stdin_arg_id(&f.name)) > 0 {
        read_limited(stdin, Some(max_raw)).map_err(|_| {
            secret_error(
                cap,
                &f.name,
                "secret_stdin_unreadable",
                "cannot read the secret from stdin",
            )
        })?
    } else if let Some(path) = values(m, &secret_file_arg_id(&f.name)).first() {
        std::fs::File::open(path)
            .and_then(|mut file| read_limited(&mut file, Some(max_raw)))
            .map_err(|e| {
                secret_error(
                    cap,
                    &f.name,
                    "secret_file_unreadable",
                    "cannot read the secret file",
                )
                .with_detail("file", path.as_str())
                .with_detail("io_kind", format!("{:?}", e.kind()))
            })?
    } else {
        return Ok(None);
    };
    decode_secret(bytes, over)
        .map(Some)
        .map_err(|r| secret_value_error(cap, &f.name, r))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(b: &[u8]) -> Result<String, &'static str> {
        decode_secret(b.to_vec(), false)
    }

    #[test]
    fn exactly_one_line_ending_is_stripped() {
        assert_eq!(dec(b"pw"), Ok("pw".to_owned()));
        assert_eq!(dec(b"pw\n"), Ok("pw".to_owned()));
        assert_eq!(dec(b"pw\r\n"), Ok("pw".to_owned()));
        assert_eq!(dec(b"pw\n\n"), Err("secret_invalid_chars"));
        assert_eq!(dec(b"pw\r\n\r\n"), Err("secret_invalid_chars"));
        assert_eq!(dec(b"pw\r"), Err("secret_invalid_chars"));
        assert_eq!(dec(b"pw\n\r"), Err("secret_invalid_chars"));
        assert_eq!(dec(b" pw "), Ok(" pw ".to_owned()), "spaces are kept");
    }

    #[test]
    fn rejects_empty_nul_invalid_utf8_and_overlong() {
        assert_eq!(dec(b""), Err("secret_empty"));
        assert_eq!(dec(b"\r\n"), Err("secret_empty"));
        assert_eq!(dec(b"a\0b"), Err("secret_invalid_chars"));
        assert_eq!(dec(&[0xc3, 0x28]), Err("secret_invalid_utf8"));
        assert_eq!(dec(&[b'a'; 256]).map(|s| s.len()), Ok(256));
        assert_eq!(dec(&[b'a'; 257]), Err("secret_too_long"));
        assert_eq!(decode_secret(vec![b'a'; 3], true), Err("secret_too_long"));
        // The limit is in bytes: 128 two-byte characters fit, 129 do not.
        assert!(dec("é".repeat(128).as_bytes()).is_ok());
        assert_eq!(dec("é".repeat(129).as_bytes()), Err("secret_too_long"));
    }
}
