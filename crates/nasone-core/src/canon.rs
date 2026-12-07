//! Canonical JSON, version `c1` (ADR-002 §4.3).
//!
//! The single canonicalization used by plan tokens, fingerprints and the
//! audit hash chain. It is a restricted subset of RFC 8785 (JCS):
//!
//! - UTF-8 output without any whitespace;
//! - object keys must be ASCII and are sorted by their bytes; members whose
//!   value is `null` are removed (absent and explicit `null` are equivalent),
//!   recursively; `null` inside arrays is kept;
//! - strings are escaped as in RFC 8785 §3.2.2.2: `"` `\` and the controls
//!   `\b \f \n \r \t` use their short escapes, every other control below
//!   U+0020 becomes `\u00xx` (lowercase hex), everything else is written
//!   literally (no Unicode normalization);
//! - numbers must be integers within ±(2^53 − 1), written in decimal without
//!   leading zeros; any other number is an error.
//!
//! Key order never depends on `serde_json::Map` iteration order: keys are
//! sorted explicitly here.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Version tag of this canonicalization, recorded as `"c"` in fingerprints.
pub const CANON_VERSION: &str = "c1";

/// Largest integer magnitude allowed: 2^53 − 1.
pub const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;

/// Maximum nesting depth of arrays and objects.
pub const MAX_DEPTH: usize = 64;

/// Why a value cannot be canonicalized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonErrorKind {
    /// An object key contains a non-ASCII character.
    NonAsciiKey,
    /// A number is not an integer (including `1.0` and `1e3`).
    NonInteger,
    /// An integer is outside ±(2^53 − 1).
    IntegerOutOfRange,
    /// Nesting deeper than [`MAX_DEPTH`].
    TooDeep,
    /// The value could not be converted to JSON at all.
    Serialize,
}

impl CanonErrorKind {
    /// Stable lowercase name.
    pub const fn as_str(self) -> &'static str {
        match self {
            CanonErrorKind::NonAsciiKey => "non_ascii_key",
            CanonErrorKind::NonInteger => "non_integer",
            CanonErrorKind::IntegerOutOfRange => "integer_out_of_range",
            CanonErrorKind::TooDeep => "too_deep",
            CanonErrorKind::Serialize => "serialize",
        }
    }
}

/// A canonicalization failure with the JSON pointer of the offending value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonError {
    /// What is wrong.
    pub kind: CanonErrorKind,
    /// JSON pointer (RFC 6901) of the offending value; `""` is the root.
    pub pointer: String,
}

impl fmt::Display for CanonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = if self.pointer.is_empty() {
            "/"
        } else {
            &self.pointer
        };
        write!(f, "cannot canonicalize ({}) at `{at}`", self.kind.as_str())
    }
}

impl std::error::Error for CanonError {}

/// Canonical bytes of `value`.
pub fn to_canonical_bytes(value: &Value) -> Result<Vec<u8>, CanonError> {
    to_canonical_string(value).map(String::into_bytes)
}

/// Canonical text of `value` (always valid UTF-8 JSON).
pub fn to_canonical_string(value: &Value) -> Result<String, CanonError> {
    let mut out = String::new();
    let mut path = Vec::new();
    write_value(&mut out, value, &mut path)?;
    Ok(out)
}

/// Canonical bytes of any serializable value (converted through
/// [`serde_json::Value`] first).
pub fn canonicalize<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, CanonError> {
    let v = serde_json::to_value(value).map_err(|_| CanonError {
        kind: CanonErrorKind::Serialize,
        pointer: String::new(),
    })?;
    to_canonical_bytes(&v)
}

/// Lowercase hex encoding.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 0x0f)]));
    }
    s
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Plan fingerprint (ADR-002 §4.3):
/// `SHA-256(canonical { "c": "c1", cap, target, dependents })` as lowercase
/// hex. Callers sort unordered collections by `uid` before passing them; the
/// canonical form already makes object key order irrelevant.
pub fn fingerprint(cap: &str, target: &Value, dependents: &Value) -> Result<String, CanonError> {
    let mut m = Map::new();
    m.insert("c".to_owned(), Value::String(CANON_VERSION.to_owned()));
    m.insert("cap".to_owned(), Value::String(cap.to_owned()));
    m.insert("target".to_owned(), target.clone());
    m.insert("dependents".to_owned(), dependents.clone());
    Ok(sha256_hex(&to_canonical_bytes(&Value::Object(m))?))
}

// ---------------------------------------------------------------------------
// Plan basis (ADR-003 §7.1)
// ---------------------------------------------------------------------------

/// One line of a plan summary: `k` from the capability's closed key list,
/// `v` the displayed value (ADR-003 §7.1). The same `k` may repeat: it then
/// lists the items of a list, in order.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fact {
    /// ASCII key, e.g. `"dependents.disks.serial"`.
    pub k: String,
    /// Value as text.
    pub v: String,
}

impl Fact {
    /// A fact `k = v`.
    pub fn new(k: impl Into<String>, v: impl Into<String>) -> Self {
        Self {
            k: k.into(),
            v: v.into(),
        }
    }
}

/// The single plan basis of a high-risk storage capability (ADR-003 K26,
/// §7.1): fixed keys, collections sorted by `uid` (pool members by slot),
/// every part canonicalizable with `c1`. Both the fingerprint and
/// `summary.facts` are derived from it by [`seal_basis`]; nothing that is
/// not shown goes into it.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Basis {
    /// The resource acted on.
    pub target: Value,
    /// What the plan depends on, one member per kind of dependent. May not
    /// contain a `semantics` member (that name carries [`Basis::semantics`]
    /// in the fingerprint).
    pub dependents: Map<String, Value>,
    /// What the plan means: capacity, data loss, outcomes, duration.
    pub semantics: Value,
}

/// Fact value of an empty array or object (shown, so its change is visible).
pub const FACT_NONE: &str = "(none)";

/// Name of the member that only accompanies a fact (ADR-003 §7.1): it takes
/// part in the fingerprint but is never shown.
pub const BASIS_UID: &str = "uid";

/// Why a basis cannot be sealed. Always a bug in the capability, never in the
/// caller's input: the invoker reports it as `E_INTERNAL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BasisError {
    /// The basis does not canonicalize (`c1`).
    Canon(CanonError),
    /// `dependents` has a `semantics` member.
    SemanticsInDependents,
    /// The capability's key list is empty, repeats a key or has a key that
    /// is not a non-empty dotted ASCII path.
    InvalidKeyList(String),
    /// A derived fact key is not in the capability's closed key list.
    UnknownFactKey(String),
    /// An object holds a `uid` but no fact for it to accompany (JSON
    /// pointer of the object inside the basis).
    BareUid(String),
}

impl fmt::Display for BasisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BasisError::Canon(e) => write!(f, "plan basis: {e}"),
            BasisError::SemanticsInDependents => {
                f.write_str("plan basis: `dependents` may not have a `semantics` member")
            }
            BasisError::InvalidKeyList(why) => write!(f, "plan basis key list: {why}"),
            BasisError::UnknownFactKey(k) => {
                write!(
                    f,
                    "plan basis: fact key `{k}` is not in the capability's key list"
                )
            }
            BasisError::BareUid(at) => {
                write!(f, "plan basis: the `uid` at `{at}` accompanies no fact")
            }
        }
    }
}

impl std::error::Error for BasisError {}

impl From<CanonError> for BasisError {
    fn from(e: CanonError) -> Self {
        BasisError::Canon(e)
    }
}

/// Fingerprint and facts of one basis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedBasis {
    /// `SHA-256(c1 { "c": "c1", cap, target, dependents: { ...dependents,
    /// semantics } })`, lowercase hex: the shape of [`fingerprint`].
    pub fingerprint: String,
    /// Ordered `summary.facts`.
    pub facts: Vec<Fact>,
}

/// Checks a capability's closed fact-key list: non-empty, no repeats, each
/// key a dot-separated path of non-empty ASCII segments `[a-z0-9_]` whose
/// first segment is `target`, `dependents` or `semantics`.
pub fn check_fact_keys(keys: &[&str]) -> Result<(), BasisError> {
    if keys.is_empty() {
        return Err(BasisError::InvalidKeyList("it is empty".to_owned()));
    }
    let mut seen = std::collections::BTreeSet::new();
    for k in keys {
        let segs: Vec<&str> = k.split('.').collect();
        let ok_seg = |s: &&str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if !segs.iter().all(ok_seg) || !matches!(segs[0], "target" | "dependents" | "semantics") {
            return Err(BasisError::InvalidKeyList(format!(
                "`{k}` is not a `target`/`dependents`/`semantics` path"
            )));
        }
        if !seen.insert(*k) {
            return Err(BasisError::InvalidKeyList(format!("`{k}` repeats")));
        }
    }
    Ok(())
}

fn fact_text(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some("null".to_owned()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        Value::Array(a) if a.is_empty() => Some(FACT_NONE.to_owned()),
        Value::Object(o) if o.values().all(Value::is_null) => Some(FACT_NONE.to_owned()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// Appends the facts of `v` at key `k` (JSON pointer `at`) and returns how
/// many it appended.
fn walk_facts(k: &str, at: &str, v: &Value, out: &mut Vec<Fact>) -> Result<usize, BasisError> {
    if let Some(text) = fact_text(v) {
        out.push(Fact::new(k, text));
        return Ok(1);
    }
    let before = out.len();
    match v {
        Value::Array(items) => {
            for (i, item) in items.iter().enumerate() {
                walk_facts(k, &format!("{at}/{i}"), item, out)?;
            }
        }
        Value::Object(members) => {
            // Bytewise key order, as in `c1`; null members are absent.
            let mut keys: Vec<&String> = members.keys().collect();
            keys.sort();
            let mut has_uid = false;
            for key in keys {
                let member = &members[key];
                if member.is_null() {
                    continue;
                }
                if key == BASIS_UID {
                    has_uid = true;
                    continue;
                }
                let child_at = format!("{at}/{}", key.replace('~', "~0").replace('/', "~1"));
                walk_facts(&format!("{k}.{key}"), &child_at, member, out)?;
            }
            if has_uid && out.len() == before {
                return Err(BasisError::BareUid(at.to_owned()));
            }
        }
        _ => {}
    }
    Ok(out.len() - before)
}

/// The ordered facts of `basis`, a pure function of the basis alone
/// (ADR-003 §7.1, K26): `target`, then each `dependents` member in bytewise
/// key order, then `semantics`. Every non-null leaf becomes one fact whose
/// key is its dotted path without array indices (so list items repeat a
/// key, in list order) and whose value is its text (strings verbatim,
/// integers in decimal, `true`/`false`, `null` inside arrays); an empty array
/// or object empty after c1 omits null members is one fact [`FACT_NONE`].
/// Object members are visited in
/// bytewise key order; members named [`BASIS_UID`] are never shown but must
/// sit in an object that shows at least one other fact.
pub fn basis_facts(basis: &Basis) -> Result<Vec<Fact>, BasisError> {
    let mut out = Vec::new();
    walk_facts("target", "/target", &basis.target, &mut out)?;
    let mut keys: Vec<&String> = basis.dependents.keys().collect();
    keys.sort();
    for key in keys {
        let member = &basis.dependents[key];
        if member.is_null() {
            continue;
        }
        walk_facts(
            &format!("dependents.{key}"),
            &format!("/dependents/{key}"),
            member,
            &mut out,
        )?;
    }
    walk_facts("semantics", "/semantics", &basis.semantics, &mut out)?;
    Ok(out)
}

/// The fingerprint of `basis` for capability `cap` (ADR-003 §7.1): the
/// ADR-002 §4.3 shape with `semantics` folded into `dependents`.
pub fn basis_fingerprint(cap: &str, basis: &Basis) -> Result<String, BasisError> {
    if basis.dependents.contains_key("semantics") {
        return Err(BasisError::SemanticsInDependents);
    }
    let mut dependents = basis.dependents.clone();
    dependents.insert("semantics".to_owned(), basis.semantics.clone());
    Ok(fingerprint(cap, &basis.target, &Value::Object(dependents))?)
}

/// The only way to turn a basis into a fingerprint and `summary.facts`
/// (ADR-003 K26, §7.1): canonicalizes the basis, computes
/// [`basis_fingerprint`] and [`basis_facts`], and checks every fact key
/// against the capability's closed list `keys`.
pub fn seal_basis(cap: &str, basis: &Basis, keys: &[&str]) -> Result<SealedBasis, BasisError> {
    check_fact_keys(keys)?;
    let fingerprint = basis_fingerprint(cap, basis)?;
    let facts = basis_facts(basis)?;
    if let Some(f) = facts.iter().find(|f| !keys.contains(&f.k.as_str())) {
        return Err(BasisError::UnknownFactKey(f.k.clone()));
    }
    Ok(SealedBasis { fingerprint, facts })
}

fn pointer(path: &[String]) -> String {
    path.iter()
        .map(|seg| format!("/{}", seg.replace('~', "~0").replace('/', "~1")))
        .collect()
}

fn fail(kind: CanonErrorKind, path: &[String]) -> CanonError {
    CanonError {
        kind,
        pointer: pointer(path),
    }
}

fn write_value(out: &mut String, value: &Value, path: &mut Vec<String>) -> Result<(), CanonError> {
    if path.len() > MAX_DEPTH {
        return Err(fail(CanonErrorKind::TooDeep, path));
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            let i = if let Some(i) = n.as_i64() {
                i
            } else if n.is_u64() {
                return Err(fail(CanonErrorKind::IntegerOutOfRange, path));
            } else {
                return Err(fail(CanonErrorKind::NonInteger, path));
            };
            if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&i) {
                return Err(fail(CanonErrorKind::IntegerOutOfRange, path));
            }
            out.push_str(&i.to_string());
        }
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                path.push(i.to_string());
                let r = write_value(out, item, path);
                path.pop();
                r?;
            }
            out.push(']');
        }
        Value::Object(obj) => {
            let mut members: Vec<(&String, &Value)> =
                obj.iter().filter(|(_, v)| !v.is_null()).collect();
            if let Some((k, _)) = members.iter().find(|(k, _)| !k.is_ascii()) {
                path.push((*k).clone());
                let e = fail(CanonErrorKind::NonAsciiKey, path);
                path.pop();
                return Err(e);
            }
            members.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push('{');
            for (i, (k, v)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                path.push(k.clone());
                let r = write_value(out, v, path);
                path.pop();
                r?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_string(out: &mut String, s: &str) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                let b = u32::from(c) as usize; // < 0x20
                out.push_str("\\u00");
                out.push(char::from(DIGITS[b >> 4]));
                out.push(char::from(DIGITS[b & 0x0f]));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// ---------------------------------------------------------------------------
// Strict parsing: duplicate object keys are an error
// ---------------------------------------------------------------------------

/// Why [`parse_strict`] refused a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StrictParseError {
    /// An object has the same key twice. `depth` is 0 for a key of the root
    /// object. The key is the caller's to show or withhold; no value is kept.
    DuplicateKey {
        /// The repeated key.
        key: String,
        /// Nesting depth of the object that repeats it.
        depth: usize,
    },
    /// Not valid JSON. The message may quote input; callers handling secret
    /// input must not show it.
    Syntax(String),
}

impl fmt::Display for StrictParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StrictParseError::DuplicateKey { .. } => f.write_str("duplicate object key"),
            StrictParseError::Syntax(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for StrictParseError {}

/// Parses JSON text like `serde_json::from_str::<Value>`, except that an
/// object with the same key twice is an error instead of "the last one
/// wins". Used for input that must be unambiguous, such as the input of a
/// capability that takes a secret (ADR-002 §8).
pub fn parse_strict(text: &str) -> Result<Value, StrictParseError> {
    use serde::de::DeserializeSeed;
    let dup = std::cell::RefCell::new(None);
    let mut de = serde_json::Deserializer::from_str(text);
    let parsed = StrictSeed {
        dup: &dup,
        depth: 0,
    }
    .deserialize(&mut de)
    .and_then(|v| de.end().map(|()| v));
    match (parsed, dup.into_inner()) {
        (_, Some((key, depth))) => Err(StrictParseError::DuplicateKey { key, depth }),
        (Ok(v), None) => Ok(v),
        (Err(e), None) => Err(StrictParseError::Syntax(e.to_string())),
    }
}

type DupSlot<'a> = &'a std::cell::RefCell<Option<(String, usize)>>;

#[derive(Clone, Copy)]
struct StrictSeed<'a> {
    dup: DupSlot<'a>,
    depth: usize,
}

impl<'de> serde::de::DeserializeSeed<'de> for StrictSeed<'_> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictSeed<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_some<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        serde::de::DeserializeSeed::deserialize(self, d)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let inner = StrictSeed {
            dup: self.dup,
            depth: self.depth + 1,
        };
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(inner)? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let inner = StrictSeed {
            dup: self.dup,
            depth: self.depth + 1,
        };
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                *self.dup.borrow_mut() = Some((key, self.depth));
                // A fixed message: the caller reads the slot, not this text.
                return Err(serde::de::Error::custom("duplicate object key"));
            }
            let v = map.next_value_seed(inner)?;
            out.insert(key, v);
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::strip_transport_fields;
    use serde_json::json;

    /// Fixed vectors: (name, input JSON text, canonical output). The expected
    /// outputs were cross-checked against Python `json.dumps` (with
    /// `sort_keys`, compact separators, `ensure_ascii=False`, after removing
    /// null members) and must never change for `c1`.
    const VECTORS: &[(&str, &str, &str)] = &[
        ("empty object", "{}", "{}"),
        ("empty array", "[]", "[]"),
        ("root null", "null", "null"),
        (
            "scalars",
            r#"[true,false,0,-1,"x"]"#,
            r#"[true,false,0,-1,"x"]"#,
        ),
        ("key order", r#"{"b":1,"a":2}"#, r#"{"a":2,"b":1}"#),
        (
            "byte order of keys",
            r#"{"a_b":1,"aB":2,"a":3,"A":4,"_":5,"a0":6}"#,
            r#"{"A":4,"_":5,"a":3,"a0":6,"aB":2,"a_b":1}"#,
        ),
        (
            "null member removed",
            r#"{"name":"media","description":null}"#,
            r#"{"name":"media"}"#,
        ),
        (
            "nested nulls",
            r#"{"z":{"y":null,"x":[3,null,{"b":true,"a":false,"c":null}]},"a":"s"}"#,
            r#"{"a":"s","z":{"x":[3,null,{"a":false,"b":true}]}}"#,
        ),
        (
            "object emptied by nulls",
            r#"{"a":{"b":null}}"#,
            r#"{"a":{}}"#,
        ),
        (
            "integer bounds",
            r#"{"max":9007199254740991,"min":-9007199254740991,"zero":0}"#,
            r#"{"max":9007199254740991,"min":-9007199254740991,"zero":0}"#,
        ),
        (
            "short escapes",
            "{\"s\":\"q\\\"b\\\\ n\\n r\\r t\\t b\\b f\\f\"}",
            "{\"s\":\"q\\\"b\\\\ n\\n r\\r t\\t b\\b f\\f\"}",
        ),
        (
            "control escapes",
            "{\"s\":\"\\u0000\\u0001\\u001F\\u000b\"}",
            "{\"s\":\"\\u0000\\u0001\\u001f\\u000b\"}",
        ),
        (
            "literal non-ascii, DEL, U+2028 and slash",
            "{\"s\":\"\\u00e9\u{1F600}\\u2028\\u007f/\"}",
            "{\"s\":\"\u{e9}\u{1F600}\u{2028}\u{7f}/\"}",
        ),
        (
            "no unicode normalization",
            "{\"s\":\"e\\u0301\",\"t\":\"\\u00e9\"}",
            "{\"s\":\"e\u{301}\",\"t\":\"\u{e9}\"}",
        ),
    ];

    /// Inputs that must be rejected: (name, input JSON text, kind, pointer).
    const REJECTED: &[(&str, &str, CanonErrorKind, &str)] = &[
        ("fraction", r#"{"a":1.5}"#, CanonErrorKind::NonInteger, "/a"),
        (
            "integral float",
            r#"{"a":1.0}"#,
            CanonErrorKind::NonInteger,
            "/a",
        ),
        ("exponent", r#"[1e3]"#, CanonErrorKind::NonInteger, "/0"),
        (
            "2^53",
            r#"{"n":9007199254740992}"#,
            CanonErrorKind::IntegerOutOfRange,
            "/n",
        ),
        (
            "-2^53",
            r#"{"n":-9007199254740992}"#,
            CanonErrorKind::IntegerOutOfRange,
            "/n",
        ),
        (
            "u64 max",
            r#"{"a":{"n":18446744073709551615}}"#,
            CanonErrorKind::IntegerOutOfRange,
            "/a/n",
        ),
        (
            "non-ascii key",
            "{\"caf\\u00e9\":1}",
            CanonErrorKind::NonAsciiKey,
            "/caf\u{e9}",
        ),
        (
            "pointer escaping",
            r#"{"a/b":{"c~d":[0.5]}}"#,
            CanonErrorKind::NonInteger,
            "/a~1b/c~0d/0",
        ),
    ];

    fn canon_text(text: &str) -> Result<String, CanonError> {
        let v: Value = serde_json::from_str(text).unwrap_or(Value::Bool(false));
        to_canonical_string(&v)
    }

    #[test]
    fn fixed_vectors() {
        for (name, input, expected) in VECTORS {
            let got = canon_text(input);
            assert_eq!(got.as_deref(), Ok(*expected), "{name}");
            // canonical output is a fixed point
            assert_eq!(canon_text(expected).as_deref(), Ok(*expected), "{name}");
        }
    }

    #[test]
    fn rejected_vectors() {
        for (name, input, kind, ptr) in REJECTED {
            let e = canon_text(input).expect_err(name);
            assert_eq!(e.kind, *kind, "{name}");
            assert_eq!(e.pointer, *ptr, "{name}");
            assert!(e.to_string().contains(kind.as_str()), "{name}");
        }
    }

    #[test]
    fn null_members_are_ignored_even_when_non_ascii() {
        // removed before the key check: absent and null are equivalent
        assert_eq!(canon_text("{\"\\u00e9\":null}").as_deref(), Ok("{}"));
    }

    #[test]
    fn depth_limit() {
        let mut v = json!(1);
        for _ in 0..=MAX_DEPTH {
            v = json!([v]);
        }
        assert_eq!(
            to_canonical_string(&v).map_err(|e| e.kind),
            Err(CanonErrorKind::TooDeep)
        );
        let mut v = json!(1);
        for _ in 0..MAX_DEPTH {
            v = json!([v]);
        }
        assert!(to_canonical_string(&v).is_ok());
    }

    /// Builds an object by inserting members in the given order, the way a
    /// front end assembles input from flags.
    fn from_flags(members: &[(&str, Value)]) -> Value {
        let mut m = Map::new();
        for (k, v) in members {
            m.insert((*k).to_owned(), v.clone());
        }
        Value::Object(m)
    }

    /// `--input` text, with transport fields stripped as the invoker does.
    fn from_input_text(text: &str) -> Value {
        let mut v: Value = serde_json::from_str(text).unwrap_or(Value::Null);
        assert!(strip_transport_fields(&mut v).is_ok(), "{text}");
        v
    }

    fn bytes(v: &Value) -> Vec<u8> {
        to_canonical_bytes(v).unwrap_or_default()
    }

    #[test]
    fn cli_and_mcp_equivalent_inputs_have_identical_bytes() {
        let expected = br#"{"description":"Family photos","name":"media","volume":"volume1"}"#;
        let equivalent = [
            // CLI flags in two orders
            from_flags(&[
                ("name", json!("media")),
                ("volume", json!("volume1")),
                ("description", json!("Family photos")),
            ]),
            from_flags(&[
                ("description", json!("Family photos")),
                ("volume", json!("volume1")),
                ("name", json!("media")),
            ]),
            // CLI `--input` and MCP arguments, any key order, with transport
            // fields and explicit nulls
            from_input_text(r#"{"volume":"volume1","name":"media","description":"Family photos"}"#),
            from_input_text(
                r#"{"dry_run":true,"name":"media","description":"Family photos","volume":"volume1","tags":null}"#,
            ),
            from_input_text(
                r#"{"confirm_token":"nt1.a.b","description":"Family photos","name":"media","volume":"volume1"}"#,
            ),
            // MCP arguments as an object value
            json!({"name": "media", "volume": "volume1", "description": "Family photos", "quota": null}),
        ];
        for (i, v) in equivalent.iter().enumerate() {
            assert_eq!(bytes(v), expected.to_vec(), "variant {i}");
        }

        // omitted vs explicit null of an optional field
        assert_eq!(
            bytes(&from_flags(&[("name", json!("media"))])),
            bytes(&from_input_text(r#"{"name":"media","description":null}"#)),
        );
    }

    #[test]
    fn non_equivalent_inputs_have_different_bytes() {
        let base = json!({"name": "media", "volume": "volume1"});
        let different = [
            json!({"name": "Media", "volume": "volume1"}),
            json!({"name": "media ", "volume": "volume1"}),
            json!({"name": "media", "volume": "volume2"}),
            json!({"name": "media", "volume": "volume1", "description": ""}),
            json!({"name": "media", "volume": "volume1", "readonly": false}),
            json!({"name": "media", "volume": "volume1", "tags": []}),
            json!({"name": "media", "volume": "volume1", "quota": 0}),
            json!({"name": "media", "volume": "volume1", "quota": "0"}),
            json!({"name": "media"}),
            json!({"name": ["media"], "volume": "volume1"}),
            json!({"name": "me\u{301}dia", "volume": "volume1"}),
        ];
        let b = bytes(&base);
        let mut seen = vec![b.clone()];
        for v in &different {
            let d = bytes(v);
            assert!(!seen.contains(&d), "{v}");
            seen.push(d);
        }
    }

    #[test]
    fn hashes_and_fingerprint() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(hex(&[0x00, 0x7f, 0xff]), "007fff");
        // fp = SHA-256 of {"c":"c1","cap":"share.delete","dependents":[],
        //                  "target":{"name":"media","uid":7}}
        let fp = fingerprint(
            "share.delete",
            &json!({"uid": 7, "name": "media", "description": null}),
            &json!([]),
        );
        assert_eq!(
            fp.as_deref(),
            Ok(FP_SHARE_DELETE),
            "independently computed fingerprint"
        );
        // key order and null members do not matter; content does
        let fp2 = fingerprint(
            "share.delete",
            &json!({"name": "media", "uid": 7}),
            &json!([]),
        );
        assert_eq!(fp2.as_deref(), Ok(FP_SHARE_DELETE));
        let other = fingerprint(
            "share.delete",
            &json!({"name": "media", "uid": 8}),
            &json!([]),
        );
        assert_ne!(other.as_deref(), Ok(FP_SHARE_DELETE));
        let other_cap = fingerprint(
            "user.delete",
            &json!({"name": "media", "uid": 7}),
            &json!([]),
        );
        assert_ne!(other_cap.as_deref(), Ok(FP_SHARE_DELETE));
        assert!(fingerprint("x.y", &json!(0.5), &json!([])).is_err());
    }

    const FP_SHARE_DELETE: &str =
        "ccef4d06a44dc1ba65749018778e7b462e0d910915e8358a95033ee87f4fb3ad";

    #[test]
    fn canonicalize_serializable() {
        #[derive(Serialize)]
        struct S {
            b: u8,
            a: Option<u8>,
        }
        assert_eq!(
            canonicalize(&S { b: 1, a: None }).ok(),
            Some(br#"{"b":1}"#.to_vec())
        );
    }

    #[test]
    fn parse_strict_matches_serde_json_without_duplicates() {
        for text in [
            "{}",
            "[]",
            "null",
            r#"{"a":1,"b":[1,-2,3.5,"x",null,true,{"c":{}}],"d":"é"}"#,
            " { \"name\" : \"alice\" , \"password\" : \"p\" } ",
            "18446744073709551615",
        ] {
            let want: Value = serde_json::from_str(text).expect(text);
            assert_eq!(parse_strict(text), Ok(want), "{text}");
        }
    }

    #[test]
    fn parse_strict_refuses_a_repeated_key_at_any_depth() {
        assert_eq!(
            parse_strict(r#"{"name":"a","password":"one","password":"two"}"#),
            Err(StrictParseError::DuplicateKey {
                key: "password".to_owned(),
                depth: 0
            })
        );
        assert_eq!(
            parse_strict(r#"{"x":[{"k":1,"k":1}]}"#),
            Err(StrictParseError::DuplicateKey {
                key: "k".to_owned(),
                depth: 2
            })
        );
        // Equal after unescaping is the same key.
        assert!(matches!(
            parse_strict(r#"{"a":1,"a":2}"#),
            Err(StrictParseError::DuplicateKey { .. })
        ));
        // The error text never carries a value.
        let e = parse_strict(r#"{"p":"SECRET-ONE","p":"SECRET-TWO"}"#).unwrap_err();
        assert!(!e.to_string().contains("SECRET"), "{e}");
        assert!(!format!("{e:?}").contains("SECRET"), "{e:?}");
    }

    #[test]
    fn parse_strict_reports_syntax_errors_and_trailing_text() {
        for text in ["", "{", r#"{"a":1} x"#, r#"{"a":1,}"#, "[1 2]"] {
            assert!(
                matches!(parse_strict(text), Err(StrictParseError::Syntax(_))),
                "{text}"
            );
        }
    }

    // ---- plan basis (ADR-003 §7.1) ----

    fn disk(uid: u64, id: &str, slot: u64, serial: &str) -> Value {
        json!({
            "uid": uid, "id": id, "slot": slot, "model": "WD40EFRX", "serial": serial,
            "size_bytes": 4_000_000_000_000_u64, "status": "in_pool", "health": "healthy",
            "last_test": null
        })
    }

    fn repair_basis() -> Basis {
        let mut dependents = Map::new();
        dependents.insert(
            "disks".into(),
            json!([disk(3, "disk1", 1, "S1"), disk(4, "disk2", 2, "S2")]),
        );
        dependents.insert("failed".into(), json!({ "uid": 4, "slot": 1 }));
        dependents.insert("volumes".into(), json!([{ "uid": 9, "name": "volume1" }]));
        dependents.insert("shares".into(), json!([]));
        Basis {
            target: json!({ "uid": 7, "name": "pool1", "raid": "raid5", "status": "degraded",
                            "size_bytes": 8_000_000_000_000_u64 }),
            dependents,
            semantics: json!({ "wiped": ["disk4"], "duration_secs": 120,
                               "outcomes": ["succeeded", "failed", "cancelled"],
                               "capacity_unchanged": true }),
        }
    }

    const REPAIR_KEYS: &[&str] = &[
        "target.name",
        "target.raid",
        "target.status",
        "target.size_bytes",
        "dependents.disks.id",
        "dependents.disks.slot",
        "dependents.disks.model",
        "dependents.disks.serial",
        "dependents.disks.size_bytes",
        "dependents.disks.status",
        "dependents.disks.health",
        "dependents.disks.last_test",
        "dependents.failed.slot",
        "dependents.volumes.name",
        "dependents.shares",
        "dependents.shares.name",
        "semantics.wiped",
        "semantics.duration_secs",
        "semantics.outcomes",
        "semantics.capacity_unchanged",
    ];

    #[test]
    fn basis_fingerprint_has_the_adr_002_shape() {
        let b = repair_basis();
        let sealed = seal_basis("storage.pool.repair", &b, REPAIR_KEYS).expect("seal");
        let mut deps = b.dependents.clone();
        deps.insert("semantics".into(), b.semantics.clone());
        let expected =
            fingerprint("storage.pool.repair", &b.target, &Value::Object(deps)).expect("fp");
        assert_eq!(sealed.fingerprint, expected);
        assert_eq!(sealed.fingerprint.len(), 64);
        // The capability id is bound.
        let other = seal_basis("storage.pool.delete", &b, REPAIR_KEYS).expect("seal");
        assert_ne!(other.fingerprint, sealed.fingerprint);
        assert_eq!(other.facts, sealed.facts);
    }

    #[test]
    fn basis_facts_are_ordered_and_hide_uids() {
        let facts = basis_facts(&repair_basis()).expect("facts");
        let flat: Vec<(&str, &str)> = facts.iter().map(|f| (f.k.as_str(), f.v.as_str())).collect();
        assert_eq!(
            flat,
            vec![
                ("target.name", "pool1"),
                ("target.raid", "raid5"),
                ("target.size_bytes", "8000000000000"),
                ("target.status", "degraded"),
                ("dependents.disks.health", "healthy"),
                ("dependents.disks.id", "disk1"),
                ("dependents.disks.model", "WD40EFRX"),
                ("dependents.disks.serial", "S1"),
                ("dependents.disks.size_bytes", "4000000000000"),
                ("dependents.disks.slot", "1"),
                ("dependents.disks.status", "in_pool"),
                ("dependents.disks.health", "healthy"),
                ("dependents.disks.id", "disk2"),
                ("dependents.disks.model", "WD40EFRX"),
                ("dependents.disks.serial", "S2"),
                ("dependents.disks.size_bytes", "4000000000000"),
                ("dependents.disks.slot", "2"),
                ("dependents.disks.status", "in_pool"),
                ("dependents.failed.slot", "1"),
                ("dependents.shares", FACT_NONE),
                ("dependents.volumes.name", "volume1"),
                ("semantics.capacity_unchanged", "true"),
                ("semantics.duration_secs", "120"),
                ("semantics.outcomes", "succeeded"),
                ("semantics.outcomes", "failed"),
                ("semantics.outcomes", "cancelled"),
                ("semantics.wiped", "disk4"),
            ]
        );
        assert!(flat.iter().all(|(k, _)| !k.ends_with(".uid")));
        // Pure: same basis, same facts.
        assert_eq!(basis_facts(&repair_basis()).expect("facts"), facts);
    }

    #[test]
    fn basis_facts_match_c1_for_objects_emptied_by_null_members() {
        let mut empty = repair_basis();
        empty.dependents.insert("last_test".into(), json!({}));
        let mut explicit_nulls = empty.clone();
        explicit_nulls.dependents.insert(
            "last_test".into(),
            json!({ "finished_at": null, "result": null }),
        );

        let mut keys = REPAIR_KEYS.to_vec();
        keys.push("dependents.last_test");
        let before = seal_basis("storage.pool.repair", &empty, &keys).expect("empty");
        let after =
            seal_basis("storage.pool.repair", &explicit_nulls, &keys).expect("explicit nulls");

        assert_eq!(before, after);
        assert!(
            before
                .facts
                .contains(&Fact::new("dependents.last_test", FACT_NONE))
        );
    }

    #[test]
    fn every_basis_leaf_changes_the_fingerprint() {
        let base = seal_basis("storage.pool.repair", &repair_basis(), REPAIR_KEYS)
            .expect("seal")
            .fingerprint;
        type Edit = Box<dyn Fn(&mut Basis)>;
        let edits: Vec<(&str, Edit)> = vec![
            ("target.uid", Box::new(|b| b.target["uid"] = json!(8))),
            (
                "target.name",
                Box::new(|b| b.target["name"] = json!("pool2")),
            ),
            (
                "disk serial",
                Box::new(|b| b.dependents.get_mut("disks").unwrap()[1]["serial"] = json!("X")),
            ),
            (
                "disk uid",
                Box::new(|b| b.dependents.get_mut("disks").unwrap()[0]["uid"] = json!(30)),
            ),
            (
                "disk order",
                Box::new(|b| {
                    if let Some(Value::Array(a)) = b.dependents.get_mut("disks") {
                        a.swap(0, 1)
                    }
                }),
            ),
            (
                "share added",
                Box::new(|b| {
                    b.dependents.insert(
                        "shares".into(),
                        json!([{ "uid": 11, "name": "media", "volume": "volume1" }]),
                    );
                }),
            ),
            (
                "volume recreated",
                Box::new(|b| b.dependents.get_mut("volumes").unwrap()[0]["uid"] = json!(12)),
            ),
            (
                "duration",
                Box::new(|b| b.semantics["duration_secs"] = json!(121)),
            ),
        ];
        for (what, edit) in edits {
            let mut b = repair_basis();
            edit(&mut b);
            let fp = basis_fingerprint("storage.pool.repair", &b).expect("fp");
            assert_ne!(fp, base, "{what}");
        }
        // Key order inside an object does not matter (c1).
        let mut b = repair_basis();
        let t = b.target.as_object().unwrap().clone();
        let mut rev = Map::new();
        for (k, v) in t.into_iter().rev() {
            rev.insert(k, v);
        }
        b.target = Value::Object(rev);
        assert_eq!(
            basis_fingerprint("storage.pool.repair", &b).expect("fp"),
            base
        );
    }

    #[test]
    fn basis_contract_violations() {
        let mut b = repair_basis();
        b.dependents.insert("semantics".into(), json!(1));
        assert_eq!(
            seal_basis("c.x", &b, REPAIR_KEYS),
            Err(BasisError::SemanticsInDependents)
        );
        // A key outside the closed list.
        let mut b = repair_basis();
        b.target["owner"] = json!("me");
        assert_eq!(
            seal_basis("c.x", &b, REPAIR_KEYS),
            Err(BasisError::UnknownFactKey("target.owner".into()))
        );
        // A uid that accompanies nothing.
        let mut b = repair_basis();
        b.dependents.insert("ghosts".into(), json!([{ "uid": 5 }]));
        assert_eq!(
            basis_facts(&b),
            Err(BasisError::BareUid("/dependents/ghosts/0".into()))
        );
        // c1 rules apply (non-integer).
        let mut b = repair_basis();
        b.semantics["ratio"] = json!(0.5);
        assert!(matches!(
            seal_basis("c.x", &b, REPAIR_KEYS),
            Err(BasisError::Canon(CanonError {
                kind: CanonErrorKind::NonInteger,
                ..
            }))
        ));
        // Key lists.
        for bad in [
            &[][..],
            &["target.name", "target.name"][..],
            &["other.name"][..],
            &["target..name"][..],
            &["target.Name"][..],
        ] {
            assert!(
                matches!(check_fact_keys(bad), Err(BasisError::InvalidKeyList(_))),
                "{bad:?}"
            );
        }
        assert_eq!(check_fact_keys(REPAIR_KEYS), Ok(()));
    }

    #[test]
    fn fact_serde_is_strict() {
        let f = Fact::new("target.name", "pool1");
        assert_eq!(
            serde_json::to_value(&f).unwrap(),
            json!({ "k": "target.name", "v": "pool1" })
        );
        assert!(serde_json::from_value::<Fact>(json!({ "k": "a", "v": "b", "x": 1 })).is_err());
    }
}
