//! Pure analysis of `audit.jsonl` against the state revision (ADR-001 §5.3).
//!
//! Revision 0 is `init` and has no audit line; every later revision `1..=R`
//! has exactly one line.

use std::collections::BTreeMap;

use serde_json::{Value, json};

/// Findings of one audit file.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AuditAnalysis {
    pub lines: usize,
    /// Inclusive ranges of revisions `1..=state_revision` without a line.
    pub missing: Vec<(u64, u64)>,
    /// `(line number, reason)` of lines that are not valid audit records.
    pub invalid: Vec<(usize, &'static str)>,
    pub duplicates: Vec<u64>,
    /// Revisions above the state revision.
    pub ahead: Vec<u64>,
    /// The last line is invalid or lacks its newline.
    pub truncated_tail: bool,
    pub last_revision: Option<u64>,
}

impl AuditAnalysis {
    pub fn is_clean(&self) -> bool {
        self.missing.is_empty()
            && self.invalid.is_empty()
            && self.duplicates.is_empty()
            && self.ahead.is_empty()
            && !self.truncated_tail
    }

    pub fn evidence(&self, state_revision: u64) -> Value {
        let ranges: Vec<Value> = self
            .missing
            .iter()
            .map(|(a, b)| json!({ "from": a, "to": b }))
            .collect();
        let invalid: Vec<Value> = self
            .invalid
            .iter()
            .map(|(line, reason)| json!({ "line": line, "reason": reason }))
            .collect();
        json!({
            "state_revision": state_revision,
            "audit_lines": self.lines,
            "last_audit_revision": self.last_revision,
            "missing_revisions": ranges,
            "invalid_lines": invalid,
            "duplicate_revisions": self.duplicates,
            "revisions_ahead_of_state": self.ahead,
            "truncated_tail": self.truncated_tail,
        })
    }
}

fn parse_line(raw: &[u8]) -> Result<Option<u64>, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "not valid UTF-8")?;
    if text.trim().is_empty() {
        return Err("blank line");
    }
    let value: Value = serde_json::from_str(text).map_err(|_| "not valid JSON (truncated?)")?;
    let Value::Object(obj) = value else {
        return Err("not a JSON object");
    };
    // v2 lines that carry no state revision of their own (ADR-002 §6.1):
    // the chain start, refusals and reanchors. They are checked by
    // `audit.chain`, not by revision accounting.
    if matches!(
        obj.get("kind").and_then(Value::as_str),
        Some("chain_start" | "refusal" | "reanchor")
    ) {
        return Ok(None);
    }
    obj.get("revision")
        .and_then(Value::as_u64)
        .map(Some)
        .ok_or("missing numeric `revision`")
}

/// Compares the audit bytes with the state revision.
pub fn analyze(data: &[u8], state_revision: u64) -> AuditAnalysis {
    let mut out = AuditAnalysis::default();
    let terminated = data.is_empty() || data.ends_with(b"\n");
    let body = data.strip_suffix(b"\n").unwrap_or(data);
    let mut seen: BTreeMap<u64, usize> = BTreeMap::new();
    if !data.is_empty() {
        let lines: Vec<&[u8]> = body.split(|b| *b == b'\n').collect();
        out.lines = lines.len();
        let last = lines.len();
        for (i, raw) in lines.into_iter().enumerate() {
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            match parse_line(raw) {
                Ok(Some(rev)) => *seen.entry(rev).or_default() += 1,
                Ok(None) => {}
                Err(reason) => {
                    out.invalid.push((i + 1, reason));
                    if i + 1 == last {
                        out.truncated_tail = true;
                    }
                }
            }
        }
        if !terminated {
            out.truncated_tail = true;
        }
    }
    out.last_revision = seen.keys().next_back().copied();
    out.duplicates = seen
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(r, _)| *r)
        .collect();
    out.ahead = seen
        .keys()
        .copied()
        .filter(|r| *r > state_revision)
        .collect();
    let mut start: Option<u64> = None;
    for rev in 1..=state_revision {
        if seen.contains_key(&rev) {
            if let Some(from) = start.take() {
                out.missing.push((from, rev - 1));
            }
        } else if start.is_none() {
            start = Some(rev);
        }
    }
    if let Some(from) = start {
        out.missing.push((from, state_revision));
    }
    out
}
