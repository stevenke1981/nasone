//! Audit hash chain: line format, sealing, tail classification and repair
//! (ADR-002 §6.1–6.2, K13, K14).
//!
//! Everything here is a pure function over bytes; the backend owns all file
//! I/O and the lock.
//!
//! **Line format.** `audit.jsonl` is UTF-8 with LF line ends. Every chained
//! line is canonical JSON (`c1`) carrying the ADR-001 §5.3 fields plus
//! `seq` (physical line number of the chain, from 1), `kind` (see
//! [`LineKind`]) and `prev`, the lowercase hex SHA-256 of the previous
//! line's bytes **without** its LF. The first line (`chain_start`) instead
//! has `prev = SHA-256(legacy bytes [0, L))` and records `legacy_bytes = L`.
//!
//! **Anchor.** The state stores the anchor (`audit_head`, owned and
//! persisted by the backend; this module takes it as the plain [`Anchor`]):
//! `seq` and `hash` of the newest committed line, and `unconfirmed`, the
//! exact raw bytes of committed lines that may not have reached the disk
//! yet (an optional separating LF, then each line with its LF), which
//! belong at byte `offset` of `audit.jsonl`.
//!
//! **Tail.** [`classify_tail`] compares the file with the head:
//! `valid` (block fully present, followed only by correctly chained,
//! LF-terminated `refusal` lines), `pending` (the file holds a strict prefix
//! of the block, or the last refusal after the block is torn) or `broken`.
//! It never changes anything. [`commit_append`], [`refusal_append`] and
//! [`repair_bytes`] compute the exact bytes a writer appends.

use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::canon::{self, CanonError};
use crate::error::{NasError, reason};

/// Kind of a chained audit line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineKind {
    /// First line of the chain (written by `nas init` / `nas migrate`).
    ChainStart,
    /// A committed state change.
    Commit,
    /// A ledger approval (`nas approve`).
    Approval,
    /// A key rotation (`nas key rotate`).
    Rekey,
    /// A refused high-risk request (ADR-002 §6.4); not anchored in state.
    Refusal,
    /// A new anchor after a break (`nas audit reanchor`).
    Reanchor,
}

impl LineKind {
    /// Stable snake_case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            LineKind::ChainStart => "chain_start",
            LineKind::Commit => "commit",
            LineKind::Approval => "approval",
            LineKind::Rekey => "rekey",
            LineKind::Refusal => "refusal",
            LineKind::Reanchor => "reanchor",
        }
    }
}

/// The audit anchor (`audit_head` in the state) as plain values. The
/// backend owns the persisted struct and converts to and from this one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Anchor {
    /// `seq` of the newest committed line.
    pub seq: u64,
    /// [`line_hash`] of the newest committed line (lowercase hex).
    pub hash: String,
    /// Byte offset in `audit.jsonl` where `unconfirmed` belongs.
    pub offset: u64,
    /// Raw bytes of committed lines not yet confirmed on disk: an optional
    /// separating LF (the previous line was left without one: a torn refusal
    /// or a legacy last line), then each line followed by LF. Always valid
    /// UTF-8; empty or ending with LF.
    pub unconfirmed: Vec<u8>,
}

/// The unconfirmed block split into its units.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Block {
    lead_lf: bool,
    lines: Vec<String>,
}

impl Block {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.lead_lf {
            out.push(b'\n');
        }
        for l in &self.lines {
            out.extend_from_slice(l.as_bytes());
            out.push(b'\n');
        }
        out
    }

    fn parse(bytes: &[u8]) -> Option<Block> {
        let text = std::str::from_utf8(bytes).ok()?;
        let (lead_lf, body) = match text.strip_prefix('\n') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        if body.is_empty() {
            return (!lead_lf).then(Block::default);
        }
        let body = body.strip_suffix('\n')?;
        let lines: Vec<String> = body.split('\n').map(str::to_owned).collect();
        if lines.iter().any(String::is_empty) {
            return None;
        }
        Some(Block { lead_lf, lines })
    }
}

/// Lowercase hex SHA-256 of one line's bytes without LF.
pub fn line_hash(line: &[u8]) -> String {
    canon::sha256_hex(line)
}

/// Seals `record` into one canonical line: sets `seq`, `kind` and `prev`
/// (overwriting any such keys) and canonicalizes. The result never contains
/// a raw LF.
pub fn seal_line(
    kind: LineKind,
    seq: u64,
    prev: &str,
    mut record: Map<String, Value>,
) -> Result<String, CanonError> {
    record.insert("seq".to_owned(), Value::from(seq));
    record.insert("kind".to_owned(), Value::from(kind.as_str()));
    record.insert("prev".to_owned(), Value::from(prev));
    canon::to_canonical_string(&Value::Object(record))
}

// ---------------------------------------------------------------------------
// Tail classification
// ---------------------------------------------------------------------------

/// Tail state of the chain (ADR-002 §6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TailStatus {
    /// Everything committed is on disk.
    Valid,
    /// Committed bytes are missing at the end, or the last refusal is torn.
    Pending,
    /// Anything else.
    Broken,
}

/// Why the tail is broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakReason {
    /// The file is shorter than the anchored offset.
    Truncated,
    /// The anchor itself is inconsistent (unparseable line, wrong
    /// `seq`/`hash`, unchained block).
    BadAnchor,
    /// The line before the block does not hash to the block's `prev`.
    PredecessorMismatch,
    /// Bytes at the block position differ from the committed bytes.
    Diverged,
    /// A line after the block is not a correctly chained `refusal`.
    BadRefusal,
}

impl BreakReason {
    /// Stable snake_case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            BreakReason::Truncated => "truncated",
            BreakReason::BadAnchor => "bad_anchor",
            BreakReason::PredecessorMismatch => "predecessor_mismatch",
            BreakReason::Diverged => "diverged",
            BreakReason::BadRefusal => "bad_refusal",
        }
    }
}

/// Where and why the chain tail is broken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Break {
    /// Reason.
    pub reason: BreakReason,
    /// Byte offset of the first problem.
    pub offset: u64,
    /// `seq` of the offending line, when known.
    pub seq: Option<u64>,
}

impl Break {
    /// `E_PRECONDITION` / `audit_chain_broken` with the break in `details`.
    pub fn to_error(&self) -> NasError {
        let mut e = NasError::precondition(format!(
            "the audit chain is broken ({}) at byte {}",
            self.reason.as_str(),
            self.offset
        ))
        .with_reason(reason::AUDIT_CHAIN_BROKEN)
        .with_detail("break", self.reason.as_str())
        .with_detail("offset", self.offset)
        .with_hint("see `nas audit verify`; recover with `nas audit reanchor`");
        if let Some(seq) = self.seq {
            e = e.with_detail("seq", seq);
        }
        e
    }
}

/// Result of [`classify_tail`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tail {
    /// Valid, pending or broken.
    pub status: TailStatus,
    /// Bytes of the unconfirmed block still missing (empty unless pending
    /// with missing bytes). This is all `nas audit repair` appends.
    pub missing: Vec<u8>,
    /// How many bytes of the unconfirmed block are on disk.
    pub present: u64,
    /// Whether the file ends with a torn (unterminated) refusal line.
    pub torn: bool,
    /// `seq` of the next line once the tail is completed.
    pub next_seq: u64,
    /// `prev` of the next line once the tail is completed.
    pub prev: String,
    /// The break, when broken.
    pub broken: Option<Break>,
}

impl Tail {
    fn broken(reason: BreakReason, offset: usize, seq: Option<u64>) -> Self {
        Self {
            status: TailStatus::Broken,
            missing: Vec::new(),
            present: 0,
            torn: false,
            next_seq: 0,
            prev: String::new(),
            broken: Some(Break {
                reason,
                offset: offset as u64,
                seq,
            }),
        }
    }
}

struct LineInfo {
    kind: String,
    seq: u64,
    prev: String,
    legacy_bytes: Option<u64>,
}

fn line_info(line: &[u8]) -> Option<LineInfo> {
    let v: Value = serde_json::from_slice(line).ok()?;
    let obj = v.as_object()?;
    Some(LineInfo {
        kind: obj.get("kind")?.as_str()?.to_owned(),
        seq: obj.get("seq")?.as_u64()?,
        prev: obj.get("prev")?.as_str()?.to_owned(),
        legacy_bytes: obj.get("legacy_bytes").and_then(Value::as_u64),
    })
}

/// A line written by this module: parses as an object and re-canonicalizes
/// to exactly the same bytes.
fn is_canonical_line(line: &[u8]) -> bool {
    serde_json::from_slice::<Value>(line)
        .ok()
        .and_then(|v| canon::to_canonical_bytes(&v).ok())
        .is_some_and(|c| c == line)
}

/// The last LF-terminated line of `region` (which must end with LF).
fn last_line(region: &[u8]) -> Option<&[u8]> {
    let body = region.strip_suffix(b"\n")?;
    Some(match body.iter().rposition(|b| *b == b'\n') {
        Some(i) => &body[i + 1..],
        None => body,
    })
}

/// Checks the anchor in isolation and the line before the block.
fn check_anchor(file: &[u8], head: &Anchor, u: &Block, off: usize) -> Result<(), Tail> {
    let bad = |reason, seq| Err(Tail::broken(reason, off, seq));
    let Some(last) = u.lines.last() else {
        // No unconfirmed lines: the anchor line must end exactly at `off`.
        if u.lead_lf {
            return bad(BreakReason::BadAnchor, None);
        }
        return match last_line(&file[..off]) {
            Some(l) if line_hash(l) == head.hash => Ok(()),
            _ => bad(BreakReason::PredecessorMismatch, Some(head.seq)),
        };
    };
    // The block must be internally chained and end at the head.
    let mut infos = Vec::with_capacity(u.lines.len());
    for l in &u.lines {
        match line_info(l.as_bytes()) {
            Some(i) if is_canonical_line(l.as_bytes()) => infos.push(i),
            _ => return bad(BreakReason::BadAnchor, None),
        }
    }
    for (i, pair) in u.lines.windows(2).enumerate() {
        let next = &infos[i + 1];
        if next.prev != line_hash(pair[0].as_bytes()) || next.seq != infos[i].seq + 1 {
            return bad(BreakReason::BadAnchor, Some(next.seq));
        }
    }
    let (first, newest) = (&infos[0], &infos[infos.len() - 1]);
    if newest.seq != head.seq || line_hash(last.as_bytes()) != head.hash {
        return bad(BreakReason::BadAnchor, Some(head.seq));
    }
    // The line before the block.
    let pred_ok = if first.kind == LineKind::ChainStart.as_str() {
        let legacy = first.legacy_bytes.unwrap_or(0);
        legacy == off as u64 && canon::sha256_hex(&file[..off]) == first.prev
    } else if u.lead_lf {
        let region = &file[..off];
        let start = region
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0, |i| i + 1);
        let torn = &region[start..];
        !torn.is_empty() && line_hash(torn) == first.prev
    } else {
        last_line(&file[..off]).is_some_and(|l| line_hash(l) == first.prev)
    };
    if pred_ok {
        Ok(())
    } else {
        bad(BreakReason::PredecessorMismatch, Some(first.seq))
    }
}

/// Read-only classification of the chain tail of `file` against `head`
/// (ADR-002 §4.4 step 0, §6.2). Never writes.
pub fn classify_tail(file: &[u8], head: &Anchor) -> Tail {
    let Ok(off) = usize::try_from(head.offset) else {
        return Tail::broken(BreakReason::Truncated, file.len(), None);
    };
    if file.len() < off {
        return Tail::broken(BreakReason::Truncated, file.len(), None);
    }
    let Some(parsed) = Block::parse(&head.unconfirmed) else {
        return Tail::broken(BreakReason::BadAnchor, off, None);
    };
    if let Err(t) = check_anchor(file, head, &parsed, off) {
        return t;
    }
    let block = &head.unconfirmed;
    let rest = &file[off..];
    let m = rest
        .iter()
        .zip(block.iter())
        .take_while(|(a, b)| a == b)
        .count();
    if m < block.len() {
        if m == rest.len() {
            return Tail {
                status: TailStatus::Pending,
                missing: block[m..].to_vec(),
                present: m as u64,
                torn: false,
                next_seq: head.seq + 1,
                prev: head.hash.clone(),
                broken: None,
            };
        }
        return Tail::broken(BreakReason::Diverged, off + m, None);
    }
    // Block complete: only chained, LF-terminated refusals may follow, the
    // last of which may be torn.
    let mut last_seq = head.seq;
    let mut last_hash = head.hash.clone();
    let mut pos = off + block.len();
    while pos < file.len() {
        let after = &file[pos..];
        let Some(nl) = after.iter().position(|b| *b == b'\n') else {
            // Torn refusal: it takes one seq and its bytes feed `prev`.
            return Tail {
                status: TailStatus::Pending,
                missing: Vec::new(),
                present: block.len() as u64,
                torn: true,
                next_seq: last_seq + 2,
                prev: line_hash(after),
                broken: None,
            };
        };
        let line = &after[..nl];
        let ok = is_canonical_line(line)
            && line_info(line).is_some_and(|i| {
                i.kind == LineKind::Refusal.as_str() && i.seq == last_seq + 1 && i.prev == last_hash
            });
        if !ok {
            return Tail::broken(BreakReason::BadRefusal, pos, Some(last_seq + 1));
        }
        last_seq += 1;
        last_hash = line_hash(line);
        pos += nl + 1;
    }
    Tail {
        status: TailStatus::Valid,
        missing: Vec::new(),
        present: block.len() as u64,
        torn: false,
        next_seq: last_seq + 1,
        prev: last_hash,
        broken: None,
    }
}

// ---------------------------------------------------------------------------
// Writers' plans
// ---------------------------------------------------------------------------

/// Why an append cannot be planned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditError {
    /// The tail is broken.
    Broken(Break),
    /// The record does not canonicalize.
    Canon(CanonError),
}

impl AuditError {
    /// `E_PRECONDITION` / `audit_chain_broken`, or `E_INTERNAL` for a record
    /// that does not canonicalize.
    pub fn to_error(&self) -> NasError {
        match self {
            AuditError::Broken(b) => b.to_error(),
            AuditError::Canon(e) => NasError::internal(format!("audit record: {e}")),
        }
    }
}

impl fmt::Display for AuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuditError::Broken(b) => write!(f, "audit chain broken ({})", b.reason.as_str()),
            AuditError::Canon(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AuditError {}

/// What a committing writer does (ADR-002 §6.2 (a)): put `head` into the
/// new state, replace the state file (commit point), then append `append`
/// in one write and flush.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitAppend {
    /// The new sealed line.
    pub line: String,
    /// The new anchor for the state being committed.
    pub head: Anchor,
    /// Bytes to append after the commit point: missing committed bytes, a
    /// separating LF after a torn refusal, the new line and its LF.
    pub append: Vec<u8>,
}

/// Plans a committed line (`commit`, `approval`, `rekey`, `reanchor` is
/// separate) on top of the completed tail. Fails only on a broken tail.
pub fn commit_append(
    file: &[u8],
    head: &Anchor,
    kind: LineKind,
    record: Map<String, Value>,
) -> Result<CommitAppend, AuditError> {
    let tail = classify_tail(file, head);
    if let Some(b) = tail.broken {
        return Err(AuditError::Broken(b));
    }
    let line = seal_line(kind, tail.next_seq, &tail.prev, record).map_err(AuditError::Canon)?;
    let mut append = tail.missing.clone();
    let (offset, block) = if !tail.missing.is_empty() {
        // Keep the units not fully on disk, then the new line.
        let old = Block::parse(&head.unconfirmed).unwrap_or_default();
        let mut present = tail.present;
        let mut offset = head.offset;
        let mut lead_lf = old.lead_lf;
        if lead_lf && present >= 1 {
            lead_lf = false;
            present -= 1;
            offset += 1;
        }
        let mut lines = Vec::with_capacity(old.lines.len() + 1);
        for l in &old.lines {
            let unit = l.len() as u64 + 1;
            if lines.is_empty() && !lead_lf && present >= unit {
                present -= unit;
                offset += unit;
            } else {
                lines.push(l.clone());
            }
        }
        lines.push(line.clone());
        (offset, Block { lead_lf, lines })
    } else {
        if tail.torn {
            append.push(b'\n');
        }
        (
            file.len() as u64,
            Block {
                lead_lf: tail.torn,
                lines: vec![line.clone()],
            },
        )
    };
    append.extend_from_slice(line.as_bytes());
    append.push(b'\n');
    let head = Anchor {
        seq: tail.next_seq,
        hash: line_hash(line.as_bytes()),
        offset,
        unconfirmed: block.bytes(),
    };
    Ok(CommitAppend { line, head, append })
}

/// Why a refusal line is not written (ADR-002 §6.4). The refusal keeps its
/// original code and gets `W_REFUSAL_NOT_RECORDED` with this reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusalBlocked {
    /// Tail pending: `audit_tail_pending`.
    TailPending,
    /// Tail broken: `audit_chain_broken`.
    ChainBroken(Break),
    /// The record does not canonicalize.
    Canon(CanonError),
}

impl RefusalBlocked {
    /// The warning reason string.
    pub fn reason(&self) -> &'static str {
        match self {
            RefusalBlocked::TailPending => reason::AUDIT_TAIL_PENDING,
            RefusalBlocked::ChainBroken(_) => reason::AUDIT_CHAIN_BROKEN,
            RefusalBlocked::Canon(_) => "audit_record_invalid",
        }
    }
}

/// Plans a refusal line: only on a `valid` tail, never repairing anything.
/// Returns the line and the bytes to append (line + LF). The state and
/// `audit_head` are not changed.
pub fn refusal_append(
    file: &[u8],
    head: &Anchor,
    record: Map<String, Value>,
) -> Result<(String, Vec<u8>), RefusalBlocked> {
    let tail = classify_tail(file, head);
    match tail.status {
        TailStatus::Valid => {}
        TailStatus::Pending => return Err(RefusalBlocked::TailPending),
        TailStatus::Broken => {
            return Err(RefusalBlocked::ChainBroken(tail.broken.unwrap_or(Break {
                reason: BreakReason::BadAnchor,
                offset: 0,
                seq: None,
            })));
        }
    }
    let line = seal_line(LineKind::Refusal, tail.next_seq, &tail.prev, record)
        .map_err(RefusalBlocked::Canon)?;
    let mut append = line.clone().into_bytes();
    append.push(b'\n');
    Ok((line, append))
}

/// Bytes `nas audit repair` appends (ADR-002 §6.2 (b)): nothing when valid,
/// exactly the missing committed bytes when pending (nothing for a torn
/// refusal alone: repair never adds an LF), an error when broken.
pub fn repair_bytes(file: &[u8], head: &Anchor) -> Result<Vec<u8>, Break> {
    let tail = classify_tail(file, head);
    match tail.broken {
        Some(b) => Err(b),
        None => Ok(tail.missing),
    }
}

/// The first line of a chain and its anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    /// The sealed `chain_start` line.
    pub line: String,
    /// The initial anchor.
    pub head: Anchor,
    /// Bytes to append after the legacy bytes (an LF if the legacy last line
    /// lacks one, the line, its LF).
    pub append: Vec<u8>,
}

/// Seals the `chain_start` line over the existing `legacy` bytes (empty for
/// `nas init`): `seq = 1`, `prev = SHA-256(legacy)`, `legacy_bytes = L`.
pub fn genesis(legacy: &[u8], mut record: Map<String, Value>) -> Result<Genesis, CanonError> {
    let len = legacy.len() as u64;
    record.insert("legacy_bytes".to_owned(), Value::from(len));
    let line = seal_line(LineKind::ChainStart, 1, &canon::sha256_hex(legacy), record)?;
    let lead_lf = legacy.last().is_some_and(|b| *b != b'\n');
    let append = Block {
        lead_lf,
        lines: vec![line.clone()],
    }
    .bytes();
    Ok(Genesis {
        head: Anchor {
            seq: 1,
            hash: line_hash(line.as_bytes()),
            offset: len,
            unconfirmed: append.clone(),
        },
        line,
        append,
    })
}

// ---------------------------------------------------------------------------
// Full-chain verification (ADR-002 §6.3)
// ---------------------------------------------------------------------------

/// Most findings a [`VerifyReport`] lists; the rest are only counted.
pub const MAX_FINDINGS: usize = 200;

/// Overall verdict of [`verify_chain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// Every committed line is present and chained; the tail is `valid`.
    Complete,
    /// The chain is intact but committed bytes are still to be completed
    /// (`pending_tail`). Never reported as complete.
    PendingTail,
    /// A break was found (see `first_break`).
    Broken,
}

/// Severity of a [`Finding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Noteworthy but not a break.
    Warn,
    /// A break in the chain.
    Error,
}

/// What a [`Finding`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingCode {
    /// No `chain_start` line where the chain must begin.
    MissingChainStart,
    /// A second `chain_start` line inside the chain.
    DuplicateChainStart,
    /// `chain_start.legacy_bytes` does not match the line's position.
    LegacyBytesMismatch,
    /// The bytes before the chain no longer hash to `chain_start.prev`.
    LegacyHashMismatch,
    /// A line is not a canonical chained audit line (and no later line
    /// chains to it as a torn refusal).
    InvalidLine,
    /// `seq` does not follow the previous line.
    SeqDiscontinuity,
    /// `prev` is not the hash of the previous line.
    PrevMismatch,
    /// The line holding the anchored `seq` differs from the anchor's hash, or
    /// is absent although the tail is valid.
    AnchorMismatch,
    /// A line after the anchor is not a `refusal`.
    UnanchoredLine,
    /// A refusal that was cut short and later terminated with an LF by the
    /// next commit (ADR-002 §6.2 (a)). It took a `seq`; its bytes are chained.
    TornUnanchoredLine,
    /// A `reanchor` line: breaks before it were acknowledged by a person.
    Reanchor,
    /// [`classify_tail`] reports the tail as broken.
    TailBroken,
    /// Committed bytes are missing at the end (`pending_tail`).
    PendingTail,
}

impl FindingCode {
    /// Stable snake_case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            FindingCode::MissingChainStart => "missing_chain_start",
            FindingCode::DuplicateChainStart => "duplicate_chain_start",
            FindingCode::LegacyBytesMismatch => "legacy_bytes_mismatch",
            FindingCode::LegacyHashMismatch => "legacy_hash_mismatch",
            FindingCode::InvalidLine => "invalid_line",
            FindingCode::SeqDiscontinuity => "seq_discontinuity",
            FindingCode::PrevMismatch => "prev_mismatch",
            FindingCode::AnchorMismatch => "anchor_mismatch",
            FindingCode::UnanchoredLine => "unanchored_line",
            FindingCode::TornUnanchoredLine => "torn_unanchored_line",
            FindingCode::Reanchor => "reanchor",
            FindingCode::TailBroken => "tail_broken",
            FindingCode::PendingTail => "pending_tail",
        }
    }
}

/// One observation of [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Finding {
    /// Warn or error.
    pub severity: Severity,
    /// What was found.
    pub code: FindingCode,
    /// Physical line number in `audit.jsonl` (1-based, legacy lines
    /// included), when the finding is about a line.
    pub line: Option<u64>,
    /// `seq` of the line, or the `seq` it should have, when known.
    pub seq: Option<u64>,
    /// Byte offset of the problem.
    pub offset: u64,
    /// Human-readable explanation.
    pub message: String,
    /// An error before a later `reanchor` line: the break was acknowledged
    /// by a person and no longer makes the chain broken.
    pub acknowledged: bool,
}

/// The bytes before the chain (`chain_start.legacy_bytes`): only their hash
/// is checked, they are not endorsed ("before the chain start, unverified").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LegacyInfo {
    /// Length `L` recorded by `chain_start`.
    pub bytes: u64,
    /// Lines before the chain start.
    pub lines: u64,
    /// Whether `SHA-256(file[0..L])` equals `chain_start.prev`.
    pub hash_ok: bool,
    /// The state revision recorded by `chain_start` (the v1 revision at
    /// migration; the legacy lines cover revisions up to it).
    pub revision: Option<u64>,
    /// Always "before the chain start; not verified".
    pub note: String,
}

/// Result of [`verify_chain`] and the `data` of `audit.verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct VerifyReport {
    /// Verdict. `complete` only when nothing is pending and nothing broken.
    pub status: VerifyStatus,
    /// `status == complete`.
    pub complete: bool,
    /// What [`classify_tail`] says about the same bytes.
    pub tail: TailStatus,
    /// Physical lines in the file (an unterminated last line counts).
    pub physical_lines: u64,
    /// Lines that belong to the chain.
    pub chained_lines: u64,
    /// `seq` of the last chained line found on disk.
    pub last_seq: Option<u64>,
    /// `seq` of the anchor (newest committed line).
    pub anchor_seq: u64,
    /// Bytes before the chain, when a `chain_start` was found.
    pub legacy: Option<LegacyInfo>,
    /// First unacknowledged error, by position in the file.
    pub first_break: Option<Finding>,
    /// Findings by position, at most [`MAX_FINDINGS`].
    pub findings: Vec<Finding>,
    /// Number of findings before the cut.
    pub findings_total: u64,
    /// Next step, when there is one.
    pub hint: Option<String>,
    /// What this check cannot detect (ADR-002 §6.3).
    pub not_detectable: Vec<String>,
}

impl VerifyReport {
    /// `E_PRECONDITION` / `audit_chain_broken` with the first break's `seq`
    /// and reason in `details`, when the chain is broken.
    pub fn break_error(&self) -> Option<NasError> {
        let b = self.first_break.as_ref()?;
        let mut e = NasError::precondition(format!(
            "the audit chain is broken ({}) at line {}",
            b.code.as_str(),
            b.line.map_or_else(|| "?".to_owned(), |l| l.to_string())
        ))
        .with_reason(reason::AUDIT_CHAIN_BROKEN)
        .with_detail("break", b.code.as_str())
        .with_detail("offset", b.offset)
        .with_hint("see `nas audit verify`; recover with `nas audit reanchor`");
        if let Some(seq) = b.seq {
            e = e.with_detail("seq", seq);
        }
        if let Some(line) = b.line {
            e = e.with_detail("line", line);
        }
        Some(e)
    }
}

fn not_detectable() -> Vec<String> {
    [
        "someone who can rewrite state.json and recompute the whole hash chain",
        "refusal lines cut off after the anchor",
        "state and audit restored together to the same older snapshot",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

struct Loose {
    kind: String,
    seq: u64,
    prev: String,
    legacy_bytes: Option<u64>,
    revision: Option<u64>,
}

/// A line that claims to be chained: an object with `kind`, `seq`, `prev`.
fn loose_info(line: &[u8]) -> Option<Loose> {
    let v: Value = serde_json::from_slice(line).ok()?;
    let obj = v.as_object()?;
    Some(Loose {
        kind: obj.get("kind")?.as_str()?.to_owned(),
        seq: obj.get("seq")?.as_u64()?,
        prev: obj.get("prev")?.as_str()?.to_owned(),
        legacy_bytes: obj.get("legacy_bytes").and_then(Value::as_u64),
        revision: obj.get("revision").and_then(Value::as_u64),
    })
}

fn known_kind(kind: &str) -> bool {
    [
        LineKind::ChainStart,
        LineKind::Commit,
        LineKind::Approval,
        LineKind::Rekey,
        LineKind::Refusal,
        LineKind::Reanchor,
    ]
    .iter()
    .any(|k| k.as_str() == kind)
}

/// 1-based physical line number containing byte `offset`.
fn line_of(file: &[u8], offset: u64) -> u64 {
    let end = usize::try_from(offset)
        .unwrap_or(usize::MAX)
        .min(file.len());
    file[..end].iter().filter(|b| **b == b'\n').count() as u64 + 1
}

struct Walk<'a> {
    file: &'a [u8],
    head: &'a Anchor,
    findings: Vec<Finding>,
    started: bool,
    last: Option<(u64, String)>,
    /// An unparseable line that may be a torn refusal: (line, offset, hash).
    torn: Option<(u64, usize, String)>,
    anchor_matched: bool,
    legacy: Option<LegacyInfo>,
    legacy_lines: u64,
    chained: u64,
}

impl Walk<'_> {
    fn push(
        &mut self,
        severity: Severity,
        code: FindingCode,
        line: Option<u64>,
        seq: Option<u64>,
        offset: usize,
        message: impl Into<String>,
    ) {
        self.findings.push(Finding {
            severity,
            code,
            line,
            seq,
            offset: offset as u64,
            message: message.into(),
            acknowledged: false,
        });
    }

    fn error(
        &mut self,
        code: FindingCode,
        line: u64,
        seq: Option<u64>,
        offset: usize,
        message: impl Into<String>,
    ) {
        self.push(Severity::Error, code, Some(line), seq, offset, message);
    }

    fn start(&mut self, no: u64, off: usize, line: &[u8], i: &Loose) {
        self.started = true;
        if !is_canonical_line(line) || !known_kind(&i.kind) {
            self.error(
                FindingCode::InvalidLine,
                no,
                Some(i.seq),
                off,
                "not a canonical audit line",
            );
        }
        if i.kind != LineKind::ChainStart.as_str() {
            self.error(
                FindingCode::MissingChainStart,
                no,
                Some(i.seq),
                off,
                format!(
                    "the chain starts with a `{}` line, not `chain_start`",
                    i.kind
                ),
            );
        } else {
            if i.seq != 1 {
                self.error(
                    FindingCode::SeqDiscontinuity,
                    no,
                    Some(i.seq),
                    off,
                    format!("`chain_start` has seq {}, expected 1", i.seq),
                );
            }
            self.check_legacy(no, off, i);
        }
        self.accept(no, off, line, i);
    }

    fn check_legacy(&mut self, no: u64, off: usize, i: &Loose) {
        let file = self.file;
        let Some(l) = i.legacy_bytes else {
            self.error(
                FindingCode::LegacyBytesMismatch,
                no,
                Some(i.seq),
                off,
                "`chain_start` has no legacy_bytes",
            );
            return;
        };
        let at = usize::try_from(l).unwrap_or(usize::MAX);
        let placed = at == off
            || (at + 1 == off
                && at > 0
                && file.get(at) == Some(&b'\n')
                && file.get(at - 1) != Some(&b'\n'));
        if !placed {
            self.error(
                FindingCode::LegacyBytesMismatch,
                no,
                Some(i.seq),
                off,
                format!("legacy_bytes {l} does not end where the chain starts (byte {off})"),
            );
        }
        let hash_ok = at <= file.len() && canon::sha256_hex(&file[..at]) == i.prev;
        if !hash_ok {
            self.error(
                FindingCode::LegacyHashMismatch,
                no,
                Some(i.seq),
                off,
                "the bytes before the chain no longer match the hash recorded at the chain start",
            );
        }
        self.legacy = Some(LegacyInfo {
            bytes: l,
            lines: self.legacy_lines,
            hash_ok,
            revision: i.revision,
            note: "before the chain start; not verified".to_owned(),
        });
    }

    /// Bookkeeping for every line that joins the chain.
    fn accept(&mut self, no: u64, off: usize, line: &[u8], i: &Loose) {
        self.chained += 1;
        let hash = line_hash(line);
        if i.seq == self.head.seq && !self.anchor_matched {
            self.anchor_matched = true;
            if hash != self.head.hash {
                self.error(
                    FindingCode::AnchorMismatch,
                    no,
                    Some(i.seq),
                    off,
                    "the line holding the anchored seq does not hash to the anchor",
                );
            }
        } else if i.seq > self.head.seq && i.kind != LineKind::Refusal.as_str() {
            self.error(
                FindingCode::UnanchoredLine,
                no,
                Some(i.seq),
                off,
                format!(
                    "a `{}` line after the anchor; only refusals may follow it",
                    i.kind
                ),
            );
        }
        self.last = Some((i.seq, hash));
    }

    fn line(&mut self, no: u64, off: usize, line: &[u8]) {
        let info = loose_info(line);
        if !self.started {
            match info {
                None => self.legacy_lines += 1,
                Some(i) => self.start(no, off, line, &i),
            }
            return;
        }
        let Some(i) = info else {
            self.flush_torn_as_invalid();
            self.torn = Some((no, off, line_hash(line)));
            return;
        };
        if !is_canonical_line(line) || !known_kind(&i.kind) {
            self.error(
                FindingCode::InvalidLine,
                no,
                Some(i.seq),
                off,
                "not a canonical audit line",
            );
        }
        let (last_seq, last_hash) = self.last.clone().unwrap_or_default();
        let mut explained = false;
        if let Some((tno, toff, thash)) = self.torn.take() {
            if i.prev == thash && i.seq == last_seq + 2 {
                self.push(
                    Severity::Warn,
                    FindingCode::TornUnanchoredLine,
                    Some(tno),
                    Some(last_seq + 1),
                    toff,
                    "a cut-off refusal line was terminated by the next commit; its bytes are chained",
                );
                explained = true;
            } else {
                self.error(
                    FindingCode::InvalidLine,
                    tno,
                    None,
                    toff,
                    "not an audit line, and no following line chains to it",
                );
            }
        }
        if i.kind == LineKind::ChainStart.as_str() {
            self.error(
                FindingCode::DuplicateChainStart,
                no,
                Some(i.seq),
                off,
                "`chain_start` can only be the first chained line",
            );
        }
        if i.kind == LineKind::Reanchor.as_str() {
            // A person re-anchored here: earlier breaks are acknowledged and
            // the chain continues from this line.
            for f in &mut self.findings {
                if f.severity == Severity::Error {
                    f.acknowledged = true;
                }
            }
            self.push(
                Severity::Warn,
                FindingCode::Reanchor,
                Some(no),
                Some(i.seq),
                off,
                "chain re-anchored; breaks before this line were acknowledged",
            );
        } else if !explained {
            if i.seq != last_seq + 1 {
                self.error(
                    FindingCode::SeqDiscontinuity,
                    no,
                    Some(i.seq),
                    off,
                    format!("seq {} follows seq {last_seq}", i.seq),
                );
            }
            if i.prev != last_hash {
                self.error(
                    FindingCode::PrevMismatch,
                    no,
                    Some(i.seq),
                    off,
                    "prev is not the hash of the previous line",
                );
            }
        }
        self.accept(no, off, line, &i);
    }

    fn flush_torn_as_invalid(&mut self) {
        if let Some((tno, toff, _)) = self.torn.take() {
            self.error(
                FindingCode::InvalidLine,
                tno,
                None,
                toff,
                "not an audit line, and no following line chains to it",
            );
        }
    }
}

/// Verifies the whole chain of `file` against the anchor `head`
/// (ADR-002 §6.3). Read-only and pure.
///
/// Walks every line: the bytes before `chain_start` (legacy) are only
/// hashed; then `seq` must increase by one and `prev` must equal the hash of
/// the previous line, except that a cut-off refusal terminated by a later
/// commit (one `seq`, its bytes chained) is a `torn_unanchored_line`
/// warning. Lines after the anchor must be refusals. A `reanchor` line
/// acknowledges the breaks before it. The result also folds in
/// [`classify_tail`] and never says `complete` when committed bytes are
/// missing (`pending_tail`) or the tail is broken.
pub fn verify_chain(file: &[u8], head: &Anchor) -> VerifyReport {
    let tail = classify_tail(file, head);
    let mut w = Walk {
        file,
        head,
        findings: Vec::new(),
        started: false,
        last: None,
        torn: None,
        anchor_matched: false,
        legacy: None,
        legacy_lines: 0,
        chained: 0,
    };
    let (mut pos, mut no) = (0usize, 0u64);
    let mut physical = 0u64;
    while pos < file.len() {
        let Some(nl) = file[pos..].iter().position(|b| *b == b'\n') else {
            physical += 1; // unterminated last line: the tail's business
            break;
        };
        no += 1;
        physical += 1;
        w.line(no, pos, &file[pos..pos + nl]);
        pos += nl + 1;
    }
    w.flush_torn_as_invalid();
    if !w.started && tail.status != TailStatus::Pending {
        w.push(
            Severity::Error,
            FindingCode::MissingChainStart,
            None,
            None,
            0,
            "the audit log has no chain_start line",
        );
    }
    if w.started && tail.status == TailStatus::Valid && !w.anchor_matched {
        w.push(
            Severity::Error,
            FindingCode::AnchorMismatch,
            None,
            Some(head.seq),
            file.len(),
            "no line holds the anchored seq",
        );
    }
    match (&tail.broken, tail.status) {
        (Some(b), _) => w.push(
            Severity::Error,
            FindingCode::TailBroken,
            Some(line_of(file, b.offset)),
            b.seq,
            usize::try_from(b.offset).unwrap_or(usize::MAX),
            format!("the tail is broken: {}", b.reason.as_str()),
        ),
        (None, TailStatus::Pending) => {
            let message = if tail.missing.is_empty() {
                "the last refusal line is cut off; the next committed write completes it".to_owned()
            } else {
                format!(
                    "{} committed bytes are missing at the end",
                    tail.missing.len()
                )
            };
            w.push(
                Severity::Warn,
                FindingCode::PendingTail,
                None,
                Some(head.seq),
                file.len(),
                message,
            );
        }
        _ => {}
    }

    let mut findings = std::mem::take(&mut w.findings);
    findings.sort_by_key(|f| f.offset); // stable: discovery order within a spot
    // The line-level finding is more specific than the tail's.
    let is_break = |f: &&Finding| f.severity == Severity::Error && !f.acknowledged;
    let first_break = findings
        .iter()
        .filter(is_break)
        .find(|f| f.code != FindingCode::TailBroken)
        .or_else(|| findings.iter().find(is_break))
        .cloned();
    let findings_total = findings.len() as u64;
    findings.truncate(MAX_FINDINGS);
    let status = if first_break.is_some() {
        VerifyStatus::Broken
    } else if tail.status == TailStatus::Pending {
        VerifyStatus::PendingTail
    } else {
        VerifyStatus::Complete
    };
    let hint = match status {
        VerifyStatus::Complete => None,
        VerifyStatus::PendingTail if tail.missing.is_empty() => Some(
            "the cut-off refusal is completed by the next committed write; `nas audit repair` appends nothing for it"
                .to_owned(),
        ),
        VerifyStatus::PendingTail => Some("run `nas audit repair`".to_owned()),
        VerifyStatus::Broken => Some(
            "investigate the first break; `nas audit reanchor` records it and starts a new anchor"
                .to_owned(),
        ),
    };
    VerifyReport {
        status,
        complete: status == VerifyStatus::Complete,
        tail: tail.status,
        physical_lines: physical,
        chained_lines: w.chained,
        last_seq: w.last.as_ref().map(|(s, _)| *s),
        anchor_seq: head.seq,
        legacy: w.legacy,
        first_break,
        findings,
        findings_total,
        hint,
        not_detectable: not_detectable(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn rec(n: u64) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("revision".into(), json!(n));
        m.insert("capability".into(), json!("share.create"));
        m.insert("input".into(), json!({"name": format!("s{n}")}));
        m
    }

    fn refusal_rec() -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("capability".into(), json!("share.delete"));
        m.insert(
            "result".into(),
            json!({"ok": false, "code": "E_CONFIRMATION_REQUIRED"}),
        );
        m
    }

    /// A fresh chain (as after `nas init`).
    fn init() -> (Vec<u8>, Anchor) {
        let g = genesis(b"", Map::new()).expect("genesis");
        (g.append, g.head)
    }

    /// Commits `n` with a complete append.
    fn commit(file: &mut Vec<u8>, head: &mut Anchor, n: u64) {
        let c = commit_append(file, head, LineKind::Commit, rec(n)).expect("commit");
        file.extend_from_slice(&c.append);
        *head = c.head;
    }

    fn lead(h: &Anchor) -> bool {
        Block::parse(&h.unconfirmed).is_some_and(|b| b.lead_lf)
    }

    fn lines(h: &Anchor) -> usize {
        Block::parse(&h.unconfirmed).map_or(0, |b| b.lines.len())
    }

    fn status(file: &[u8], head: &Anchor) -> TailStatus {
        classify_tail(file, head).status
    }

    /// Walks the whole file and checks seq/prev links of the chained part.
    fn assert_chained(file: &[u8]) {
        let text = std::str::from_utf8(file).expect("utf8");
        assert!(text.ends_with('\n'), "file ends with LF");
        let mut prev: Option<(u64, String)> = None;
        for line in text.lines() {
            let Some(i) = line_info(line.as_bytes()) else {
                continue; // legacy line or torn fragment
            };
            if let Some((seq, hash)) = &prev {
                assert_eq!(i.seq, seq + 1, "{line}");
                assert_eq!(&i.prev, hash, "{line}");
            }
            prev = Some((i.seq, line_hash(line.as_bytes())));
        }
    }

    #[test]
    fn line_format() {
        let l = seal_line(LineKind::Commit, 7, "ab", rec(3)).expect("seal");
        assert_eq!(
            l,
            r#"{"capability":"share.create","input":{"name":"s3"},"kind":"commit","prev":"ab","revision":3,"seq":7}"#
        );
        // record keys cannot override the chain fields
        let mut r = rec(3);
        r.insert("seq".into(), json!(99));
        r.insert("kind".into(), json!("refusal"));
        assert_eq!(
            seal_line(LineKind::Commit, 7, "ab", r).ok(),
            Some(l.clone())
        );
        let mut r = rec(1);
        r.insert("input".into(), json!({"text": "a\nb"}));
        let l = seal_line(LineKind::Commit, 1, "x", r).expect("seal");
        assert!(!l.contains('\n'));
        assert!(
            seal_line(LineKind::Commit, 1, "x", {
                let mut r = rec(1);
                r.insert("f".into(), json!(0.5));
                r
            })
            .is_err()
        );
        for k in [
            LineKind::ChainStart,
            LineKind::Commit,
            LineKind::Approval,
            LineKind::Rekey,
            LineKind::Refusal,
            LineKind::Reanchor,
        ] {
            assert_eq!(serde_json::to_value(k).ok(), Some(json!(k.as_str())));
        }
    }

    #[test]
    fn genesis_for_init_and_migrate() {
        let (file, head) = init();
        assert_eq!(head.seq, 1);
        assert_eq!(head.offset, 0);
        assert!(!lead(&head));
        let i = line_info(&file[..file.len() - 1]).expect("info");
        assert_eq!((i.kind.as_str(), i.seq), ("chain_start", 1));
        assert_eq!(i.prev, canon::sha256_hex(b""));
        assert_eq!(status(&file, &head), TailStatus::Valid);

        // legacy bytes whose last line lacks LF: the LF is part of the block
        let legacy = "{\"revision\":1,\"name\":\"caf\u{e9}\"}\n{\"revision\":2}".as_bytes();
        let g = genesis(legacy, Map::new()).expect("genesis");
        assert!(lead(&g.head));
        assert_eq!(g.append[0], b'\n');
        let mut file = legacy.to_vec();
        // nothing appended yet: pending, repair writes the LF and the line
        assert_eq!(status(&file, &g.head), TailStatus::Pending);
        assert_eq!(repair_bytes(&file, &g.head).ok(), Some(g.append.clone()));
        file.extend_from_slice(&g.append);
        assert_eq!(status(&file, &g.head), TailStatus::Valid);
        let i = line_info(g.line.as_bytes()).expect("info");
        assert_eq!(i.legacy_bytes, Some(legacy.len() as u64));
        assert_eq!(i.prev, canon::sha256_hex(legacy));
        // a modified legacy segment is detected through chain_start.prev
        let mut tampered = file.clone();
        tampered[3] ^= 1;
        assert_eq!(
            classify_tail(&tampered, &g.head).broken.map(|b| b.reason),
            Some(BreakReason::PredecessorMismatch)
        );
    }

    #[test]
    fn valid_commits_and_refusals() {
        let (mut file, mut head) = init();
        for n in 1..=3 {
            commit(&mut file, &mut head, n);
            assert_eq!(status(&file, &head), TailStatus::Valid);
            assert_eq!(lines(&head), 1, "valid tail keeps one line");
        }
        assert_eq!(head.seq, 4);
        // refusal lines follow without touching the head
        let (_, a) = refusal_append(&file, &head, refusal_rec()).expect("refusal");
        file.extend_from_slice(&a);
        let (_, a) = refusal_append(&file, &head, refusal_rec()).expect("refusal");
        file.extend_from_slice(&a);
        let t = classify_tail(&file, &head);
        assert_eq!(t.status, TailStatus::Valid);
        assert_eq!(t.next_seq, 7);
        // the next commit chains after the refusals
        commit(&mut file, &mut head, 4);
        assert_eq!(head.seq, 7);
        assert_eq!(repair_bytes(&file, &head).ok(), Some(Vec::new()));
        assert_chained(&file);
    }

    #[test]
    fn pending_missing_lines_and_half_lines() {
        let (mut file, mut head) = init();
        commit(&mut file, &mut head, 1);
        let c = commit_append(&file, &head, LineKind::Commit, rec(2)).expect("plan");
        let reference = [file.clone(), c.append.clone()].concat();
        // every partial length is pending; repair reproduces the rest exactly
        for cut in 0..c.append.len() {
            let mut f = file.clone();
            f.extend_from_slice(&c.append[..cut]);
            let t = classify_tail(&f, &c.head);
            assert_eq!(t.status, TailStatus::Pending, "cut {cut}");
            let fix = repair_bytes(&f, &c.head).expect("repair");
            assert_eq!(fix, c.append[cut..].to_vec());
            f.extend_from_slice(&fix);
            assert_eq!(f, reference);
            assert_eq!(status(&f, &c.head), TailStatus::Valid);
        }
        // the full append is valid; repair then writes nothing
        assert_eq!(status(&reference, &c.head), TailStatus::Valid);
        head = c.head;
        assert!(repair_bytes(&reference, &head).is_ok_and(|b| b.is_empty()));
    }

    #[test]
    fn pending_tail_blocks_refusals_and_is_completed_by_next_commit() {
        let (mut file, mut head) = init();
        commit(&mut file, &mut head, 1);
        let c = commit_append(&file, &head, LineKind::Commit, rec(2)).expect("plan");
        let mut f = file.clone();
        f.extend_from_slice(&c.append[..10]);
        let before = f.clone();
        assert_eq!(
            refusal_append(&f, &c.head, refusal_rec()).map_err(|e| e.reason()),
            Err("audit_tail_pending")
        );
        assert_eq!(f, before, "pure: nothing changed");
        // the next real commit appends the missing bytes and its own line
        let d = commit_append(&f, &c.head, LineKind::Commit, rec(3)).expect("plan");
        assert_eq!(&d.append[..c.append.len() - 10], &c.append[10..]);
        f.extend_from_slice(&d.append);
        assert_eq!(status(&f, &d.head), TailStatus::Valid);
        assert_eq!(d.head.seq, 4);
        assert_chained(&f);
    }

    #[test]
    fn two_consecutive_partial_appends_repair_from_original_bytes() {
        // Astra: after two partial appends in a row the tail can still be
        // completed from the bytes kept in the state.
        let (mut file, mut head) = init();
        commit(&mut file, &mut head, 1);
        // clean reference: commits 2 and 3 never fail
        let mut ref_file = file.clone();
        let mut ref_head = head.clone();
        commit(&mut ref_file, &mut ref_head, 2);
        commit(&mut ref_file, &mut ref_head, 3);

        for cut_a in [0, 1, 25] {
            for cut_b in [0, 1, 7] {
                let mut f = file.clone();
                let a = commit_append(&f, &head, LineKind::Commit, rec(2)).expect("a");
                f.extend_from_slice(&a.append[..cut_a]); // partial #1
                let b = commit_append(&f, &a.head, LineKind::Commit, rec(3)).expect("b");
                assert_eq!(b.head.seq, 4);
                f.extend_from_slice(&b.append[..cut_b]); // partial #2
                let t = classify_tail(&f, &b.head);
                assert_eq!(t.status, TailStatus::Pending, "{cut_a}/{cut_b}");
                let fix = repair_bytes(&f, &b.head).expect("repair");
                f.extend_from_slice(&fix);
                assert_eq!(f, ref_file, "{cut_a}/{cut_b}");
                assert_eq!(status(&f, &b.head), TailStatus::Valid);
                assert_eq!(b.head.hash, ref_head.hash);
            }
        }
    }

    #[test]
    fn partial_append_inside_a_kept_line_keeps_it_whole() {
        let (mut file, mut head) = init();
        commit(&mut file, &mut head, 1);
        let a = commit_append(&file, &head, LineKind::Commit, rec(2)).expect("a");
        // the whole first line is present, its LF is not
        let line_len = a.line.len();
        let mut f = file.clone();
        f.extend_from_slice(&a.append[..line_len]);
        let b = commit_append(&f, &a.head, LineKind::Commit, rec(3)).expect("b");
        assert_eq!(lines(&b.head), 2, "partial unit kept");
        assert_eq!(b.head.offset, a.head.offset);
        // with the LF present the old line is dropped from the block
        let mut f = file.clone();
        f.extend_from_slice(&a.append[..=line_len]);
        let b = commit_append(&f, &a.head, LineKind::Commit, rec(3)).expect("b");
        assert_eq!(lines(&b.head), 1);
        assert_eq!(b.head.offset, f.len() as u64);
        f.extend_from_slice(&b.append);
        assert_eq!(status(&f, &b.head), TailStatus::Valid);
    }

    #[test]
    fn torn_refusal_keeps_its_separating_lf() {
        // Astra: a torn refusal line keeps its separating LF when repaired.
        let (mut file, mut head) = init();
        commit(&mut file, &mut head, 1);
        let (rline, rappend) = refusal_append(&file, &head, refusal_rec()).expect("refusal");
        let torn_len = rline.len() / 2;
        file.extend_from_slice(&rappend[..torn_len]);
        let torn = file.clone();

        let t = classify_tail(&file, &head);
        assert_eq!(t.status, TailStatus::Pending);
        assert!(t.torn && t.missing.is_empty());
        assert_eq!(t.next_seq, head.seq + 2, "the torn line takes one seq");
        // repair never adds the LF; a refusal is not appended
        assert_eq!(repair_bytes(&file, &head).ok(), Some(Vec::new()));
        assert_eq!(
            refusal_append(&file, &head, refusal_rec()).map_err(|e| e.reason()),
            Err("audit_tail_pending")
        );

        let c = commit_append(&file, &head, LineKind::Commit, rec(2)).expect("commit");
        assert_eq!(c.append[0], b'\n');
        assert!(lead(&c.head));
        let i = line_info(c.line.as_bytes()).expect("info");
        assert_eq!(i.seq, head.seq + 2);
        assert_eq!(i.prev, line_hash(&rappend[..torn_len]));
        let complete = [torn.clone(), c.append.clone()].concat();

        // every partial append of this commit, including one that loses the
        // separating LF, is pending and repaired to the same bytes
        for cut in 0..c.append.len() {
            let mut f = torn.clone();
            f.extend_from_slice(&c.append[..cut]);
            assert_eq!(status(&f, &c.head), TailStatus::Pending, "cut {cut}");
            let fix = repair_bytes(&f, &c.head).expect("repair");
            if cut == 0 {
                assert_eq!(fix[0], b'\n', "the LF is restored");
            }
            f.extend_from_slice(&fix);
            assert_eq!(f, complete, "cut {cut}");
            assert_eq!(status(&f, &c.head), TailStatus::Valid);
        }
        // a second partial commit on top still repairs from the original bytes
        let mut f = torn.clone();
        f.extend_from_slice(&c.append[..1]); // only the LF
        let d = commit_append(&f, &c.head, LineKind::Commit, rec(3)).expect("d");
        assert!(!lead(&d.head), "the LF is on disk now");
        f.extend_from_slice(&d.append[..3]);
        f.extend_from_slice(&repair_bytes(&f, &d.head).expect("repair"));
        assert_eq!(status(&f, &d.head), TailStatus::Valid);
        let mut expect = complete;
        let mut h = c.head.clone();
        commit(&mut expect, &mut h, 3);
        assert_eq!(f, expect);
    }

    #[test]
    fn broken_tails() {
        let (mut file, mut head) = init();
        commit(&mut file, &mut head, 1);
        commit(&mut file, &mut head, 2);
        let (_, r) = refusal_append(&file, &head, refusal_rec()).expect("refusal");
        let with_refusal = [file.clone(), r.clone()].concat();
        let reason = |f: &[u8], h: &Anchor| classify_tail(f, h).broken.map(|b| b.reason);

        // anchored history truncated before the block
        let off = usize::try_from(head.offset).unwrap_or(0);
        assert_eq!(
            reason(&file[..off - 1], &head),
            Some(BreakReason::Truncated)
        );
        // the block on disk differs from the committed bytes
        let mut f = file.clone();
        f[off + 5] ^= 1;
        assert_eq!(reason(&f, &head), Some(BreakReason::Diverged));
        // the line before the block was modified
        let mut f = file.clone();
        f[off - 3] ^= 1;
        assert_eq!(reason(&f, &head), Some(BreakReason::PredecessorMismatch));
        // garbage after the block, or a refusal with a wrong link
        let mut f = file.clone();
        f.extend_from_slice(b"{\"kind\":\"commit\"}\n");
        assert_eq!(reason(&f, &head), Some(BreakReason::BadRefusal));
        let mut f = with_refusal.clone();
        f.extend_from_slice(&r); // same refusal twice: wrong seq/prev
        assert_eq!(reason(&f, &head), Some(BreakReason::BadRefusal));
        // a head that does not match its own block
        let mut h = head.clone();
        h.seq += 1;
        assert_eq!(reason(&file, &h), Some(BreakReason::BadAnchor));
        let mut h = head.clone();
        h.unconfirmed.insert(0, b' ');
        assert_eq!(reason(&file, &h), Some(BreakReason::BadAnchor));
        for bad in [&b"\n"[..], b"x", b"a\n\nb\n", b"\xff\n"] {
            let mut h = head.clone();
            h.unconfirmed = bad.to_vec();
            assert_eq!(reason(&file, &h), Some(BreakReason::BadAnchor), "{bad:?}");
        }

        // broken: commits refused with E_PRECONDITION/audit_chain_broken,
        // refusals not recorded, repair refused
        let mut f = file.clone();
        f[off + 5] ^= 1;
        let e = commit_append(&f, &head, LineKind::Commit, rec(3)).expect_err("broken");
        let ne = e.to_error();
        assert_eq!(ne.code, crate::error::ErrorCode::Precondition);
        assert_eq!(ne.reason(), Some("audit_chain_broken"));
        assert!(ne.details.get("offset").is_some());
        assert_eq!(
            refusal_append(&f, &head, refusal_rec()).map_err(|e| e.reason()),
            Err("audit_chain_broken")
        );
        assert!(repair_bytes(&f, &head).is_err());
    }

    #[test]
    fn head_without_unconfirmed_lines() {
        let (mut file, mut head) = init();
        commit(&mut file, &mut head, 1);
        let mut h = head.clone();
        h.offset = file.len() as u64;
        h.unconfirmed = Vec::new();
        assert_eq!(status(&file, &h), TailStatus::Valid);
        let c = commit_append(&file, &h, LineKind::Commit, rec(2)).expect("commit");
        assert_eq!(c.head.seq, head.seq + 1);
        let mut h2 = h.clone();
        h2.hash = "00".repeat(32);
        assert_eq!(status(&file, &h2), TailStatus::Broken);
    }
}

#[cfg(test)]
mod verify_tests {
    use super::*;
    use serde_json::json;

    fn rec(n: u64) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("revision".into(), json!(n));
        m.insert("capability".into(), json!("share.create"));
        m
    }

    fn refusal() -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("capability".into(), json!("share.delete"));
        m.insert("code".into(), json!("E_CONFIRMATION_REQUIRED"));
        m
    }

    fn init() -> (Vec<u8>, Anchor) {
        let g = genesis(b"", Map::new()).expect("genesis");
        (g.append, g.head)
    }

    fn commit(file: &mut Vec<u8>, head: &mut Anchor, n: u64) {
        let c = commit_append(file, head, LineKind::Commit, rec(n)).expect("commit");
        file.extend_from_slice(&c.append);
        *head = c.head;
    }

    fn refuse(file: &mut Vec<u8>, head: &Anchor) {
        let (_, bytes) = refusal_append(file, head, refusal()).expect("refusal");
        file.extend_from_slice(&bytes);
    }

    /// chain_start + 4 commits; the anchor is the last line.
    fn chain() -> (Vec<u8>, Anchor) {
        let (mut f, mut h) = init();
        for n in 1..=4 {
            commit(&mut f, &mut h, n);
        }
        (f, h)
    }

    fn lines_of(file: &[u8]) -> Vec<Vec<u8>> {
        file.split_inclusive(|b| *b == b'\n')
            .map(<[u8]>::to_vec)
            .collect()
    }

    fn codes(r: &VerifyReport) -> Vec<(FindingCode, Option<u64>)> {
        r.findings.iter().map(|f| (f.code, f.line)).collect()
    }

    #[test]
    fn valid_chain_is_complete() {
        let (mut f, mut h) = chain();
        refuse(&mut f, &h);
        refuse(&mut f, &h);
        let r = verify_chain(&f, &h);
        assert_eq!(r.status, VerifyStatus::Complete);
        assert!(r.complete && r.findings.is_empty() && r.first_break.is_none());
        assert_eq!(r.tail, TailStatus::Valid);
        assert_eq!((r.chained_lines, r.physical_lines), (7, 7));
        assert_eq!((r.last_seq, r.anchor_seq), (Some(7), 5));
        assert_eq!(r.not_detectable.len(), 3);
        assert!(r.hint.is_none());
        // A later commit chains over the refusals and stays complete.
        commit(&mut f, &mut h, 5);
        assert_eq!(verify_chain(&f, &h).status, VerifyStatus::Complete);
    }

    #[test]
    fn missing_committed_bytes_are_pending_never_complete() {
        let (f, h) = chain();
        let last_start = h.offset as usize;
        // Whole last line missing, half of it, and everything but its LF.
        for keep in [0, 10, f.len() - last_start - 1] {
            let cut = &f[..last_start + keep];
            let r = verify_chain(cut, &h);
            assert_eq!(r.status, VerifyStatus::PendingTail, "keep {keep}");
            assert!(!r.complete);
            assert_eq!(r.tail, TailStatus::Pending);
            assert!(
                r.findings
                    .iter()
                    .any(|x| x.code == FindingCode::PendingTail)
            );
            assert_eq!(r.hint.as_deref(), Some("run `nas audit repair`"));
        }
    }

    #[test]
    fn torn_refusal_at_the_end_is_pending_and_not_repairable() {
        let (mut f, h) = chain();
        let (_, bytes) = refusal_append(&f, &h, refusal()).expect("refusal");
        f.extend_from_slice(&bytes[..bytes.len() / 2]);
        let r = verify_chain(&f, &h);
        assert_eq!(r.status, VerifyStatus::PendingTail);
        assert_eq!(r.physical_lines, 6);
        assert!(
            r.hint
                .as_deref()
                .is_some_and(|t| t.contains("appends nothing"))
        );
    }

    #[test]
    fn torn_refusal_completed_by_a_commit_is_a_warning() {
        let (mut f, mut h) = chain();
        let (_, bytes) = refusal_append(&f, &h, refusal()).expect("refusal");
        f.extend_from_slice(&bytes[..bytes.len() / 2]);
        commit(&mut f, &mut h, 5);
        let r = verify_chain(&f, &h);
        assert_eq!(r.status, VerifyStatus::Complete);
        assert_eq!(r.findings.len(), 1);
        let w = &r.findings[0];
        assert_eq!(w.code, FindingCode::TornUnanchoredLine);
        assert_eq!(w.severity, Severity::Warn);
        // chain_start + 4 commits, then the torn refusal on physical line 6.
        assert_eq!((w.line, w.seq), (Some(6), Some(6)));
        assert_eq!(r.last_seq, Some(7));
        assert_eq!(r.chained_lines, 6);
    }

    #[test]
    fn modified_line_is_found_at_its_successor() {
        let (f, h) = chain();
        let mut ls = lines_of(&f);
        ls[2] = String::from_utf8(ls[2].clone())
            .expect("utf8")
            .replace("\"revision\":2", "\"revision\":7")
            .into_bytes();
        let r = verify_chain(&ls.concat(), &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        let b = r.first_break.clone().expect("break");
        assert_eq!(
            (b.code, b.line, b.seq),
            (FindingCode::PrevMismatch, Some(4), Some(4))
        );
        assert_eq!(
            r.break_error().expect("error").reason(),
            Some("audit_chain_broken")
        );
    }

    #[test]
    fn deleted_swapped_and_inserted_lines_are_found() {
        let (f, h) = chain();
        let ls = lines_of(&f);
        let join = |v: &[usize]| v.iter().flat_map(|i| ls[*i].clone()).collect::<Vec<u8>>();
        // Delete line 3 (seq 3): line 4 jumps from seq 2 to 4.
        let r = verify_chain(&join(&[0, 1, 3, 4]), &h);
        let b = r.first_break.expect("break");
        assert_eq!(
            (r.status, b.line, b.seq),
            (VerifyStatus::Broken, Some(3), Some(4))
        );
        assert_eq!(b.code, FindingCode::SeqDiscontinuity);
        // Swap lines 2 and 3.
        let r = verify_chain(&join(&[0, 2, 1, 3, 4]), &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        assert_eq!(r.first_break.expect("break").line, Some(2));
        // Duplicate line 2.
        let r = verify_chain(&join(&[0, 1, 1, 2, 3, 4]), &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        assert_eq!(r.first_break.expect("break").line, Some(3));
    }

    #[test]
    fn truncated_anchored_history_is_broken() {
        let (f, h) = chain();
        let r = verify_chain(&f[..(h.offset as usize) - 5], &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        assert!(r.findings.iter().any(|x| x.code == FindingCode::TailBroken));
        let r = verify_chain(b"", &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        assert!(r.findings.iter().any(|x| x.code == FindingCode::TailBroken));
    }

    #[test]
    fn a_commit_after_the_anchor_is_unanchored() {
        let (f, h) = chain();
        // A second writer's line, correctly chained but never anchored.
        let c = commit_append(&f, &h, LineKind::Commit, rec(9)).expect("commit");
        let mut g = f.clone();
        g.extend_from_slice(&c.append);
        let r = verify_chain(&g, &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        let codes = codes(&r);
        assert!(codes.contains(&(FindingCode::UnanchoredLine, Some(6))));
        assert!(codes.contains(&(FindingCode::TailBroken, Some(6))));
    }

    #[test]
    fn migration_legacy_bytes_are_hashed_not_endorsed() {
        // Legacy log: non-ASCII, a gap (revision 2 missing), no final LF.
        let legacy = "{\"revision\":1,\"n\":\"é\"}\n{\"revision\":3}".as_bytes();
        let g = genesis(legacy, rec(3)).expect("genesis");
        let mut f = legacy.to_vec();
        f.extend_from_slice(&g.append);
        let mut h = g.head;
        commit(&mut f, &mut h, 4);
        let r = verify_chain(&f, &h);
        assert_eq!(r.status, VerifyStatus::Complete, "{:?}", r.findings);
        let l = r.legacy.expect("legacy");
        assert_eq!(
            (l.bytes, l.lines, l.hash_ok, l.revision),
            (legacy.len() as u64, 2, true, Some(3))
        );
        assert_eq!((r.physical_lines, r.chained_lines), (4, 2));

        // Editing a legacy byte is reported against the recorded hash.
        let mut t = f.clone();
        t[5] = b'x';
        let r = verify_chain(&t, &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        let b = r.first_break.expect("break");
        assert_eq!(
            (b.code, b.line, b.seq),
            (FindingCode::LegacyHashMismatch, Some(3), Some(1))
        );
        assert!(!r.legacy.expect("legacy").hash_ok);
    }

    #[test]
    fn empty_and_missing_chain_start() {
        let (_, h) = init();
        // Unconfirmed chain_start, nothing on disk: pending, not broken.
        let r = verify_chain(b"", &h);
        assert_eq!(r.status, VerifyStatus::PendingTail);
        assert!(r.findings.iter().all(|f| f.severity == Severity::Warn));
        // Something else where the chain should start.
        let (f, h) = chain();
        let ls = lines_of(&f);
        let r = verify_chain(&ls[1..].concat(), &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        assert!(
            r.findings
                .iter()
                .any(|x| x.code == FindingCode::MissingChainStart)
        );
    }

    #[test]
    fn reanchor_acknowledges_earlier_breaks() {
        let (f, h) = chain();
        let ls = lines_of(&f);
        // Break: line 3 is gone.
        let mut g = [&ls[0], &ls[1], &ls[3], &ls[4]]
            .iter()
            .flat_map(|l| l.iter().copied())
            .collect::<Vec<u8>>();
        assert_eq!(verify_chain(&g, &h).status, VerifyStatus::Broken);
        // `nas audit reanchor`: one more line chained to the last line.
        let prev = line_hash(last_line(&g).expect("last"));
        let line = seal_line(LineKind::Reanchor, h.seq + 1, &prev, refusal()).expect("seal");
        g.extend_from_slice(line.as_bytes());
        g.push(b'\n');
        let h2 = Anchor {
            seq: h.seq + 1,
            hash: line_hash(line.as_bytes()),
            offset: (g.len() - line.len() - 1) as u64,
            unconfirmed: [line.as_bytes(), b"\n"].concat(),
        };
        let r = verify_chain(&g, &h2);
        assert_eq!(r.status, VerifyStatus::Complete, "{:?}", r.findings);
        assert!(r.first_break.is_none());
        assert!(
            r.findings
                .iter()
                .any(|f| f.severity == Severity::Error && f.acknowledged)
        );
        assert!(r.findings.iter().any(|f| f.code == FindingCode::Reanchor));
        // A new break after the reanchor is not acknowledged.
        let (mut g2, mut h3) = (g.clone(), h2.clone());
        commit(&mut g2, &mut h3, 9);
        commit(&mut g2, &mut h3, 10);
        assert_eq!(verify_chain(&g2, &h3).status, VerifyStatus::Complete);
        let mut ls2 = lines_of(&g2);
        ls2[5] = String::from_utf8(ls2[5].clone())
            .expect("utf8")
            .replace("\"revision\":9", "\"revision\":8")
            .into_bytes();
        let r = verify_chain(&ls2.concat(), &h3);
        assert_eq!(r.status, VerifyStatus::Broken);
        assert_eq!(r.first_break.expect("break").line, Some(7));
    }

    #[test]
    fn a_reanchor_inserted_mid_file_does_not_hide_a_break() {
        let (f, h) = chain();
        let ls = lines_of(&f);
        let prev = line_hash(&ls[1][..ls[1].len() - 1]);
        let line = seal_line(LineKind::Reanchor, 3, &prev, refusal()).expect("seal");
        let mut g = [&ls[0], &ls[1]]
            .iter()
            .flat_map(|l| l.iter().copied())
            .collect::<Vec<u8>>();
        g.extend_from_slice(line.as_bytes());
        g.push(b'\n');
        for l in &ls[2..] {
            g.extend_from_slice(l);
        }
        // Lines after the inserted reanchor do not chain to it.
        assert_eq!(verify_chain(&g, &h).status, VerifyStatus::Broken);
    }

    #[test]
    fn every_single_byte_change_is_detected() {
        let (f, h) = chain();
        for i in 0..f.len() {
            for delta in [1u8, 0x20] {
                let mut g = f.clone();
                g[i] ^= delta;
                let r = verify_chain(&g, &h);
                assert_ne!(r.status, VerifyStatus::Complete, "byte {i} ^ {delta}");
                let t = classify_tail(&g, &h);
                // Never more lenient than the tail classification.
                if t.status == TailStatus::Broken {
                    assert_eq!(r.status, VerifyStatus::Broken, "byte {i}");
                }
                if r.status == VerifyStatus::PendingTail {
                    assert_eq!(t.status, TailStatus::Pending, "byte {i}");
                }
            }
        }
    }

    #[test]
    fn verify_agrees_with_classify_tail_on_clean_walks() {
        let (f, h) = chain();
        for cut in 0..=f.len() {
            let r = verify_chain(&f[..cut], &h);
            let t = classify_tail(&f[..cut], &h);
            match t.status {
                TailStatus::Valid => assert_eq!(r.status, VerifyStatus::Complete, "cut {cut}"),
                TailStatus::Pending => assert_eq!(r.status, VerifyStatus::PendingTail, "cut {cut}"),
                TailStatus::Broken => assert_eq!(r.status, VerifyStatus::Broken, "cut {cut}"),
            }
        }
    }

    #[test]
    fn trailing_refusals_can_be_cut_or_edited_undetected() {
        // Documented limits (ADR-002 §6.3): refusals after the anchor are not
        // anchored, so removing the last one or editing its text passes.
        let (mut f, h) = chain();
        refuse(&mut f, &h);
        refuse(&mut f, &h);
        let ls = lines_of(&f);
        let cut = ls[..ls.len() - 1].concat();
        assert_eq!(verify_chain(&cut, &h).status, VerifyStatus::Complete);
        let mut edited = f.clone();
        let text = String::from_utf8(f.clone()).expect("utf8");
        let at = text.rfind("share.delete").expect("refusal text");
        edited[at + 11] = b'x';
        assert_eq!(verify_chain(&edited, &h).status, VerifyStatus::Complete);
    }

    #[test]
    fn findings_are_capped_but_counted() {
        let (f, h) = chain();
        let ls = lines_of(&f);
        let mut g = ls[0].clone();
        for _ in 0..(MAX_FINDINGS + 50) {
            g.extend_from_slice(&ls[2]);
        }
        let r = verify_chain(&g, &h);
        assert_eq!(r.status, VerifyStatus::Broken);
        assert_eq!(r.findings.len(), MAX_FINDINGS);
        assert!(r.findings_total > MAX_FINDINGS as u64);
    }
}
