//! `audit.verify`: the shared verification of one locked snapshot, used by
//! the `audit.verify` capability and the `audit.chain` check (ADR-002 §6.3).

use nasone_core::audit::{Anchor, VerifyReport, verify_chain};
use nasone_core::backend::{AuditHead, LegacyAuditRecord, View};
use nasone_core::canon::sha256_hex;
use nasone_core::error::NasError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::audit::analyze;

/// The legacy lines (before the chain start) as recorded at `nas migrate`
/// (ADR-002 §6.3): the gaps are read back from the migration record persisted
/// in the state, never recomputed, so altered legacy lines or a lost
/// `chain_start` cannot change or hide them. The current bytes are compared
/// with the record separately in [`current`](Self::current). Pre-migration
/// facts: reported, not endorsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreChainGaps {
    /// Always `"migration_record"`: the fields below except `current` and
    /// `through_revision` come from the state's migration record.
    pub source: String,
    /// Revision recorded by the `chain_start` line (the legacy lines cover
    /// `1..=through_revision`), when that line can still be read.
    pub through_revision: Option<u64>,
    /// Length of the legacy bytes recorded at migration.
    pub legacy_bytes: u64,
    /// Number of legacy lines recorded at migration.
    pub legacy_lines: u64,
    /// Whether the legacy bytes lacked a final LF at migration.
    pub legacy_missing_lf: bool,
    /// Inclusive ranges of revisions without a legacy line, as recorded at
    /// migration.
    pub missing_revisions: Vec<RevisionRange>,
    /// The current legacy bytes compared with the record.
    pub current: CurrentLegacy,
    /// Always "before the chain start; not verified".
    pub note: String,
}

/// Whether the current legacy bytes still hash to the recorded hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LegacyHash {
    /// `SHA-256(file[0..legacy_bytes])` equals the recorded hash.
    Match,
    /// It differs, or the file is shorter than the recorded length.
    Mismatch,
}

/// The legacy part of the current `audit.jsonl`, compared with the migration
/// record. Everything here is computed from the current bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CurrentLegacy {
    /// `match` or `mismatch`.
    pub hash: LegacyHash,
    /// Hash recorded at migration (lowercase hex SHA-256).
    pub recorded_hash: String,
    /// Hash of the current first `legacy_bytes` bytes; `None` when the file
    /// is shorter than that.
    pub current_hash: Option<String>,
    /// Bytes of the file available for the comparison (at most
    /// `legacy_bytes`).
    pub available_bytes: u64,
    /// Lines in the current legacy bytes that are not valid audit records.
    pub invalid_lines: Vec<InvalidLegacyLine>,
    /// Always "computed from the current bytes".
    pub note: String,
}

/// Inclusive revision range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RevisionRange {
    /// First revision.
    pub from: u64,
    /// Last revision.
    pub to: u64,
}

/// An invalid legacy line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InvalidLegacyLine {
    /// 1-based line number.
    pub line: u64,
    /// Why it is invalid.
    pub reason: String,
}

/// `data` of `audit.verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditVerifyReport {
    /// State revision of the snapshot.
    pub state_revision: u64,
    /// Path of `audit.jsonl`.
    pub file: String,
    /// The chain verification.
    #[serde(flatten)]
    pub report: VerifyReport,
    /// The migration record of the legacy lines and the current comparison,
    /// when the profile was migrated from v1.
    pub pre_chain_gaps: Option<PreChainGaps>,
}

/// Plain values from the locked snapshot.
pub(crate) struct ChainData {
    pub revision: u64,
    pub head: Result<AuditHead, NasError>,
    pub audit: Result<Vec<u8>, NasError>,
    /// The migration record (`None`: the profile was not migrated).
    pub legacy: Result<Option<LegacyAuditRecord>, NasError>,
}

impl ChainData {
    /// Reads everything `audit.verify` needs from one locked snapshot.
    pub(crate) fn of(view: &dyn View) -> Self {
        Self {
            revision: view.revision(),
            head: view.audit_head().cloned(),
            audit: view.audit_bytes(),
            legacy: view.legacy_audit(),
        }
    }
}

pub(crate) fn anchor_of(head: &AuditHead) -> Anchor {
    Anchor {
        seq: head.seq,
        hash: head.hash.clone(),
        offset: head.offset,
        unconfirmed: head.unconfirmed.clone().into_bytes(),
    }
}

/// Verifies `bytes` against `head`; `legacy` is the snapshot's migration
/// record.
pub(crate) fn verify_bytes(
    revision: u64,
    file: String,
    head: &AuditHead,
    bytes: &[u8],
    legacy: Option<&LegacyAuditRecord>,
) -> AuditVerifyReport {
    let report = verify_chain(bytes, &anchor_of(head));
    let through_revision = report.legacy.as_ref().and_then(|l| l.revision);
    let pre_chain_gaps = legacy.map(|rec| pre_chain_gaps(rec, bytes, through_revision));
    AuditVerifyReport {
        state_revision: revision,
        file,
        report,
        pre_chain_gaps,
    }
}

/// The recorded gaps of `rec`, plus the comparison of the current `bytes`.
fn pre_chain_gaps(
    rec: &LegacyAuditRecord,
    bytes: &[u8],
    through_revision: Option<u64>,
) -> PreChainGaps {
    let want = usize::try_from(rec.bytes).unwrap_or(usize::MAX);
    let available = &bytes[..want.min(bytes.len())];
    let current_hash = (available.len() == want).then(|| sha256_hex(available));
    let hash = if current_hash.as_deref() == Some(rec.hash.as_str()) {
        LegacyHash::Match
    } else {
        LegacyHash::Mismatch
    };
    // Only the line validity is taken from the analysis: the revision gaps
    // are the recorded ones.
    let invalid_lines = analyze(available, 0)
        .invalid
        .iter()
        .map(|(line, reason)| InvalidLegacyLine {
            line: *line as u64,
            reason: (*reason).to_owned(),
        })
        .collect();
    PreChainGaps {
        source: "migration_record".to_owned(),
        through_revision,
        legacy_bytes: rec.bytes,
        legacy_lines: rec.lines,
        legacy_missing_lf: rec.missing_lf,
        missing_revisions: rec
            .missing_revisions
            .iter()
            .map(|r| RevisionRange {
                from: r.from,
                to: r.to,
            })
            .collect(),
        current: CurrentLegacy {
            hash,
            recorded_hash: rec.hash.clone(),
            current_hash,
            available_bytes: available.len() as u64,
            invalid_lines,
            note: "computed from the current bytes".to_owned(),
        },
        note: "before the chain start; not verified".to_owned(),
    }
}
