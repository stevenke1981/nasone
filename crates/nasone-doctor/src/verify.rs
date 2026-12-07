//! `audit.verify`: the shared verification of one locked snapshot, used by
//! the `audit.verify` capability and the `audit.chain` check (ADR-002 §6.3).

use nasone_core::audit::{Anchor, VerifyReport, verify_chain};
use nasone_core::backend::AuditHead;
use nasone_core::error::NasError;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::audit::analyze;

/// Revisions the legacy lines (before the chain start) do not cover, as the
/// first-batch `audit.gap` reports them. Pre-migration facts: reported, not
/// endorsed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PreChainGaps {
    /// Revision recorded at the chain start; the legacy lines cover
    /// `1..=through_revision`.
    pub through_revision: u64,
    /// Inclusive ranges of revisions without a legacy line.
    pub missing_revisions: Vec<RevisionRange>,
    /// Legacy lines that are not valid audit records.
    pub invalid_lines: Vec<InvalidLegacyLine>,
    /// Always "before the chain start; not verified".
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
    /// Gaps recorded before the chain start, when there were legacy lines.
    pub pre_chain_gaps: Option<PreChainGaps>,
}

/// Plain values from the locked snapshot.
pub(crate) struct ChainData {
    pub revision: u64,
    pub head: Result<AuditHead, NasError>,
    pub audit: Result<Vec<u8>, NasError>,
}

pub(crate) fn anchor_of(head: &AuditHead) -> Anchor {
    Anchor {
        seq: head.seq,
        hash: head.hash.clone(),
        offset: head.offset,
        unconfirmed: head.unconfirmed.clone().into_bytes(),
    }
}

/// Verifies `bytes` against `head`.
pub(crate) fn verify_bytes(
    revision: u64,
    file: String,
    head: &AuditHead,
    bytes: &[u8],
) -> AuditVerifyReport {
    let report = verify_chain(bytes, &anchor_of(head));
    let pre_chain_gaps = report.legacy.as_ref().and_then(|l| {
        let end = usize::try_from(l.bytes).ok()?.min(bytes.len());
        if end == 0 {
            return None;
        }
        let through = l.revision.unwrap_or(0);
        let a = analyze(&bytes[..end], through);
        Some(PreChainGaps {
            through_revision: through,
            missing_revisions: a
                .missing
                .iter()
                .map(|(from, to)| RevisionRange {
                    from: *from,
                    to: *to,
                })
                .collect(),
            invalid_lines: a
                .invalid
                .iter()
                .map(|(line, reason)| InvalidLegacyLine {
                    line: *line as u64,
                    reason: (*reason).to_owned(),
                })
                .collect(),
            note: "before the chain start; not verified".to_owned(),
        })
    });
    AuditVerifyReport {
        state_revision: revision,
        file,
        report,
        pre_chain_gaps,
    }
}
