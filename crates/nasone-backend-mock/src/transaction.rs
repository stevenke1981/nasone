use std::fs::File;

use nasone_core::audit::{self, Anchor, LineKind, VerifyStatus};
use nasone_core::backend::{
    AuditReanchor, AuditRepair, Refusal, RefusalOutcome, V2WriteAttempt, V2WriteDecision,
    V2WriteOutcome, WriteError, v1_migration_required,
};
use nasone_core::canon::sha256_hex;
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::AUDIT_FILE;
use nasone_core::registry::Risk;
use serde_json::{Map, Value, json};

use crate::MockBackend;
use crate::fault::Point;
use crate::files::{self, LockMode, STATE_FILE};
use crate::state::{LoadError, ProfileState, StateV2, v2::MAX_CANONICAL_COUNTER};
use crate::view::{AuditSnapshot, LockedProfile, V2View};

impl MockBackend {
    fn lock_v2(&self) -> Result<(File, Box<StateV2>), NasError> {
        let lock = files::lock_existing(&self.profile_dir, LockMode::Exclusive, self.faults)?;
        match ProfileState::load(&self.profile_dir.join(STATE_FILE))
            .map_err(LoadError::into_error)?
        {
            ProfileState::V2(state) => Ok((lock, state)),
            ProfileState::V1(_) => Err(v1_migration_required()),
        }
    }

    pub(crate) fn execute_v2(
        &self,
        attempt: V2WriteAttempt<'_>,
    ) -> Result<V2WriteOutcome, WriteError> {
        let before = WriteError::Uncommitted;
        let (_lock, mut staged) = self.lock_v2().map_err(before)?;
        let anchor = staged.audit_anchor();
        let audit_path = self.profile_dir.join(AUDIT_FILE);
        let snapshot = AuditSnapshot::load(&audit_path, &anchor).map_err(before)?;
        let locked = Some(LockedProfile {
            path: &self.profile_dir,
            faults: self.faults,
            audit: Some(&snapshot),
        });
        let revision = staged.revision;
        let decision = match attempt {
            V2WriteAttempt::DryRun(plan) => {
                plan(&V2View::new(staged.as_ref(), locked)).map_err(before)?;
                return Ok(V2WriteOutcome::Planned(revision));
            }
            V2WriteAttempt::Commit(decide) => {
                if let Some(broken) = snapshot.tail.broken.as_ref() {
                    return Err(before(broken.to_error()));
                }
                decide(&mut V2View::new(staged.as_mut(), locked)).map_err(before)?
            }
        };
        let (kind, mut record) = match decision {
            V2WriteDecision::Unchanged => return Ok(V2WriteOutcome::Unchanged(revision)),
            V2WriteDecision::Refuse(refusal) => {
                let (error, record) = refusal.into_parts();
                let audit = self.append_locked_refusal(
                    revision,
                    snapshot.bytes.as_deref(),
                    &anchor,
                    record,
                );
                return Ok(V2WriteOutcome::Refused { error, audit });
            }
            V2WriteDecision::Commit { kind, audit } => (kind, audit),
        };
        let kind = kind.line_kind();
        if kind == LineKind::Migrate {
            return Err(before(NasError::precondition(
                "Schema migrations require the explicit migration operation.",
            )));
        }
        let revision = files::next_counter(revision, "State revision").map_err(before)?;
        record.insert("revision".into(), revision.into());
        let sealed = audit::commit_append(snapshot.bytes(), &anchor, kind, record)
            .map_err(|error| before(error.to_error()))?;
        staged.revision = revision;
        staged.set_audit_anchor(sealed.head).map_err(before)?;
        if !staged.valid_token_records() {
            return Err(before(NasError::precondition(
                "Invalid staged nonce or approval records.",
            )));
        }

        // State replacement is the commit point. The lock stays held through
        // the append so a later transaction can recover any missing suffix.
        files::persist_state(&self.profile_dir.join(STATE_FILE), &*staged, self.faults)
            .map_err(before)?;
        files::append_audit_bytes(
            &audit_path,
            &sealed.append,
            snapshot.bytes.is_none(),
            self.faults,
        )
        .map_err(|source| files::committed(revision, source))?;
        Ok(V2WriteOutcome::Committed(revision))
    }

    pub(crate) fn record_refusal(&self, refusal: &Refusal) -> RefusalOutcome {
        let (_lock, state) = match self.lock_v2() {
            Ok(locked) => locked,
            Err(error)
                if matches!(
                    error.code,
                    ErrorCode::NotInitialized | ErrorCode::StateVersion | ErrorCode::StateCorrupt
                ) =>
            {
                return RefusalOutcome::Skipped;
            }
            Err(error) => return RefusalOutcome::NotRecorded(error),
        };
        let anchor = state.audit_anchor();
        let bytes = match files::read_audit_bytes(&self.profile_dir.join(AUDIT_FILE)) {
            Ok(bytes) => bytes,
            Err(error) => return RefusalOutcome::NotRecorded(error),
        };
        self.append_locked_refusal(
            state.revision,
            bytes.as_deref(),
            &anchor,
            refusal.record().clone(),
        )
    }

    fn append_locked_refusal(
        &self,
        revision: u64,
        bytes: Option<&[u8]>,
        anchor: &Anchor,
        mut record: Map<String, Value>,
    ) -> RefusalOutcome {
        let Some(bytes) = bytes else {
            return RefusalOutcome::NotRecorded(
                NasError::backend("The audit file is missing.").with_reason("audit_missing"),
            );
        };
        record.insert("revision".into(), revision.into());
        let (_, append) = match audit::refusal_append(bytes, anchor, record) {
            Ok(sealed) => sealed,
            Err(blocked) => {
                return RefusalOutcome::NotRecorded(
                    NasError::precondition("The refusal cannot be appended.")
                        .with_reason(blocked.reason()),
                );
            }
        };
        let append = self.faults.check(Point::RefusalAppend).and_then(|()| {
            files::append_audit_bytes(
                &self.profile_dir.join(AUDIT_FILE),
                &append,
                false,
                Default::default(),
            )
        });
        match append {
            Ok(()) => RefusalOutcome::Recorded,
            Err(error) => RefusalOutcome::NotRecorded(error),
        }
    }

    pub(crate) fn repair(&self) -> Result<AuditRepair, WriteError> {
        let before = WriteError::Uncommitted;
        let (_lock, state) = self.lock_v2().map_err(before)?;
        let audit_path = self.profile_dir.join(AUDIT_FILE);
        let bytes = files::read_audit_bytes(&audit_path).map_err(before)?;
        let missing =
            audit::repair_bytes(bytes.as_deref().unwrap_or_default(), &state.audit_anchor())
                .map_err(|broken| before(broken.to_error()))?;
        if missing.is_empty() {
            return Ok(AuditRepair::Unchanged);
        }
        files::append_audit_bytes(&audit_path, &missing, bytes.is_none(), self.faults)
            .map_err(before)?;
        Ok(AuditRepair::Repaired {
            bytes: missing.len() as u64,
        })
    }

    pub(crate) fn reanchor(&self) -> Result<AuditReanchor, WriteError> {
        let before = WriteError::Uncommitted;
        let (_lock, mut state) = self.lock_v2().map_err(before)?;
        let audit_path = self.profile_dir.join(AUDIT_FILE);
        let anchor = state.audit_anchor();
        let snapshot = AuditSnapshot::load(&audit_path, &anchor).map_err(before)?;
        let history = snapshot.bytes();
        let report = audit::verify_chain(history, &anchor);
        // Replay owed committed bytes first. A torn refusal alone is not
        // repairable, so it must not prevent acknowledging an older break.
        if report.status == VerifyStatus::PendingTail || !snapshot.tail.missing.is_empty() {
            return Err(before(
                NasError::precondition("The audit tail is pending.")
                    .with_reason(reason::AUDIT_TAIL_PENDING)
                    .with_hint("Run `nas audit repair` to replay missing committed bytes."),
            ));
        }
        let Some(broken) = report
            .first_break
            .filter(|_| report.status == VerifyStatus::Broken)
        else {
            return Err(before(NasError::precondition(
                "The audit chain has no break to acknowledge.",
            )));
        };
        let legacy_lines = report.legacy.map_or(0, |legacy| legacy.lines);
        let physical_seq = report.physical_lines.saturating_sub(legacy_lines);
        let seq = files::next_counter(state.audit_head.seq.max(physical_seq), "Audit sequence")
            .map_err(before)?;
        let history_len = history.len() as u64;
        let history_hash = sha256_hex(history);
        let break_seq = broken.seq.map(|seq| {
            // A corrupt row may claim a sequence outside canonical JSON's
            // number range. Preserve its value without preventing recovery.
            if seq > MAX_CANONICAL_COUNTER {
                Value::String(seq.to_string())
            } else {
                Value::from(seq)
            }
        });
        let mut record = self.maintenance_record("cli.audit.reanchor", Risk::Admin, json!({}))?;
        record.insert("revision".into(), state.revision.into());
        record.insert("history_bytes".into(), history_len.into());
        record.insert("history_hash".into(), history_hash.into());
        record.insert(
            "break".into(),
            json!({
                "seq": break_seq,
                "reason": broken.code.as_str(),
                "offset": broken.offset,
            }),
        );
        let body = history.strip_suffix(b"\n").unwrap_or(history);
        let last_line = body
            .rsplit(|byte| *byte == b'\n')
            .next()
            .unwrap_or_default();
        let line = audit::seal_line(
            LineKind::Reanchor,
            seq,
            &audit::line_hash(last_line),
            record,
        )
        .map_err(|error| {
            before(NasError::precondition(format!(
                "Cannot seal the audit reanchor: {error}"
            )))
        })?;
        let mut append = Vec::new();
        if !history.is_empty() && !history.ends_with(b"\n") {
            append.push(b'\n');
        }
        append.extend_from_slice(line.as_bytes());
        append.push(b'\n');
        state
            .set_audit_anchor(Anchor {
                seq,
                offset: history_len,
                hash: audit::line_hash(line.as_bytes()),
                unconfirmed: append.clone(),
            })
            .map_err(before)?;
        files::persist_state(&self.profile_dir.join(STATE_FILE), &*state, self.faults)
            .map_err(before)?;
        files::append_audit_bytes(&audit_path, &append, snapshot.bytes.is_none(), self.faults)
            .map_err(|source| files::committed(state.revision, source))?;
        Ok(AuditReanchor { seq })
    }
}
