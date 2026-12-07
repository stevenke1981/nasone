use std::fs::File;
use std::path::Path;

use serde::Serialize;

use nasone_core::audit::{self, Anchor, LineKind, VerifyStatus};
use nasone_core::backend::{
    AuditReanchor, AuditReanchorPreview, AuditRepair, Refusal, RefusalOutcome, V2WriteAttempt,
    V2WriteDecision, V2WriteOutcome, WriteError,
};
use nasone_core::canon::sha256_hex;
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::AUDIT_FILE;
use nasone_core::registry::Risk;
use serde_json::{Map, Value, json};

use crate::MockBackend;
use crate::fault::Point;
use crate::files::{self, LockMode, STATE_FILE};
use crate::job_txn::verify_job_commit;
use crate::state::{
    ChainedProfile, ChainedSchema, ChainedState, LoadError, v2::MAX_CANONICAL_COUNTER,
};
use crate::view::{AuditSnapshot, ChainedView, LockedProfile, StorageLayout};

impl MockBackend {
    fn lock_chained(&self, schema: ChainedSchema) -> Result<(File, ChainedProfile), NasError> {
        let lock = files::lock_existing(&self.profile_dir, LockMode::Exclusive, self.faults)?;
        let state = schema.load(&self.profile_dir.join(STATE_FILE))?;
        Ok((lock, state))
    }

    pub(crate) fn execute_chained(
        &self,
        schema: ChainedSchema,
        attempt: V2WriteAttempt<'_>,
    ) -> Result<V2WriteOutcome, WriteError> {
        let (_lock, state) = self.lock_chained(schema).map_err(WriteError::Uncommitted)?;
        match state {
            ChainedProfile::V2(mut state) => {
                self.execute_staged(&mut state, attempt, |state, _| {
                    if !state.valid_token_records(false) {
                        return Err(NasError::precondition(
                            "Invalid staged nonce or approval records.",
                        ));
                    }
                    Ok(())
                })
            }
            ChainedProfile::V3(mut state) => {
                self.execute_staged(&mut state, attempt, |state, path| {
                    state.validate(path).map_err(LoadError::into_error)
                })
            }
        }
    }

    fn execute_staged<S: StorageLayout + Serialize>(
        &self,
        staged: &mut ChainedState<S>,
        attempt: V2WriteAttempt<'_>,
        validate: impl FnOnce(&ChainedState<S>, &Path) -> Result<(), NasError>,
    ) -> Result<V2WriteOutcome, WriteError> {
        let before = WriteError::Uncommitted;
        let anchor = staged.audit_anchor();
        let audit_path = self.profile_dir.join(AUDIT_FILE);
        let snapshot = AuditSnapshot::load(&audit_path, &anchor).map_err(before)?;
        let locked = Some(LockedProfile {
            path: &self.profile_dir,
            faults: self.faults,
            audit: Some(&snapshot),
        });
        let revision = staged.revision;
        let (decision, job_event) = match attempt {
            V2WriteAttempt::DryRun(plan) => {
                plan(&ChainedView::new(&*staged, locked)).map_err(before)?;
                return Ok(V2WriteOutcome::Planned(revision));
            }
            V2WriteAttempt::Commit(decide) => {
                if let Some(broken) = snapshot.tail.broken.as_ref() {
                    return Err(before(broken.to_error()));
                }
                let mut txn = ChainedView::new(&mut *staged, locked);
                let decision = decide(&mut txn).map_err(before)?;
                (decision, txn.job_event)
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
        verify_job_commit(job_event, kind, &record, staged.time_floor).map_err(before)?;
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
        let state_path = self.profile_dir.join(STATE_FILE);
        validate(staged, &state_path).map_err(before)?;

        // State replacement is the commit point. The lock stays held through
        // the append so a later transaction can recover any missing suffix.
        files::persist_state(&state_path, staged, self.faults).map_err(before)?;
        files::append_audit_bytes(
            &audit_path,
            &sealed.append,
            snapshot.bytes.is_none(),
            self.faults,
        )
        .map_err(|source| files::committed(revision, source))?;
        Ok(V2WriteOutcome::Committed(revision))
    }

    pub(crate) fn record_refusal(
        &self,
        schema: ChainedSchema,
        refusal: &Refusal,
    ) -> RefusalOutcome {
        let (_lock, state) = match self.lock_chained(schema) {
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
        let (revision, anchor) = match state {
            ChainedProfile::V2(state) => (state.revision, state.audit_anchor()),
            ChainedProfile::V3(state) => (state.revision, state.audit_anchor()),
        };
        let bytes = match files::read_audit_bytes(&self.profile_dir.join(AUDIT_FILE)) {
            Ok(bytes) => bytes,
            Err(error) => return RefusalOutcome::NotRecorded(error),
        };
        self.append_locked_refusal(
            revision,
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

    pub(crate) fn repair(&self, schema: ChainedSchema) -> Result<AuditRepair, WriteError> {
        let before = WriteError::Uncommitted;
        let (_lock, state) = self.lock_chained(schema).map_err(before)?;
        let anchor = match state {
            ChainedProfile::V2(state) => state.audit_anchor(),
            ChainedProfile::V3(state) => state.audit_anchor(),
        };
        let audit_path = self.profile_dir.join(AUDIT_FILE);
        let bytes = files::read_audit_bytes(&audit_path).map_err(before)?;
        let missing = audit::repair_bytes(bytes.as_deref().unwrap_or_default(), &anchor)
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

    pub(crate) fn reanchor(
        &self,
        preview: Option<&AuditReanchorPreview>,
    ) -> Result<AuditReanchor, WriteError> {
        let schema = if preview.is_some() {
            ChainedSchema::Either
        } else {
            ChainedSchema::V2
        };
        let (_lock, state) = self.lock_chained(schema).map_err(WriteError::Uncommitted)?;
        match state {
            ChainedProfile::V2(state) => self.reanchor_locked(*state, preview),
            ChainedProfile::V3(state) => self.reanchor_locked(*state, preview),
        }
    }

    fn reanchor_locked<S: Serialize>(
        &self,
        mut state: ChainedState<S>,
        preview: Option<&AuditReanchorPreview>,
    ) -> Result<AuditReanchor, WriteError> {
        let before = WriteError::Uncommitted;
        let audit_path = self.profile_dir.join(AUDIT_FILE);
        let anchor = state.audit_anchor();
        let snapshot = AuditSnapshot::load(&audit_path, &anchor).map_err(before)?;
        if preview.is_some_and(|preview| {
            !preview.matches(
                state.schema_version(),
                &state.audit_head,
                snapshot.bytes.as_deref(),
            )
        }) {
            return Err(before(
                NasError::precondition("The audit snapshot changed after confirmation.")
                    .with_hint("Run `nas audit reanchor` again to review the current break."),
            ));
        }
        let report = audit::verify_chain(snapshot.bytes(), &anchor);
        let owed = !snapshot.tail.missing.is_empty();
        if report.status == VerifyStatus::PendingTail || (owed && preview.is_none()) {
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
        let completed = if owed {
            // A checked recovery can acknowledge an older break and replay
            // exact committed bytes together. Bind the row to that complete
            // prefix, and verify that it contains the break the operator saw.
            let bytes = [snapshot.bytes(), &snapshot.tail.missing].concat();
            if audit::verify_chain(&bytes, &anchor).first_break.as_ref() != Some(&broken) {
                return Err(before(NasError::precondition(
                    "The audit break changed after completing the pending history.",
                )));
            }
            Some(bytes)
        } else {
            None
        };
        let history = completed.as_deref().unwrap_or_else(|| snapshot.bytes());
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
        let (head, append) = if owed {
            // The stored tail ends at the old anchor. Continue from its
            // sequence and hash so the old block and new row replay together.
            files::next_counter(anchor.seq, "Audit sequence").map_err(before)?;
            let sealed =
                audit::commit_append(snapshot.bytes(), &anchor, LineKind::Reanchor, record)
                    .map_err(|error| before(error.to_error()))?;
            (sealed.head, sealed.append)
        } else {
            let legacy_lines = report.legacy.map_or(0, |legacy| legacy.lines);
            let physical_seq = report.physical_lines.saturating_sub(legacy_lines);
            let seq = files::next_counter(state.audit_head.seq.max(physical_seq), "Audit sequence")
                .map_err(before)?;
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
            let head = Anchor {
                seq,
                offset: history_len,
                hash: audit::line_hash(line.as_bytes()),
                unconfirmed: append.clone(),
            };
            (head, append)
        };
        let seq = head.seq;
        state.set_audit_anchor(head).map_err(before)?;
        files::persist_state(&self.profile_dir.join(STATE_FILE), &state, self.faults)
            .map_err(before)?;
        files::append_audit_bytes(&audit_path, &append, snapshot.bytes.is_none(), self.faults)
            .map_err(|source| files::committed(state.revision, source))?;
        Ok(AuditReanchor { seq })
    }
}
