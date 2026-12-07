use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

pub use crate::domain::StateProbe;
use crate::domain::{
    AclAccess, AclEntry, Group, Name, Principal, Revision, Share, ShareInput, ShareV2, Uid, User,
};
use crate::error::{ErrorCode, NasError, reason, reasons_for};
use crate::invoke::{Actor, Via, format_rfc3339_ms};
use crate::registry::{CapabilityKind, RegisteredCapability};
use crate::token::{Caller, TokenKey};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendInfo {
    pub kind: &'static str,
    pub simulated: bool,
    pub supported: &'static [&'static str],
}

/// The committed audit anchor, independent of the state revision.
///
/// Counters that enter c1 canonical JSON, including `seq`, are limited to
/// 2^53 - 1 by the audit format.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AuditHead {
    /// Sequence number of the newest committed audit line.
    pub seq: u64,
    /// Lowercase hex SHA-256 of that line without its terminating LF.
    pub hash: String,
    /// Offset in bytes at which the unconfirmed block begins in the audit log.
    pub offset: u64,
    /// Exact UTF-8 bytes of the committed block, including line-ending LF and,
    /// if needed, the leading LF that separates an earlier incomplete line.
    ///
    /// Keep the original bytes even when the disk contains only a prefix,
    /// including when that prefix ends in the middle of a UTF-8 character.
    /// Recovery compares bytes at `offset` to find the suffix to append.
    pub unconfirmed: String,
}

/// Audit history recorded when a profile was migrated from v1.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LegacyAuditRecord {
    /// Length of the original v1 prefix in bytes, before any separator LF.
    pub bytes: u64,
    /// Lowercase hex SHA-256 of the original v1 prefix.
    pub hash: String,
    /// Number of legacy lines, including an unterminated final line.
    pub lines: u64,
    /// Whether the nonempty v1 prefix lacked a terminating LF.
    pub missing_lf: bool,
    /// Inclusive ranges of revisions absent at migration time.
    pub missing_revisions: Vec<RevisionRange>,
}

/// An inclusive range of state revisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionRange {
    pub from: Revision,
    pub to: Revision,
}

/// Read-only classification of the audit tail in the selected snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditTailStatus {
    Valid,
    Pending,
    Broken,
}

/// Result of replaying bytes that already belong to a committed audit anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditRepair {
    Unchanged,
    Repaired { bytes: u64 },
}

/// Sequence of the new audited anchor after an operator acknowledges a break.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditReanchor {
    pub seq: u64,
}

/// A used nonce and the time at which its token expires.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumedNonce {
    /// Lowercase hex encoding of the token's 128-bit nonce.
    pub nonce: String,
    /// Expiry in Unix seconds.
    pub exp: u64,
}

/// A human approval recorded for a specific token, without the token itself.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    /// Lowercase hex SHA-256 of the full token string.
    pub token_digest: String,
    /// Lowercase hex encoding of the token's 128-bit nonce.
    pub nonce: String,
    /// Key generation authenticated by the token.
    pub kg: u64,
    pub approved_by: String,
    /// Approval time in Unix seconds.
    pub approved_at: u64,
    /// Expiry in Unix seconds.
    pub exp: u64,
}

impl ApprovalRecord {
    /// Checks the record against an authenticated token and the effective time.
    #[must_use]
    pub fn matches_token(&self, token_digest: &str, nonce: &str, kg: u64, now: u64) -> bool {
        self.kg == kg && self.nonce == nonce && self.token_digest == token_digest && now < self.exp
    }
}

/// The error for a healthy v1 profile when a request requires v2 state.
pub fn v1_migration_required() -> NasError {
    NasError::state_version("State schema version 1 is older than required version 2.")
        .with_detail("direction", "older")
        .with_detail("found", 1)
        .with_detail("supported", 2)
        .with_hint("Run `nas migrate` to upgrade the profile.")
}

fn v2_unsupported() -> NasError {
    NasError::unsupported("This backend does not implement this v2 operation.")
}

fn v2_unavailable(schema_version: u32) -> NasError {
    if schema_version == 1 {
        v1_migration_required()
    } else {
        v2_unsupported()
    }
}

/// Read-only access to one loaded revision.
pub trait View {
    fn revision(&self) -> Revision;
    /// The original share projection, including reads of an unupgraded profile.
    fn shares(&self) -> &[Share];
    fn volume_exists(&self, name: &str) -> bool;

    /// Schema version of the loaded state. First-batch views default to v1.
    fn schema_version(&self) -> u32 {
        1
    }

    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    fn users(&self) -> Result<&[User], NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    fn groups(&self) -> Result<&[Group], NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Whether this existing UID identifies a built-in user or group.
    ///
    /// Backends with protected seed principals override this for their snapshot.
    /// Names alone do not identify a built-in principal.
    fn principal_is_builtin(&self, _principal: Principal) -> bool {
        false
    }

    /// Entries for an existing share. A missing UID returns `E_NOT_FOUND`.
    fn share_acl(&self, _share: Uid) -> Result<&[AclEntry], NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    fn audit_head(&self) -> Result<&AuditHead, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// The exact audit bytes from the locked snapshot used for verification.
    /// Missing or unreadable history is an error.
    fn audit_bytes(&self) -> Result<Vec<u8>, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Returns the migration record from this snapshot. A profile initialized
    /// directly as v2 has no migration record. Current audit bytes are checked
    /// separately.
    fn legacy_audit(&self) -> Result<Option<LegacyAuditRecord>, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Lower bound on effective time, in Unix seconds.
    fn time_floor(&self) -> Result<u64, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Expected generation of the protected key in the loaded state.
    fn key_generation(&self) -> Result<u64, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Reads the protected key for this profile within the selected locked
    /// snapshot. Verify platform support, protection and generation before
    /// returning it. A preview can use the owned key to sign after unlocking.
    fn token_key(&self) -> Result<TokenKey, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Looks up a nonce in the snapshot's current key generation.
    fn consumed_nonce(&self, _nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Looks up a ledger record by nonce. Check digest, generation and expiry
    /// on the returned record before authorizing an operation.
    fn approval(&self, _nonce: &str) -> Result<Option<&ApprovalRecord>, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }
}

/// Changes staged in memory until the backend commits the transaction.
pub trait Txn: View {
    /// Stages a share on an existing volume.
    ///
    /// A matching [`ShareName::comparison_key`](crate::domain::ShareName::comparison_key)
    /// returns `E_ALREADY_EXISTS`.
    fn create_share(&mut self, share: Share) -> Result<(), NasError>;

    /// Stages a share with a freshly allocated UID from the profile counter.
    fn create_share_v2(&mut self, _input: ShareInput) -> Result<ShareV2, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Changes only the share description.
    fn update_share(
        &mut self,
        _uid: Uid,
        _description: Option<String>,
    ) -> Result<ShareV2, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages removal of a share and its ACL.
    fn delete_share(&mut self, _uid: Uid) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages a user with a new UID, an unset password and no memberships.
    fn create_user(&mut self, _name: Name, _description: Option<String>) -> Result<User, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages removal of a user, memberships and ACL references. Protect
    /// built-in users with `E_PRECONDITION`.
    fn delete_user(&mut self, _uid: Uid) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Marks the simulated password as set and records the change time in
    /// Unix seconds. The backend receives metadata only.
    fn set_user_password_metadata(
        &mut self,
        _uid: Uid,
        _changed_at: u64,
    ) -> Result<User, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages an empty group with a new UID from the profile counter.
    fn create_group(
        &mut self,
        _name: Name,
        _description: Option<String>,
    ) -> Result<Group, NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages removal of a group and its ACL references. Protect built-in
    /// groups with `E_PRECONDITION`.
    fn delete_group(&mut self, _uid: Uid) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Idempotently adds or removes membership of an existing user and group.
    fn set_group_member(
        &mut self,
        _group: Uid,
        _user: Uid,
        _present: bool,
    ) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Sets or removes one ACL entry for an existing share and principal.
    fn set_share_permission(
        &mut self,
        _share: Uid,
        _principal: Principal,
        _access: Option<AclAccess>,
    ) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages consumption and removal of the nonce's ledger approval in the
    /// same transaction. A replay must fail without changing either record.
    fn consume_nonce(&mut self, _consumed: ConsumedNonce) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages an approval for an unconsumed nonce in the current generation.
    /// The caller checks for an existing matching approval under the same
    /// lock and returns an unchanged outcome on duplicate approval. Reject a
    /// conflicting record for the same nonce.
    fn record_approval(&mut self, _approval: ApprovalRecord) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }

    /// Stages the monotonic time floor and prunes nonce and approval records
    /// whose expiry has passed at that effective time. Both changes become
    /// visible together only if the transaction commits.
    fn advance_time_floor(&mut self, _now: u64) -> Result<(), NasError> {
        Err(v2_unavailable(self.schema_version()))
    }
}

/// Work to perform once the backend has the exclusive lock and fresh state.
///
/// Callbacks run at most once, synchronously under the lock. They must work
/// through the supplied view or transaction and avoid reentering the backend.
pub enum WriteAttempt<'a> {
    /// Plans against the loaded revision using read-only access.
    DryRun(&'a mut dyn FnMut(&dyn View) -> Result<(), NasError>),
    Commit {
        /// Replans, stages the changes, and prepares the response before commit.
        apply: &'a mut dyn FnMut(&mut dyn Txn) -> Result<(), NasError>,
        /// Produces one audit object for the committed revision. The backend
        /// appends it to the audit log before releasing the lock.
        audit: &'a mut dyn FnMut(Revision) -> Result<Map<String, Value>, NasError>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The revision used to generate a dry-run plan.
    Planned(Revision),
    /// The new revision after the write and audit append succeed.
    Committed(Revision),
}

#[derive(Debug)]
pub enum WriteError {
    /// A failure before the new state was committed.
    Uncommitted(NasError),
    /// Audit or another follow-up step failed after the state was committed.
    /// Report the revision with `E_PARTIAL` and never retry the write
    /// automatically.
    Committed {
        revision: Revision,
        source: NasError,
    },
}

/// Information from a validated capability request used to record a refusal.
#[derive(Clone, Copy)]
pub struct RefusalContext<'a> {
    pub unix_ms: u64,
    pub request_id: &'a str,
    pub actor: &'a Actor,
    pub caller: &'a Caller,
    pub profile: &'a str,
    pub capability: &'a RegisteredCapability,
    pub dry_run: bool,
    /// Capability input after removing transport fields.
    pub input: &'a Value,
}

/// An eligible refusal and its redacted audit fields (ADR-002 §6.4).
///
/// A backend adds the current revision and chain fields under the lock.
pub struct Refusal {
    error: NasError,
    record: Map<String, Value>,
}

impl Refusal {
    /// Checks eligibility using the registered operation and keeps the original
    /// error in either outcome. The audit fields contain no raw transport
    /// data and redact the capability's secret inputs.
    pub fn new(context: RefusalContext<'_>, error: NasError) -> Result<Self, NasError> {
        let capability = context.capability;
        if context.dry_run
            || !capability.is_executable()
            || capability.kind() != CapabilityKind::Write
            || !capability.is_high_risk()
            || context.actor.via != context.caller.via
            || (capability.has_secret_input() && context.caller.via == Via::Mcp)
        {
            return Err(error);
        }

        let Some(reason) = refusal_reason(&error) else {
            return Err(error);
        };
        if capability.validate_input(context.input).is_err() {
            return Err(error);
        }

        let input = capability
            .fields()
            .iter()
            .filter_map(|field| {
                let value = context.input.get(&field.name)?;
                let value = if field.secret {
                    Value::from("[redacted]")
                } else {
                    value.clone()
                };
                Some((field.name.clone(), value))
            })
            .collect();
        let code = error.code.as_str();
        let record = Map::from_iter([
            ("ts".into(), format_rfc3339_ms(context.unix_ms).into()),
            ("request_id".into(), context.request_id.into()),
            ("actor".into(), json!(context.actor)),
            ("caller".into(), json!(context.caller)),
            ("profile".into(), context.profile.into()),
            ("capability".into(), capability.id().into()),
            ("risk".into(), capability.spec().risk.as_str().into()),
            ("dry_run".into(), false.into()),
            ("input".into(), Value::Object(input)),
            ("result".into(), json!({"ok": false, "code": code})),
            ("reason".into(), reason.into()),
        ]);
        Ok(Self { error, record })
    }

    /// The redacted fields before the backend adds revision and chain metadata.
    #[must_use]
    pub fn record(&self) -> &Map<String, Value> {
        &self.record
    }

    #[must_use]
    pub fn into_parts(self) -> (NasError, Map<String, Value>) {
        (self.error, self.record)
    }
}

fn refusal_reason(error: &NasError) -> Option<&str> {
    match error.code {
        ErrorCode::PermissionDenied
            if error.reason() != Some(reason::SECRET_INPUT_NOT_ALLOWED_VIA_MCP) =>
        {
            error.details.get("rule")?.as_str().filter(|rule| {
                matches!(
                    *rule,
                    "profile.max_risk" | "profile.deny" | "profile.allow" | "process.max_risk"
                )
            })
        }
        ErrorCode::ConfirmationRequired | ErrorCode::PlanInvalid | ErrorCode::PlanStale => error
            .reason()
            .filter(|value| reasons_for(error.code).contains(value)),
        _ => None,
    }
}

/// Whether the eligible refusal was appended.
#[derive(Debug)]
pub enum RefusalOutcome {
    Recorded,
    /// No eligible state exists, for example an uninitialized or v1 profile.
    Skipped,
    /// Keep the original refusal and add `W_REFUSAL_NOT_RECORDED` with the
    /// cause, including `audit_tail_pending` or `audit_chain_broken`.
    NotRecorded(NasError),
}

/// Audit kind for a normal state transaction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitKind {
    /// A capability change.
    Change,
    /// An approval ledger update.
    Approval,
}

/// A v2 write callback's decision under the exclusive lock.
pub enum V2WriteDecision {
    /// Atomically replace state after sealing these audit fields. The backend
    /// supplies the revision and chain fields before sealing.
    Commit {
        kind: CommitKind,
        audit: Map<String, Value>,
    },
    /// Discard all staged changes and leave both files unchanged.
    Unchanged,
    /// Discard all staged changes. Consider appending a refusal on the same lock.
    Refuse(Refusal),
}

/// Callbacks run once the backend has taken the exclusive lock and loaded a
/// healthy v2 snapshot. All calls must use the supplied view or transaction.
pub enum V2WriteAttempt<'a> {
    DryRun(&'a mut dyn FnMut(&dyn View) -> Result<(), NasError>),
    Commit(&'a mut dyn FnMut(&mut dyn Txn) -> Result<V2WriteDecision, NasError>),
}

#[derive(Debug)]
pub enum V2WriteOutcome {
    Planned(Revision),
    Committed(Revision),
    Unchanged(Revision),
    /// No state commit. Return the original refusal, with any audit warning.
    Refused {
        error: NasError,
        audit: RefusalOutcome,
    },
}

/// Synchronous access to the state for a selected profile.
pub trait Backend: Send + Sync {
    fn info(&self) -> BackendInfo;

    /// Reports whether the backend has enabled test fault injection.
    fn fault_injection_active(&self) -> bool {
        false
    }

    /// Probes state without creating or modifying any files.
    fn probe(&self) -> StateProbe;

    /// First-batch initializer. Creates state at revision zero without an
    /// audit entry. An existing state returns `E_ALREADY_EXISTS`.
    ///
    /// The v2 initializer in C2-01 handles the `chain_start` record, protected
    /// key creation and post-commit failures as `WriteError::Committed`.
    fn init(&self, seed: &str) -> Result<Revision, NasError>;

    /// Initializes a v2 profile at revision zero with a chain start and a
    /// protected key. After the state replacement, report a follow-up failure
    /// as [`WriteError::Committed`]. An existing state is never replaced.
    fn init_v2(&self, _seed: &str) -> Result<Revision, WriteError> {
        Err(WriteError::Uncommitted(v2_unsupported()))
    }

    /// Calls `f` once with a loaded view and leaves persistent state unchanged.
    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError>;

    /// Loads state under the exclusive lock. Dry-runs and failures before
    /// commit leave persistent state and audit unchanged. A successful commit
    /// increments the revision before appending audit, with the lock held
    /// through the append attempt.
    ///
    /// ```
    /// use nasone_core::backend::{Backend, WriteAttempt, WriteError, WriteOutcome};
    ///
    /// fn preview_revision(backend: &dyn Backend) -> Result<WriteOutcome, WriteError> {
    ///     backend.write(WriteAttempt::DryRun(&mut |_| Ok(())))
    /// }
    /// ```
    fn write(&self, attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError>;

    /// Calls `f` with a healthy v2 snapshot under the existing shared state
    /// lock. The audit observations belong to that snapshot. Leave all files
    /// unchanged and return an error if no consistent snapshot is available.
    fn read_locked(
        &self,
        _f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>,
    ) -> Result<(), NasError> {
        Err(v2_unsupported())
    }

    /// Runs a v2 preview or write under the existing exclusive state lock.
    ///
    /// Classify the audit tail without writing. A broken tail returns
    /// `E_PRECONDITION` with reason `audit_chain_broken` for a commit attempt
    /// without invoking its callback. A preview can still inspect pending or
    /// broken tails and never alters files. Invoke the selected callback at
    /// most once and leave persistent bytes unchanged if it returns an error.
    ///
    /// For a commit, stage the nonce, approval and time changes together with
    /// the resource changes. Seal the audit record and store its unconfirmed
    /// bytes in the new state before the atomic replacement. Keep holding the
    /// lock while appending the required suffix and new line. Report failures
    /// after replacement as `WriteError::Committed`.
    ///
    /// A refusal uses the same lock and the same eligibility and append rules
    /// as `append_refusal`. Discard any staged changes before considering it.
    fn write_v2(&self, _attempt: V2WriteAttempt<'_>) -> Result<V2WriteOutcome, WriteError> {
        Err(WriteError::Uncommitted(v2_unsupported()))
    }

    /// For an eligible refusal discovered before locking, validate the state
    /// and tail under the existing exclusive lock. Append only to an existing
    /// valid v2 chain. Leave the state, revision and anchor unchanged and never
    /// repair pending bytes or create files. Return the outcome independently
    /// of the original refusal.
    fn append_refusal(&self, _refusal: &Refusal) -> RefusalOutcome {
        RefusalOutcome::NotRecorded(v2_unsupported())
    }

    /// Under the existing exclusive lock, append only the missing suffix of
    /// already committed audit bytes. A valid tail needs no write, and a
    /// broken chain must be acknowledged before it can be reanchored.
    fn repair_audit(&self) -> Result<AuditRepair, WriteError> {
        Err(WriteError::Uncommitted(v2_unsupported()))
    }

    /// Recheck a broken chain under the existing exclusive lock and record
    /// its acknowledgment as a new anchor. The CLI obtains human
    /// confirmation before calling this maintenance entry point.
    fn reanchor_audit(&self) -> Result<AuditReanchor, WriteError> {
        Err(WriteError::Uncommitted(v2_unsupported()))
    }

    /// Rotates a v2 profile key under the existing exclusive state lock after
    /// approval by the CLI. Stages the protected next key before committing the
    /// new generation and clearing approvals and consumed nonces. A retry
    /// completes an already committed generation without advancing it again.
    fn rotate_key(&self) -> Result<Revision, WriteError> {
        Err(WriteError::Uncommitted(v2_unsupported()))
    }

    /// Upgrades a v1 profile under its existing exclusive lock, preserving
    /// the revision and the bytes of the legacy audit log.
    ///
    /// For an existing v2 profile, retry only the migration's audit repair
    /// and check the key. Only the initial migration may create a key.
    fn migrate(&self) -> Result<Revision, WriteError> {
        Err(WriteError::Uncommitted(v2_unsupported()))
    }
}

#[cfg(test)]
mod tests {
    use schemars::JsonSchema;

    use super::*;
    use crate::envelope::Plan;
    use crate::invoke::{ActorKind, Ctx};
    use crate::registry::{
        CapabilitySpec, Example, NoInput, Registry, Risk, Stability, WriteCapability,
    };

    struct LegacyState;

    impl View for LegacyState {
        fn revision(&self) -> Revision {
            7
        }

        fn shares(&self) -> &[Share] {
            &[]
        }

        fn volume_exists(&self, _name: &str) -> bool {
            false
        }
    }

    impl Txn for LegacyState {
        fn create_share(&mut self, _share: Share) -> Result<(), NasError> {
            unreachable!("the v2 default must not stage a legacy share")
        }
    }

    struct LegacyBackend;

    impl Backend for LegacyBackend {
        fn info(&self) -> BackendInfo {
            BackendInfo {
                kind: "test",
                simulated: true,
                supported: &[],
            }
        }

        fn probe(&self) -> StateProbe {
            StateProbe::Healthy {
                revision: LegacyState.revision(),
            }
        }

        fn init(&self, _seed: &str) -> Result<Revision, NasError> {
            unreachable!("the migration default must not initialize a profile")
        }

        fn read(
            &self,
            f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>,
        ) -> Result<(), NasError> {
            f(&LegacyState)
        }

        fn write(&self, _attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
            unreachable!("the v2 default must not call legacy write")
        }
    }

    #[test]
    fn legacy_traits_keep_working_and_v2_defaults_fail_closed() {
        let backend: &dyn Backend = &LegacyBackend;
        let check_older = |error: NasError| {
            assert_eq!(error.code, ErrorCode::StateVersion);
            assert_eq!(error.details["direction"], "older");
            assert!(error.hint.unwrap().contains("nas migrate"));
        };
        backend
            .read(&mut |view| {
                assert_eq!(view.revision(), 7);
                assert!(view.shares().is_empty());
                check_older(view.shares_v2().unwrap_err());
                check_older(view.approval("nonce").unwrap_err());
                check_older(view.consumed_nonce("nonce").unwrap_err());
                check_older(view.audit_head().unwrap_err());
                check_older(view.token_key().unwrap_err());
                Ok(())
            })
            .unwrap();
        let txn: &mut dyn Txn = &mut LegacyState;
        check_older(txn.advance_time_floor(100).unwrap_err());
        check_older(
            txn.consume_nonce(ConsumedNonce {
                nonce: "00112233445566778899aabbccddeeff".into(),
                exp: 100,
            })
            .unwrap_err(),
        );

        let error = backend
            .read_locked(&mut |_| panic!("an unlocked read is not a shared snapshot"))
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unsupported);
        assert!(matches!(
            backend.write_v2(V2WriteAttempt::Commit(&mut |_| panic!("must not stage a write"))),
            Err(WriteError::Uncommitted(error)) if error.code == ErrorCode::Unsupported
        ));
        assert!(matches!(
            backend.migrate(),
            Err(WriteError::Uncommitted(error)) if error.code == ErrorCode::Unsupported
        ));
    }

    #[test]
    fn audit_head_round_trip_preserves_offset_and_every_utf8_byte() {
        let block = "\n{\"seq\":4,\"name\":\"café\"}\n{\"seq\":5}\n";
        let head = AuditHead {
            seq: 5,
            hash: "a1".repeat(32),
            offset: 37,
            unconfirmed: block.into(),
        };
        let stored = serde_json::to_vec(&head).unwrap();
        let restored: AuditHead = serde_json::from_slice(&stored).unwrap();
        assert_eq!(restored, head);
        assert_eq!(restored.unconfirmed.as_bytes(), block.as_bytes());
        assert_eq!(restored.offset, 37);

        let end_of_partial_write = block.find('é').unwrap() + 1;
        let (prefix, suffix) = restored
            .unconfirmed
            .as_bytes()
            .split_at(end_of_partial_write);
        assert!(std::str::from_utf8(prefix).is_err());
        assert_eq!([prefix, suffix].concat(), block.as_bytes());
    }

    #[test]
    fn approval_matches_only_the_unexpired_authenticated_record() {
        let record = ApprovalRecord {
            token_digest: "ab".repeat(32),
            nonce: "ba".repeat(16),
            kg: 2,
            approved_by: "alex".into(),
            approved_at: 5,
            exp: 10,
        };
        assert!(record.matches_token(&record.token_digest, &record.nonce, 2, 9));
        for (digest, nonce, generation, now) in [
            (record.token_digest.as_str(), record.nonce.as_str(), 2, 10),
            (&"ff".repeat(32), record.nonce.as_str(), 2, 9),
            (record.token_digest.as_str(), &"00".repeat(16), 2, 9),
            (record.token_digest.as_str(), record.nonce.as_str(), 3, 9),
        ] {
            assert!(!record.matches_token(digest, nonce, generation, now));
        }
    }

    #[derive(Deserialize, JsonSchema)]
    #[serde(deny_unknown_fields)]
    struct PasswordInput {
        name: Name,
        #[schemars(extend("x-nasone-secret" = true))]
        password: String,
    }

    struct PasswordChange;

    impl WriteCapability for PasswordChange {
        type Input = PasswordInput;
        type Output = NoInput;

        const SPEC: CapabilitySpec = CapabilitySpec {
            id: "user.password.set",
            summary: "Updates password metadata.",
            description: "Tests refusal redaction for secret input.",
            risk: Risk::Admin,
            idempotent: false,
            stability: Stability::Stable,
            errors: &[],
            examples: &[Example {
                title: "Change password",
                args: r#"{"name":"admin"}"#,
                note: "",
            }],
            positional: &[],
            tags: &[],
        };

        fn plan(&self, _: &Ctx<'_>, _: &dyn View, input: &PasswordInput) -> Result<Plan, NasError> {
            assert!(!input.name.as_str().is_empty());
            assert!(!input.password.is_empty());
            unreachable!("refusal validation must not plan")
        }

        fn apply(
            &self,
            _: &Ctx<'_>,
            _: &mut dyn Txn,
            _: PasswordInput,
        ) -> Result<NoInput, NasError> {
            unreachable!("refusal validation must not apply")
        }
    }

    #[test]
    fn refusal_keeps_the_error_and_redacts_secret_input() {
        let mut registry = Registry::new();
        registry.register_write(PasswordChange).unwrap();
        let capability = registry.get("user.password.set").unwrap();
        let cli = Actor::new(ActorKind::Human, "alex", Via::Cli);
        let caller = Caller {
            via: Via::Cli,
            os_user: "alex".into(),
        };
        let input = json!({"name": "admin", "password": "secret-marker"});
        let context = RefusalContext {
            unix_ms: 50,
            request_id: "r1",
            actor: &cli,
            caller: &caller,
            profile: "default",
            capability,
            dry_run: false,
            input: &input,
        };
        let error = NasError::new(ErrorCode::ConfirmationRequired, "Token missing.")
            .with_reason(reason::TOKEN_MISSING);
        let refusal = Refusal::new(context, error.clone()).unwrap();
        assert_eq!(
            refusal.record()["input"],
            json!({"name": "admin", "password": "[redacted]"})
        );
        assert_eq!(
            refusal.record()["caller"],
            json!({"via": "cli", "os_user": "alex"})
        );
        assert_eq!(
            refusal.record()["result"]["code"],
            "E_CONFIRMATION_REQUIRED"
        );
        assert_eq!(refusal.record()["reason"], "token_missing");
        assert!(
            !serde_json::to_string(refusal.record())
                .unwrap()
                .contains("secret-marker")
        );
        assert!(matches!(
            LegacyBackend.append_refusal(&refusal),
            RefusalOutcome::NotRecorded(source) if source.code == ErrorCode::Unsupported
        ));
        assert_eq!(refusal.into_parts().0, error);

        let dry_run = RefusalContext {
            dry_run: true,
            ..context
        };
        let invalid = json!({"name": "../admin", "password": "secret-marker"});
        let invalid_input = RefusalContext {
            input: &invalid,
            ..context
        };
        let with_token =
            json!({"name": "admin", "password": "secret-marker", "confirm_token": "token-marker"});
        let input_transport = RefusalContext {
            input: &with_token,
            ..context
        };
        let mcp = Actor::new(ActorKind::Agent, "client", Via::Mcp);
        let mcp_caller = Caller {
            via: Via::Mcp,
            os_user: "alex".into(),
        };
        let secret_mcp = RefusalContext {
            actor: &mcp,
            caller: &mcp_caller,
            ..context
        };
        for context in [dry_run, invalid_input, input_transport, secret_mcp] {
            assert!(
                matches!(Refusal::new(context, error.clone()), Err(original) if original == error)
            );
        }

        let precondition = NasError::precondition("Missing key.").with_reason(reason::KEY_MISSING);
        assert!(Refusal::new(context, precondition).is_err());
        for rule in [
            "profile.max_risk",
            "profile.deny",
            "profile.allow",
            "process.max_risk",
        ] {
            let policy =
                NasError::new(ErrorCode::PermissionDenied, "Denied.").with_detail("rule", rule);
            assert_eq!(
                Refusal::new(context, policy).unwrap().record()["reason"],
                rule
            );
        }
        let non_policy = NasError::new(ErrorCode::PermissionDenied, "Denied.")
            .with_detail("rule", "unrecognized");
        assert!(Refusal::new(context, non_policy).is_err());
    }
}
