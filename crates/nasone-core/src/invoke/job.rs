//! Job transitions in the invoker (ADR-003 K18, K22, K25, K33, §6.2–6.5).
//!
//! The invoker owns the decision order of the three transitions and the
//! fields of a Job record that a capability must not choose: who started it
//! (`started_by`, `approval`), when (`started_at`, `finished_at` = the one
//! `now_eff` of the lock), under which request and revision, and the audit
//! `job: { id, event }`. A capability owns the domain: which resources a
//! start claims, its duration and effects, and the effects of a settlement
//! or a cancellation.
//!
//! Capabilities reach the backend only through a [`JobGuard`], a [`Txn`]
//! that forwards everything and checks the three Job calls:
//!
//! - [`Txn::start_job`] only from a Job-starting capability (`job` tag),
//!   once per commit, with claims re-verified in the same transaction
//!   (`resource_busy`), and with the invoker's own record fields;
//! - [`Txn::job_settlement`] only from `job.settle`, for its own Job, once;
//! - [`Txn::finish_job`] only from `job.settle`/`job.cancel`, for its own
//!   Job, once, with the phase the transition allows and the lock's
//!   `now_eff` as `finished_at`.

use serde_json::{Value, json};

use super::{Ctx, EffectiveTime};
use crate::audit::{AuditJob, JobEvent};
use crate::backend::{
    ApprovalRecord, AuditHead, AuditTailStatus, ConsumedNonce, JobKind, JobSettlement,
    LegacyAuditRecord, Txn, View,
};
use crate::domain::{
    AclAccess, AclEntry, Disk, Group, Job, JobApproval, JobPhase, JobRepair, Name, Pool, Principal,
    Revision, Share, ShareInput, ShareV2, Uid, User, Volume,
};
use crate::error::{ErrorCode, NasError, reason};
use crate::registry::{JOB_ID_FIELD, JOB_OUTPUT_FIELD, JobTransition};
use crate::token::{Caller, TokenKey};

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// `E_CONFLICT` / `resource_busy` for the running Job `holder` (ADR-003
/// §6.5): `details.job_id` is its id.
pub fn resource_busy(holder: &Job) -> NasError {
    NasError::conflict(format!(
        "the resource is claimed by running job {} (`{}`)",
        holder.id, holder.capability
    ))
    .with_detail("job_id", holder.id)
    .with_reason(reason::RESOURCE_BUSY)
    .with_hint(format!(
        "wait for job {id} and settle it (`nas job wait {id}`), or cancel it",
        id = holder.id
    ))
}

/// The busy check of ADR-003 §6.5: `Ok` when no `running` Job claims any of
/// `resources`, otherwise [`resource_busy`] naming the claimer with the
/// lowest id. Capabilities call it in `plan()` after the target lookup and
/// before any reference check (busy wins over `pool_in_use` /
/// `volume_in_use`), and again in `apply()` on the transaction; the invoker
/// re-checks the claims of a start on the same transaction.
pub fn ensure_unclaimed(view: &dyn View, resources: &[Uid]) -> Result<(), NasError> {
    match view.claiming_job(resources)? {
        Some(holder) => Err(resource_busy(holder)),
        None => Ok(()),
    }
}

/// `E_NOT_FOUND` for a Job id that is not (or no longer) retained.
pub(super) fn job_not_found(id: Uid) -> NasError {
    NasError::not_found(format!("job {id} not found"))
        .with_detail("id", id)
        .with_hint("finished jobs beyond the newest 256 are only in the audit log")
}

/// `E_PRECONDITION` / `job_running`: settle before the Job is due.
pub(super) fn job_running(job: &Job, eta_secs: u64) -> NasError {
    NasError::precondition(format!(
        "job {} is still running; it is due in {eta_secs} s",
        job.id
    ))
    .with_detail("id", job.id)
    .with_detail("eta_secs", eta_secs)
    .with_reason(reason::JOB_RUNNING)
    .with_hint(format!("wait with `nas job wait {}`", job.id))
}

/// `E_PRECONDITION` / `job_finished`: cancel of a finished or due Job.
pub(super) fn job_finished(job: &Job) -> NasError {
    let phase = serde_json::to_value(job.phase).unwrap_or(Value::Null);
    NasError::precondition(format!(
        "job {} can no longer be cancelled: it is finished or due",
        job.id
    ))
    .with_detail("id", job.id)
    .with_detail("phase", phase)
    .with_reason(reason::JOB_FINISHED)
    .with_hint(format!(
        "record its result with `nas job settle {}`",
        job.id
    ))
}

/// The Job id of a transition's validated input.
pub(super) fn job_id(input: &Value) -> Result<Uid, NasError> {
    input
        .get(JOB_ID_FIELD)
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            NasError::validation(format!("`{JOB_ID_FIELD}` must be a job id"))
                .with_detail("field", JOB_ID_FIELD)
        })
}

/// The reply `{ job }` of a transition answered without a commit.
pub(super) fn job_reply(job: &Job) -> Value {
    json!({ JOB_OUTPUT_FIELD: job })
}

/// What a transition does after the find and origin steps (ADR-003 §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shortcut {
    /// Run the capability and commit.
    Proceed,
    /// Reply with the record; no write, `revision` and audit unchanged.
    Unchanged,
}

/// Settle steps 2–3 and cancel steps 3–4 of ADR-003 §6.3, judged at the
/// lock's effective time (inclusive due time).
pub(super) fn shortcut(
    kind: JobTransition,
    job: &Job,
    time: &EffectiveTime,
) -> Result<Shortcut, NasError> {
    match (kind, job.phase) {
        (JobTransition::Settle, phase) if phase.is_terminal() => Ok(Shortcut::Unchanged),
        (JobTransition::Settle, _) => {
            if time.is_due(job.started_at, job.duration_secs)? {
                Ok(Shortcut::Proceed)
            } else {
                Err(job_running(
                    job,
                    time.eta_secs(job.started_at, job.duration_secs)?,
                ))
            }
        }
        (JobTransition::Cancel, JobPhase::Cancelled) => Ok(Shortcut::Unchanged),
        (JobTransition::Cancel, JobPhase::Succeeded | JobPhase::Failed) => Err(job_finished(job)),
        (JobTransition::Cancel, JobPhase::Running) => {
            if time.is_due(job.started_at, job.duration_secs)? {
                Err(job_finished(job))
            } else {
                Ok(Shortcut::Proceed)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Starting a Job from a capability
// ---------------------------------------------------------------------------

/// What a Job-starting capability decides about its Job (ADR-003 §6.1):
/// the primary resource, the claims (§6.5), the duration resolved once in
/// this lock ([`View::job_duration_secs`], §6.8) and the repair record.
///
/// [`start`](Self::start) allocates the id and stages the `running` record.
/// Under the invoker the record's other fields are the invoker's: the
/// registered capability id, the redacted input, `started_at` = the lock's
/// `now_eff`, the actual `Caller` and `Approval`, the request id and the
/// committing revision. The capability and input given here only serve
/// a transaction outside the invoker (capability unit tests).
#[derive(Debug, Clone, PartialEq)]
pub struct JobDraft {
    /// Capability id (`Self::SPEC.id`).
    pub capability: &'static str,
    /// Input as recorded (no secrets).
    pub input: Value,
    /// UID of the primary resource.
    pub target: Uid,
    /// UIDs claimed until the terminal commit.
    pub claims: Vec<Uid>,
    /// Simulated duration, whole seconds.
    pub duration_secs: u64,
    /// Repair record (`storage.pool.repair` only).
    pub repair: Option<JobRepair>,
}

impl JobDraft {
    /// Allocates the Job id, stages the `running` record with
    /// [`Txn::start_job`] and returns the record as staged (read back from
    /// `txn`). The caller stages the start effects in the same transaction.
    pub fn start(self, cx: &Ctx<'_>, txn: &mut dyn Txn) -> Result<Job, NasError> {
        let started_at = EffectiveTime::read(cx.clock, &*txn)?.now_eff;
        let started_rev = next_revision(txn.revision())?;
        let id = txn.allocate_uid()?;
        txn.start_job(Job {
            id,
            capability: self.capability.to_owned(),
            input: self.input,
            target: self.target,
            claims: self.claims,
            phase: JobPhase::Running,
            started_at,
            duration_secs: self.duration_secs,
            started_by: Caller {
                via: cx.actor.via,
                os_user: cx.actor.name.clone(),
            },
            start_request_id: cx.request_id.clone(),
            started_rev,
            approval: None,
            repair: self.repair,
            finished_at: None,
            finished_rev: None,
            progress_pct: None,
            error: None,
        })?;
        txn.job(id)?
            .cloned()
            .ok_or_else(|| NasError::internal(format!("job {id} was not staged")))
    }
}

fn next_revision(revision: Revision) -> Result<Revision, NasError> {
    revision
        .checked_add(1)
        .ok_or_else(|| NasError::state_corrupt("the state revision cannot be incremented"))
}

// ---------------------------------------------------------------------------
// The guarded transaction
// ---------------------------------------------------------------------------

/// The record fields the invoker owns for a start.
pub(super) struct StartRecord {
    pub capability: &'static str,
    pub input: Value,
    pub caller: Caller,
    pub request_id: String,
    pub approval: Option<JobApproval>,
}

/// Which Job calls a capability may make in this commit.
pub(super) enum Role {
    /// None: an ordinary write.
    Plain,
    /// One `start_job` (a Job-starting capability).
    Start(StartRecord),
    /// `job_settlement` (settle only) and one `finish_job`, both for `id`.
    Transition { kind: JobTransition, id: Uid },
}

/// A [`Txn`] that forwards to the backend's and checks the Job calls of
/// the capability running inside it (module docs).
///
/// Every `View` and `Txn` method is forwarded explicitly, so an override of
/// a provided method in the backend stays in effect. A method added to
/// either trait must be forwarded here too.
pub(super) struct JobGuard<'t> {
    inner: &'t mut dyn Txn,
    role: Role,
    now_eff: u64,
    settlement: Option<bool>,
    event: Option<AuditJob>,
}

fn misuse(what: impl Into<String>) -> NasError {
    NasError::internal(what)
}

impl<'t> JobGuard<'t> {
    pub(super) fn new(inner: &'t mut dyn Txn, role: Role, now_eff: u64) -> Self {
        Self {
            inner,
            role,
            now_eff,
            settlement: None,
            event: None,
        }
    }

    /// The audit `job` member of this commit. A start and a transition must
    /// have made their Job call; a plain write must not have one.
    pub(super) fn finish(self) -> Result<Option<AuditJob>, NasError> {
        match (&self.role, self.event) {
            (Role::Plain, _) => Ok(None),
            (Role::Start(r), None) => Err(misuse(format!(
                "`{}` is declared to start a Job but did not stage one",
                r.capability
            ))),
            (Role::Transition { kind, id }, None) => {
                Err(misuse(format!("`{}` did not finish job {id}", kind.id())))
            }
            (_, event) => Ok(event),
        }
    }
}

impl View for JobGuard<'_> {
    fn revision(&self) -> Revision {
        self.inner.revision()
    }
    fn shares(&self) -> &[Share] {
        self.inner.shares()
    }
    fn volume_exists(&self, name: &str) -> bool {
        self.inner.volume_exists(name)
    }
    fn schema_version(&self) -> u32 {
        self.inner.schema_version()
    }
    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        self.inner.shares_v2()
    }
    fn users(&self) -> Result<&[User], NasError> {
        self.inner.users()
    }
    fn groups(&self) -> Result<&[Group], NasError> {
        self.inner.groups()
    }
    fn principal_is_builtin(&self, principal: Principal) -> bool {
        self.inner.principal_is_builtin(principal)
    }
    fn share_acl(&self, share: Uid) -> Result<&[AclEntry], NasError> {
        self.inner.share_acl(share)
    }
    fn audit_head(&self) -> Result<&AuditHead, NasError> {
        self.inner.audit_head()
    }
    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        self.inner.audit_tail_status()
    }
    fn audit_bytes(&self) -> Result<Vec<u8>, NasError> {
        self.inner.audit_bytes()
    }
    fn legacy_audit(&self) -> Result<Option<LegacyAuditRecord>, NasError> {
        self.inner.legacy_audit()
    }
    fn time_floor(&self) -> Result<u64, NasError> {
        self.inner.time_floor()
    }
    fn key_generation(&self) -> Result<u64, NasError> {
        self.inner.key_generation()
    }
    fn token_key(&self) -> Result<TokenKey, NasError> {
        self.inner.token_key()
    }
    fn consumed_nonce(&self, nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        self.inner.consumed_nonce(nonce)
    }
    fn approval(&self, nonce: &str) -> Result<Option<&ApprovalRecord>, NasError> {
        self.inner.approval(nonce)
    }
    fn disks(&self) -> Result<&[Disk], NasError> {
        self.inner.disks()
    }
    fn pools(&self) -> Result<&[Pool], NasError> {
        self.inner.pools()
    }
    fn volumes(&self) -> Result<&[Volume], NasError> {
        self.inner.volumes()
    }
    fn disk(&self, id: &str) -> Result<Option<&Disk>, NasError> {
        self.inner.disk(id)
    }
    fn disk_by_uid(&self, uid: Uid) -> Result<Option<&Disk>, NasError> {
        self.inner.disk_by_uid(uid)
    }
    fn pool(&self, name: &str) -> Result<Option<&Pool>, NasError> {
        self.inner.pool(name)
    }
    fn pool_by_uid(&self, uid: Uid) -> Result<Option<&Pool>, NasError> {
        self.inner.pool_by_uid(uid)
    }
    fn volume(&self, name: &str) -> Result<Option<&Volume>, NasError> {
        self.inner.volume(name)
    }
    fn volume_by_uid(&self, uid: Uid) -> Result<Option<&Volume>, NasError> {
        self.inner.volume_by_uid(uid)
    }
    fn jobs(&self) -> Result<&[Job], NasError> {
        self.inner.jobs()
    }
    fn job(&self, id: Uid) -> Result<Option<&Job>, NasError> {
        self.inner.job(id)
    }
    fn claiming_job(&self, resources: &[Uid]) -> Result<Option<&Job>, NasError> {
        self.inner.claiming_job(resources)
    }
    fn job_duration_secs(&self, kind: JobKind) -> Result<u64, NasError> {
        self.inner.job_duration_secs(kind)
    }
}

impl Txn for JobGuard<'_> {
    fn create_share(&mut self, share: Share) -> Result<(), NasError> {
        self.inner.create_share(share)
    }
    fn create_share_v2(&mut self, input: ShareInput) -> Result<ShareV2, NasError> {
        self.inner.create_share_v2(input)
    }
    fn update_share(&mut self, uid: Uid, description: Option<String>) -> Result<ShareV2, NasError> {
        self.inner.update_share(uid, description)
    }
    fn delete_share(&mut self, uid: Uid) -> Result<(), NasError> {
        self.inner.delete_share(uid)
    }
    fn create_user(&mut self, name: Name, description: Option<String>) -> Result<User, NasError> {
        self.inner.create_user(name, description)
    }
    fn delete_user(&mut self, uid: Uid) -> Result<(), NasError> {
        self.inner.delete_user(uid)
    }
    fn set_user_password_metadata(&mut self, uid: Uid, changed_at: u64) -> Result<User, NasError> {
        self.inner.set_user_password_metadata(uid, changed_at)
    }
    fn create_group(&mut self, name: Name, description: Option<String>) -> Result<Group, NasError> {
        self.inner.create_group(name, description)
    }
    fn delete_group(&mut self, uid: Uid) -> Result<(), NasError> {
        self.inner.delete_group(uid)
    }
    fn set_group_member(&mut self, group: Uid, user: Uid, present: bool) -> Result<(), NasError> {
        self.inner.set_group_member(group, user, present)
    }
    fn set_share_permission(
        &mut self,
        share: Uid,
        principal: Principal,
        access: Option<AclAccess>,
    ) -> Result<(), NasError> {
        self.inner.set_share_permission(share, principal, access)
    }
    fn consume_nonce(&mut self, consumed: ConsumedNonce) -> Result<(), NasError> {
        self.inner.consume_nonce(consumed)
    }
    fn record_approval(&mut self, approval: ApprovalRecord) -> Result<(), NasError> {
        self.inner.record_approval(approval)
    }
    fn advance_time_floor(&mut self, now: u64) -> Result<(), NasError> {
        self.inner.advance_time_floor(now)
    }
    fn allocate_uid(&mut self) -> Result<Uid, NasError> {
        self.inner.allocate_uid()
    }
    fn update_disk(&mut self, disk: Disk) -> Result<(), NasError> {
        self.inner.update_disk(disk)
    }
    fn create_pool(&mut self, pool: Pool) -> Result<(), NasError> {
        self.inner.create_pool(pool)
    }
    fn update_pool(&mut self, pool: Pool) -> Result<(), NasError> {
        self.inner.update_pool(pool)
    }
    fn delete_pool(&mut self, uid: Uid) -> Result<(), NasError> {
        self.inner.delete_pool(uid)
    }
    fn create_volume(&mut self, volume: Volume) -> Result<(), NasError> {
        self.inner.create_volume(volume)
    }
    fn delete_volume(&mut self, uid: Uid) -> Result<(), NasError> {
        self.inner.delete_volume(uid)
    }

    fn start_job(&mut self, job: Job) -> Result<(), NasError> {
        let Role::Start(record) = &self.role else {
            return Err(misuse(
                "only a capability tagged `job` may start a Job (ADR-003 K29)",
            ));
        };
        if self.event.is_some() {
            return Err(misuse(format!(
                "`{}` may start one Job per commit",
                record.capability
            )));
        }
        // ADR-003 §6.5: the claims are re-verified on this transaction, so
        // two starts on one resource cannot both commit.
        ensure_unclaimed(&*self.inner, &job.claims)?;
        if self.inner.job(job.id)?.is_some() {
            return Err(misuse(format!("job id {} is already in use", job.id)));
        }
        let id = job.id;
        let started_rev = next_revision(self.inner.revision())?;
        self.inner.start_job(Job {
            id,
            capability: record.capability.to_owned(),
            input: record.input.clone(),
            target: job.target,
            claims: job.claims,
            phase: JobPhase::Running,
            started_at: self.now_eff,
            duration_secs: job.duration_secs,
            started_by: record.caller.clone(),
            start_request_id: record.request_id.clone(),
            started_rev,
            approval: record.approval.clone(),
            repair: job.repair,
            finished_at: None,
            finished_rev: None,
            progress_pct: None,
            error: None,
        })?;
        self.event = Some(AuditJob {
            id,
            event: JobEvent::Started,
        });
        Ok(())
    }

    fn job_settlement(&mut self, id: Uid) -> Result<JobSettlement, NasError> {
        match self.role {
            Role::Transition {
                kind: JobTransition::Settle,
                id: own,
            } if own == id && self.settlement.is_none() && self.event.is_none() => {}
            _ => {
                return Err(misuse(format!(
                    "only `job.settle` may obtain the result of job {id}, once"
                )));
            }
        }
        let settlement = self.inner.job_settlement(id)?;
        self.settlement = Some(matches!(settlement, JobSettlement::Succeeded));
        Ok(settlement)
    }

    fn finish_job(
        &mut self,
        id: Uid,
        phase: JobPhase,
        _finished_at: u64,
        error: Option<NasError>,
    ) -> Result<Job, NasError> {
        let Role::Transition { kind, id: own } = self.role else {
            return Err(misuse(
                "only `job.settle` and `job.cancel` may finish a Job",
            ));
        };
        if own != id || self.event.is_some() {
            return Err(misuse(format!(
                "`{}` may finish only its own job {own}, once",
                kind.id()
            )));
        }
        let allowed = match (kind, self.settlement) {
            (JobTransition::Cancel, None) => phase == JobPhase::Cancelled,
            (JobTransition::Settle, Some(true)) => phase == JobPhase::Succeeded,
            (JobTransition::Settle, Some(false)) => phase == JobPhase::Failed,
            _ => false,
        };
        if !allowed {
            return Err(misuse(format!(
                "`{}` may not finish job {id} as {phase:?}",
                kind.id()
            )));
        }
        // ADR-003 K33: the terminal time is the lock's effective time.
        let job = self.inner.finish_job(id, phase, self.now_eff, error)?;
        if job.phase != phase || job.finished_at != Some(self.now_eff) {
            return Err(NasError::new(
                ErrorCode::Internal,
                format!("the backend did not stage job {id} as {phase:?}"),
            ));
        }
        let event = match phase {
            JobPhase::Succeeded => JobEvent::Succeeded,
            JobPhase::Failed => JobEvent::Failed,
            JobPhase::Cancelled => JobEvent::Cancelled,
            JobPhase::Running => unreachable!("checked above"),
        };
        self.event = Some(AuditJob { id, event });
        Ok(job)
    }
}
