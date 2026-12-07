use nasone_core::audit::{AuditJob, JobEvent};
use nasone_core::backend::{ApprovalRecord, ConsumedNonce, JobSettlement, Txn, View, require_v3};
use nasone_core::domain::{
    AclAccess, AclEntry, Disk, Group, Job, JobPhase, Name, Pool, Principal, Share, ShareInput,
    ShareV2, Uid, User, Volume, names_equal,
};
use nasone_core::error::{ErrorCode, NasError, reason};

use crate::fault::Point;
use crate::files::next_counter;
use crate::job_txn::{StagedJobEvent, terminal_event, trim_terminal_jobs};
use crate::state::{ChainedState, StorageV3, v2::MAX_CANONICAL_COUNTER};
use crate::view::{ChainedView, StorageLayout};

impl<L: StorageLayout> Txn for ChainedView<'_, &mut ChainedState<L>> {
    fn create_share(&mut self, share: Share) -> Result<(), NasError> {
        self.create_share_v2(share).map(|_| ())
    }

    fn create_share_v2(&mut self, input: ShareInput) -> Result<ShareV2, NasError> {
        if self
            .state
            .shares
            .iter()
            .any(|share| same_name(&share.name, &input.name))
        {
            return Err(already_exists("Share", &input.name));
        }
        let volume = self
            .state
            .storage
            .volume_name(&input.volume)
            .ok_or_else(|| {
                NasError::not_found(format!("Volume `{}` does not exist.", input.volume))
            })?
            .to_owned();
        let share = ShareV2 {
            uid: self.state.allocate_uid()?,
            name: input.name,
            volume,
            description: input.description,
        };
        self.state.shares.push(share.clone());
        self.invalidate_share_projection();
        self.invalidate_acl_index();
        Ok(share)
    }

    fn update_share(&mut self, uid: Uid, description: Option<String>) -> Result<ShareV2, NasError> {
        let share = self
            .state
            .shares
            .iter_mut()
            .find(|share| share.uid == uid)
            .ok_or_else(|| missing("Share", uid))?;
        share.description = description;
        let updated = share.clone();
        self.invalidate_share_projection();
        Ok(updated)
    }

    fn delete_share(&mut self, uid: Uid) -> Result<(), NasError> {
        let position = self
            .state
            .shares
            .iter()
            .position(|share| share.uid == uid)
            .ok_or_else(|| missing("Share", uid))?;
        self.state.shares.remove(position);
        self.state.permissions.retain(|acl| acl.share_uid != uid);
        self.invalidate_share_projection();
        self.invalidate_acl_index();
        Ok(())
    }

    fn create_user(&mut self, name: Name, description: Option<String>) -> Result<User, NasError> {
        if self
            .state
            .users
            .iter()
            .any(|user| same_name(&user.name, &name))
        {
            return Err(already_exists("User", &name));
        }
        let user = User {
            uid: self.state.allocate_uid()?,
            name,
            description,
            password_set: false,
            password_changed_at: None,
        };
        self.state.users.push(user.clone());
        Ok(user)
    }

    fn delete_user(&mut self, uid: Uid) -> Result<(), NasError> {
        let principal = Principal::User(uid);
        if self.principal_is_builtin(principal) {
            return Err(NasError::precondition("Built-in users cannot be deleted."));
        }
        let position = self
            .state
            .users
            .iter()
            .position(|user| user.uid == uid)
            .ok_or_else(|| missing("User", uid))?;
        self.state.users.remove(position);
        for group in &mut self.state.groups {
            group.members.retain(|member| *member != uid);
        }
        self.remove_acl_principal(principal);
        Ok(())
    }

    fn set_user_password_metadata(&mut self, uid: Uid, changed_at: u64) -> Result<User, NasError> {
        let user = self
            .state
            .users
            .iter_mut()
            .find(|user| user.uid == uid)
            .ok_or_else(|| missing("User", uid))?;
        check_time(changed_at)?;
        user.password_set = true;
        user.password_changed_at = Some(changed_at);
        Ok(user.clone())
    }

    fn create_group(&mut self, name: Name, description: Option<String>) -> Result<Group, NasError> {
        if self
            .state
            .groups
            .iter()
            .any(|group| same_name(&group.name, &name))
        {
            return Err(already_exists("Group", &name));
        }
        let group = Group {
            uid: self.state.allocate_uid()?,
            name,
            description,
            members: Vec::new(),
        };
        self.state.groups.push(group.clone());
        Ok(group)
    }

    fn delete_group(&mut self, uid: Uid) -> Result<(), NasError> {
        let principal = Principal::Group(uid);
        if self.principal_is_builtin(principal) {
            return Err(NasError::precondition("Built-in groups cannot be deleted."));
        }
        let position = self
            .state
            .groups
            .iter()
            .position(|group| group.uid == uid)
            .ok_or_else(|| missing("Group", uid))?;
        self.state.groups.remove(position);
        self.remove_acl_principal(principal);
        Ok(())
    }

    fn set_group_member(&mut self, group: Uid, user: Uid, present: bool) -> Result<(), NasError> {
        if !self.state.users.iter().any(|entry| entry.uid == user) {
            return Err(missing("User", user));
        }
        let group = self
            .state
            .groups
            .iter_mut()
            .find(|entry| entry.uid == group)
            .ok_or_else(|| missing("Group", group))?;
        match group.members.iter().position(|member| *member == user) {
            Some(index) if !present => {
                group.members.remove(index);
            }
            None if present => group.members.push(user),
            _ => {}
        }
        Ok(())
    }

    fn set_share_permission(
        &mut self,
        share: Uid,
        principal: Principal,
        access: Option<AclAccess>,
    ) -> Result<(), NasError> {
        self.share_acl(share)?;
        match principal {
            Principal::User(uid) if !self.state.users.iter().any(|user| user.uid == uid) => {
                return Err(missing("User", uid));
            }
            Principal::Group(uid) if !self.state.groups.iter().any(|group| group.uid == uid) => {
                return Err(missing("Group", uid));
            }
            _ => {}
        }
        let position = self
            .state
            .permissions
            .iter()
            .position(|acl| acl.share_uid == share);
        let Some(position) = position else {
            if let Some(access) = access {
                self.state.permissions.push(crate::state::v2::ShareAcl {
                    share_uid: share,
                    entries: vec![AclEntry { principal, access }],
                });
                self.invalidate_acl_index();
            }
            return Ok(());
        };
        let entries = &mut self.state.permissions[position].entries;
        let entry = entries
            .iter()
            .position(|entry| entry.principal == principal);
        match (entry, access) {
            (Some(index), Some(access)) => entries[index].access = access,
            (None, Some(access)) => entries.push(AclEntry { principal, access }),
            (Some(index), None) => {
                entries.remove(index);
                if entries.is_empty() {
                    self.state.permissions.remove(position);
                    self.invalidate_acl_index();
                }
            }
            (None, None) => {}
        }
        Ok(())
    }

    fn consume_nonce(&mut self, consumed: ConsumedNonce) -> Result<(), NasError> {
        self.check_new_nonce(&consumed.nonce, consumed.exp)?;
        self.state
            .approvals
            .retain(|entry| entry.nonce != consumed.nonce);
        self.state.consumed_nonces.push(consumed);
        Ok(())
    }

    fn record_approval(&mut self, approval: ApprovalRecord) -> Result<(), NasError> {
        self.check_new_nonce(&approval.nonce, approval.exp)?;
        if approval.kg != self.state.key_generation {
            return Err(
                NasError::precondition("Approval generation differs from the state.")
                    .with_reason(reason::KEY_GENERATION_MISMATCH),
            );
        }
        if let Some(existing) = self.approval(&approval.nonce)? {
            return if existing == &approval {
                Ok(())
            } else {
                Err(NasError::precondition(
                    "A different approval already exists for this nonce.",
                ))
            };
        }
        self.state.approvals.push(approval);
        Ok(())
    }

    fn advance_time_floor(&mut self, now: u64) -> Result<(), NasError> {
        check_time(now)?;
        let effective = self.state.time_floor.max(now);
        self.state.time_floor = effective;
        self.state
            .consumed_nonces
            .retain(|entry| entry.exp > effective);
        self.state.approvals.retain(|entry| entry.exp > effective);
        Ok(())
    }

    fn allocate_uid(&mut self) -> Result<Uid, NasError> {
        require_v3(self.schema_version())?;
        let uid = self.state.allocate_uid()?;
        self.allocated_uids.push(uid);
        Ok(uid)
    }

    fn update_disk(&mut self, disk: Disk) -> Result<(), NasError> {
        let current = self
            .storage_v3_mut()?
            .disks
            .iter_mut()
            .find(|current| current.uid == disk.uid)
            .ok_or_else(|| missing("Disk", disk.uid))?;
        if current.id != disk.id || current.slot != disk.slot {
            return Err(NasError::precondition(
                "The disk ID and physical bay are fixed.",
            ));
        }
        *current = disk;
        Ok(())
    }

    fn create_pool(&mut self, pool: Pool) -> Result<(), NasError> {
        if self.pool(pool.name.as_str())?.is_some() {
            return Err(already_exists("Pool", &pool.name));
        }
        if !self.take_allocated_uid(pool.uid) {
            return Err(NasError::precondition(
                "A new pool requires a UID allocated in this transaction.",
            ));
        }
        self.storage_v3_mut()?.pools.push(pool);
        Ok(())
    }

    fn update_pool(&mut self, pool: Pool) -> Result<(), NasError> {
        let current = self
            .storage_v3_mut()?
            .pools
            .iter_mut()
            .find(|current| current.uid == pool.uid)
            .ok_or_else(|| missing("Pool", pool.uid))?;
        if current.name.as_str() != pool.name.as_str()
            || current.raid != pool.raid
            || current.size_bytes != pool.size_bytes
        {
            return Err(NasError::precondition(
                "A pool's name, RAID level and capacity are fixed.",
            ));
        }
        *current = pool;
        Ok(())
    }

    fn delete_pool(&mut self, uid: Uid) -> Result<(), NasError> {
        let storage = self.storage_v3_mut()?;
        let position = storage
            .pools
            .iter()
            .position(|pool| pool.uid == uid)
            .ok_or_else(|| missing("Pool", uid))?;
        if storage.volumes.iter().any(|volume| volume.pool == uid) {
            return Err(NasError::precondition("The pool still contains volumes.")
                .with_reason(reason::POOL_IN_USE));
        }
        storage.pools.remove(position);
        Ok(())
    }

    fn create_volume(&mut self, volume: Volume) -> Result<(), NasError> {
        if self.volume(volume.name.as_str())?.is_some() {
            return Err(already_exists("Volume", &volume.name));
        }
        if self.pool_by_uid(volume.pool)?.is_none() {
            return Err(missing("Pool", volume.pool));
        }
        if !self.take_allocated_uid(volume.uid) {
            return Err(NasError::precondition(
                "A new volume requires a UID allocated in this transaction.",
            ));
        }
        self.storage_v3_mut()?.volumes.push(volume);
        Ok(())
    }

    fn delete_volume(&mut self, uid: Uid) -> Result<(), NasError> {
        let (position, volume) = self
            .volumes()?
            .iter()
            .enumerate()
            .find(|(_, volume)| volume.uid == uid)
            .ok_or_else(|| missing("Volume", uid))?;
        if self
            .state
            .shares
            .iter()
            .any(|share| names_equal(&share.volume, volume.name.as_str()))
        {
            return Err(NasError::precondition("The volume still contains shares.")
                .with_reason(reason::VOLUME_IN_USE));
        }
        self.storage_v3_mut()?.volumes.remove(position);
        Ok(())
    }

    fn start_job(&mut self, job: Job) -> Result<(), NasError> {
        self.require_available_job_event()?;
        if let Some(holder) = self.claiming_job(&job.claims)? {
            return Err(NasError::conflict(format!(
                "The resource is claimed by running Job {}.",
                holder.id
            ))
            .with_reason(reason::RESOURCE_BUSY)
            .with_detail("job_id", holder.id));
        }
        let revision = next_counter(self.state.revision, "State revision")?;
        if job.phase != JobPhase::Running
            || job.started_rev != revision
            || job.error.is_some()
            || !self.take_allocated_uid(job.id)
        {
            return Err(NasError::precondition("Invalid staged Job start."));
        }
        let staged_event = StagedJobEvent {
            audit: AuditJob {
                id: job.id,
                event: JobEvent::Started,
            },
            time: job.started_at,
        };
        self.storage_v3_mut()?.jobs.push(job);
        self.job_event = Some(staged_event);
        Ok(())
    }

    fn job_settlement(&mut self, id: Uid) -> Result<JobSettlement, NasError> {
        self.require_available_job_event()?;
        let job = self.job(id)?.ok_or_else(|| missing("Job", id))?;
        if job.phase.is_terminal() {
            return Err(NasError::precondition("The Job is already terminal.")
                .with_reason(reason::JOB_FINISHED)
                .with_detail("id", id));
        }
        // The invoker checks the deadline with its one locked clock sample
        // before requesting a settlement result.
        Ok(match self.locked_profile()?.faults.check(Point::JobFail) {
            Ok(()) => JobSettlement::Succeeded,
            Err(error) => JobSettlement::Failed(error),
        })
    }

    fn finish_job(
        &mut self,
        id: Uid,
        phase: JobPhase,
        finished_at: u64,
        error: Option<NasError>,
    ) -> Result<Job, NasError> {
        self.require_available_job_event()?;
        let revision = next_counter(self.state.revision, "State revision")?;
        let jobs = &mut self.storage_v3_mut()?.jobs;
        let job = jobs
            .iter_mut()
            .find(|job| job.id == id)
            .ok_or_else(|| missing("Job", id))?;
        let event = terminal_event(job, phase, finished_at)?;
        let progress = job.terminal_progress(phase, finished_at)?;
        job.phase = phase;
        job.finished_at = Some(finished_at);
        job.finished_rev = Some(revision);
        job.progress_pct = Some(progress);
        job.error = error;
        let finished = job.clone();
        trim_terminal_jobs(jobs);
        self.job_event = Some(StagedJobEvent {
            audit: AuditJob { id, event },
            time: finished_at,
        });
        Ok(finished)
    }
}

impl<L: StorageLayout> ChainedView<'_, &mut ChainedState<L>> {
    fn storage_v3_mut(&mut self) -> Result<&mut StorageV3, NasError> {
        require_v3(self.schema_version())?;
        self.state
            .storage
            .v3_mut()
            .ok_or_else(|| NasError::internal("A v3 state snapshot has no storage layout."))
    }

    fn take_allocated_uid(&mut self, uid: Uid) -> bool {
        let Some(position) = self.allocated_uids.iter().position(|&value| value == uid) else {
            return false;
        };
        self.allocated_uids.swap_remove(position);
        true
    }

    fn require_available_job_event(&self) -> Result<(), NasError> {
        if self.job_event.is_some() {
            return Err(NasError::precondition(
                "Only one Job transition can be staged per commit.",
            ));
        }
        Ok(())
    }

    fn check_new_nonce(&self, nonce: &str, exp: u64) -> Result<(), NasError> {
        if self.consumed_nonce(nonce)?.is_some() {
            return Err(NasError::new(
                ErrorCode::PlanInvalid,
                "The nonce has already been consumed.",
            )
            .with_reason(reason::REPLAYED));
        }
        if exp <= self.state.time_floor {
            return Err(
                NasError::new(ErrorCode::PlanStale, "The nonce has expired.")
                    .with_reason(reason::EXPIRED),
            );
        }
        Ok(())
    }

    fn remove_acl_principal(&mut self, principal: Principal) {
        self.state.permissions.retain_mut(|acl| {
            let was_empty = acl.entries.is_empty();
            acl.entries.retain(|entry| entry.principal != principal);
            was_empty || !acl.entries.is_empty()
        });
        self.invalidate_acl_index();
    }
}

fn same_name(first: &Name, second: &Name) -> bool {
    names_equal(first.as_str(), second.as_str())
}

fn already_exists(kind: &str, name: &Name) -> NasError {
    NasError::already_exists(format!("{kind} `{name}` already exists."))
}

fn missing(kind: &str, uid: Uid) -> NasError {
    NasError::not_found(format!("{kind} UID {uid} does not exist."))
}

fn check_time(value: u64) -> Result<(), NasError> {
    if value > MAX_CANONICAL_COUNTER {
        return Err(NasError::precondition(
            "The timestamp exceeds the canonical state range.",
        ));
    }
    Ok(())
}
