use std::cell::OnceCell;
use std::collections::HashMap;
use std::ops::Deref;
use std::path::Path;

use nasone_core::audit::{self, Anchor, Tail, TailStatus};
use nasone_core::backend::{
    ApprovalRecord, AuditHead, AuditTailStatus, ConsumedNonce, JobKind, LegacyAuditRecord, View,
    require_v3,
};
use nasone_core::domain::{
    AclEntry, Disk, Group, Job, Pool, Principal, Revision, Share, ShareV2, Uid, User, Volume,
    names_equal,
};
use nasone_core::error::NasError;
use nasone_core::invoke::AUDIT_FILE;
use nasone_core::token::TokenKey;

use crate::{
    fault::Faults,
    files,
    job_txn::StagedJobEvent,
    state::{ChainedState, LegacyStorage, StorageV3},
};

/// A chained-state snapshot. Only a caller holding the profile lock supplies a path for
/// audit and key reads.
pub(crate) struct ChainedView<'a, S> {
    pub(crate) state: S,
    pub(crate) allocated_uids: Vec<Uid>,
    pub(crate) job_event: Option<StagedJobEvent>,
    locked: Option<LockedProfile<'a>>,
    legacy_shares: OnceCell<Vec<Share>>,
    acl_by_share: OnceCell<HashMap<Uid, Option<usize>>>,
}

pub(crate) struct LockedProfile<'a> {
    pub(crate) path: &'a Path,
    pub(crate) faults: Faults,
    pub(crate) audit: Option<&'a AuditSnapshot>,
}

pub(crate) struct AuditSnapshot {
    pub(crate) bytes: Option<Vec<u8>>,
    pub(crate) tail: Tail,
}

impl AuditSnapshot {
    pub(crate) fn load(path: &Path, anchor: &Anchor) -> Result<Self, NasError> {
        let bytes = files::read_audit_bytes(path)?;
        let tail = audit::classify_tail(bytes.as_deref().unwrap_or_default(), anchor);
        Ok(Self { bytes, tail })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        self.bytes.as_deref().unwrap_or_default()
    }
}

impl<'a, S> ChainedView<'a, S> {
    pub(crate) fn new(state: S, locked: Option<LockedProfile<'a>>) -> Self {
        Self {
            state,
            allocated_uids: Vec::new(),
            job_event: None,
            locked,
            legacy_shares: OnceCell::new(),
            acl_by_share: OnceCell::new(),
        }
    }

    pub(crate) fn locked_profile(&self) -> Result<&LockedProfile<'_>, NasError> {
        self.locked
            .as_ref()
            .ok_or_else(|| NasError::precondition("A locked state snapshot is required."))
    }

    pub(crate) fn invalidate_share_projection(&mut self) {
        self.legacy_shares.take();
    }

    pub(crate) fn invalidate_acl_index(&mut self) {
        self.acl_by_share.take();
    }
}

pub(crate) trait StorageLayout: 'static {
    fn volume_name(&self, name: &str) -> Option<&str>;

    fn v3(&self) -> Option<&StorageV3> {
        None
    }

    fn v3_mut(&mut self) -> Option<&mut StorageV3> {
        None
    }
}

impl StorageLayout for LegacyStorage {
    fn volume_name(&self, name: &str) -> Option<&str> {
        self.volumes
            .iter()
            .find(|volume| *volume == name)
            .map(String::as_str)
    }
}

impl StorageLayout for StorageV3 {
    fn volume_name(&self, name: &str) -> Option<&str> {
        self.volumes
            .iter()
            .find(|volume| names_equal(volume.name.as_str(), name))
            .map(|volume| volume.name.as_str())
    }

    fn v3(&self) -> Option<&StorageV3> {
        Some(self)
    }

    fn v3_mut(&mut self) -> Option<&mut StorageV3> {
        Some(self)
    }
}

impl<S, L> ChainedView<'_, S>
where
    S: Deref<Target = ChainedState<L>>,
    L: StorageLayout,
{
    pub(crate) fn storage_v3(&self) -> Result<&StorageV3, NasError> {
        require_v3(self.state.schema_version())?;
        self.state
            .storage
            .v3()
            .ok_or_else(|| NasError::internal("A v3 state snapshot has no storage layout."))
    }
}

impl<S, L> View for ChainedView<'_, S>
where
    S: Deref<Target = ChainedState<L>>,
    L: StorageLayout,
{
    fn revision(&self) -> Revision {
        self.state.revision
    }

    fn shares(&self) -> &[Share] {
        self.legacy_shares.get_or_init(|| {
            self.state
                .shares
                .iter()
                .map(|share| Share {
                    name: share.name.clone(),
                    volume: share.volume.clone(),
                    description: share.description.clone(),
                })
                .collect()
        })
    }

    fn volume_exists(&self, name: &str) -> bool {
        self.state.storage.volume_name(name).is_some()
    }

    fn schema_version(&self) -> u32 {
        self.state.schema_version()
    }

    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.state.shares)
    }

    fn users(&self) -> Result<&[User], NasError> {
        Ok(&self.state.users)
    }

    fn groups(&self) -> Result<&[Group], NasError> {
        Ok(&self.state.groups)
    }

    fn principal_is_builtin(&self, principal: Principal) -> bool {
        self.state.principal_is_builtin(principal)
    }

    fn share_acl(&self, share: Uid) -> Result<&[AclEntry], NasError> {
        let index = self.acl_by_share.get_or_init(|| {
            let mut entries: HashMap<_, _> = self
                .state
                .shares
                .iter()
                .map(|share| (share.uid, None))
                .collect();
            for (position, acl) in self.state.permissions.iter().enumerate() {
                entries.insert(acl.share_uid, Some(position));
            }
            entries
        });
        match index.get(&share) {
            Some(Some(position)) => Ok(&self.state.permissions[*position].entries),
            Some(None) => Ok(&[]),
            None => Err(NasError::not_found(format!(
                "Share UID {share} does not exist."
            ))),
        }
    }

    fn audit_head(&self) -> Result<&AuditHead, NasError> {
        Ok(&self.state.audit_head)
    }

    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        let locked = self.locked_profile()?;
        let status = match locked.audit {
            Some(audit) => audit.tail.status,
            None => {
                let bytes = files::read_audit_bytes(&locked.path.join(AUDIT_FILE))?;
                audit::classify_tail(
                    bytes.as_deref().unwrap_or_default(),
                    &self.state.audit_anchor(),
                )
                .status
            }
        };
        Ok(match status {
            TailStatus::Valid => AuditTailStatus::Valid,
            TailStatus::Pending => AuditTailStatus::Pending,
            TailStatus::Broken => AuditTailStatus::Broken,
        })
    }

    fn audit_bytes(&self) -> Result<Vec<u8>, NasError> {
        let locked = self.locked_profile()?;
        let bytes = match locked.audit {
            Some(audit) => audit.bytes.clone(),
            None => files::read_audit_bytes(&locked.path.join(AUDIT_FILE))?,
        };
        bytes.ok_or_else(|| NasError::not_found("The profile audit file is missing."))
    }

    fn legacy_audit(&self) -> Result<Option<LegacyAuditRecord>, NasError> {
        Ok(self.state.legacy_audit.clone())
    }

    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(self.state.time_floor)
    }

    fn key_generation(&self) -> Result<u64, NasError> {
        Ok(self.state.key_generation)
    }

    fn token_key(&self) -> Result<TokenKey, NasError> {
        let locked = self.locked_profile()?;
        files::read_token_key(locked.path, self.state.key_generation, locked.faults)
    }

    fn consumed_nonce(&self, nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        Ok(self
            .state
            .consumed_nonces
            .iter()
            .find(|entry| entry.nonce == nonce))
    }

    fn approval(&self, nonce: &str) -> Result<Option<&ApprovalRecord>, NasError> {
        Ok(self
            .state
            .approvals
            .iter()
            .find(|entry| entry.nonce == nonce))
    }

    fn disks(&self) -> Result<&[Disk], NasError> {
        Ok(&self.storage_v3()?.disks)
    }

    fn pools(&self) -> Result<&[Pool], NasError> {
        Ok(&self.storage_v3()?.pools)
    }

    fn volumes(&self) -> Result<&[Volume], NasError> {
        Ok(&self.storage_v3()?.volumes)
    }

    fn jobs(&self) -> Result<&[Job], NasError> {
        Ok(&self.storage_v3()?.jobs)
    }

    fn job_duration_secs(&self, kind: JobKind) -> Result<u64, NasError> {
        require_v3(self.schema_version())?;
        self.locked_profile()?.faults.job_duration_secs(kind)
    }
}
