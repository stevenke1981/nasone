use std::cell::OnceCell;
use std::collections::HashMap;
use std::ops::Deref;
use std::path::Path;

use nasone_core::audit::{self, Anchor, Tail, TailStatus};
use nasone_core::backend::{
    ApprovalRecord, AuditHead, AuditTailStatus, ConsumedNonce, LegacyAuditRecord, View,
};
use nasone_core::domain::{AclEntry, Group, Principal, Revision, Share, ShareV2, Uid, User};
use nasone_core::error::NasError;
use nasone_core::invoke::AUDIT_FILE;
use nasone_core::token::TokenKey;

use crate::{fault::Faults, files, state::StateV2};

/// A v2 snapshot. Only a caller holding the profile lock supplies a path for
/// audit and key reads.
pub(crate) struct V2View<'a, S> {
    pub(crate) state: S,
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

impl<'a, S> V2View<'a, S> {
    pub(crate) fn new(state: S, locked: Option<LockedProfile<'a>>) -> Self {
        Self {
            state,
            locked,
            legacy_shares: OnceCell::new(),
            acl_by_share: OnceCell::new(),
        }
    }

    fn locked_profile(&self) -> Result<&LockedProfile<'_>, NasError> {
        self.locked
            .as_ref()
            .ok_or_else(|| NasError::precondition("A locked v2 snapshot is required."))
    }

    pub(crate) fn invalidate_share_projection(&mut self) {
        self.legacy_shares.take();
    }

    pub(crate) fn invalidate_acl_index(&mut self) {
        self.acl_by_share.take();
    }
}

impl<S: Deref<Target = StateV2>> View for V2View<'_, S> {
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
        self.state.volumes.iter().any(|volume| volume == name)
    }

    fn schema_version(&self) -> u32 {
        2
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
}
