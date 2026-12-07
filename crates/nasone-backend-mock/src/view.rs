use std::collections::HashMap;
use std::path::Path;

use nasone_core::audit::{self, TailStatus};
use nasone_core::backend::{ApprovalRecord, AuditHead, AuditTailStatus, ConsumedNonce, View};
use nasone_core::domain::{AclEntry, Group, Principal, Revision, Share, ShareV2, Uid, User};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::AUDIT_FILE;
use nasone_core::token::TokenKey;

use crate::{files, state::StateV2};

/// A v2 snapshot. Only a caller holding the profile lock supplies a path for
/// audit and key reads.
pub(crate) struct V2View<'a> {
    state: &'a StateV2,
    locked_profile: Option<&'a Path>,
    legacy_shares: Vec<Share>,
    acl_by_share: HashMap<Uid, &'a [AclEntry]>,
}

impl<'a> V2View<'a> {
    pub(crate) fn new(state: &'a StateV2, locked_profile: Option<&'a Path>) -> Self {
        let mut acl_by_share: HashMap<Uid, &'a [AclEntry]> = state
            .shares
            .iter()
            .map(|share| (share.uid, [].as_slice()))
            .collect();
        for acl in &state.permissions {
            acl_by_share.insert(acl.share_uid, &acl.entries);
        }
        let legacy_shares = state
            .shares
            .iter()
            .map(|share| Share {
                name: share.name.clone(),
                volume: share.volume.clone(),
                description: share.description.clone(),
            })
            .collect();
        Self {
            state,
            locked_profile,
            legacy_shares,
            acl_by_share,
        }
    }

    fn locked_profile(&self) -> Result<&Path, NasError> {
        self.locked_profile
            .ok_or_else(|| NasError::precondition("A locked v2 snapshot is required."))
    }
}

impl View for V2View<'_> {
    fn revision(&self) -> Revision {
        self.state.revision
    }

    fn shares(&self) -> &[Share] {
        &self.legacy_shares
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
        self.acl_by_share
            .get(&share)
            .copied()
            .ok_or_else(|| NasError::not_found(format!("Share UID {share} does not exist.")))
    }

    fn audit_head(&self) -> Result<&AuditHead, NasError> {
        Ok(&self.state.audit_head)
    }

    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        let bytes = match self.audit_bytes() {
            Ok(bytes) => bytes,
            Err(error) if error.code == ErrorCode::NotFound => return Ok(AuditTailStatus::Broken),
            Err(error) => return Err(error),
        };
        let tail = audit::classify_tail(&bytes, &self.state.audit_anchor());
        Ok(match tail.status {
            TailStatus::Valid => AuditTailStatus::Valid,
            TailStatus::Pending => AuditTailStatus::Pending,
            TailStatus::Broken => AuditTailStatus::Broken,
        })
    }

    fn audit_bytes(&self) -> Result<Vec<u8>, NasError> {
        let path = self.locked_profile()?.join(AUDIT_FILE);
        files::read_audit_bytes(&path)?
            .ok_or_else(|| NasError::not_found("The profile audit file is missing."))
    }

    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(self.state.time_floor)
    }

    fn key_generation(&self) -> Result<u64, NasError> {
        Ok(self.state.key_generation)
    }

    fn token_key(&self) -> Result<TokenKey, NasError> {
        files::read_token_key(self.locked_profile()?, self.state.key_generation)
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
