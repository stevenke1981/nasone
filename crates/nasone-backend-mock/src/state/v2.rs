use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use nasone_core::audit::{self, Anchor};
use nasone_core::backend::{
    ApprovalRecord, AuditHead, ConsumedNonce, LegacyAuditRecord, RevisionRange,
};
use nasone_core::canon::{MAX_SAFE_INTEGER, sha256_hex};
use nasone_core::domain::{AclEntry, Group, Name, Principal, Revision, Share, ShareV2, Uid, User};
use nasone_core::error::NasError;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::{LoadError, State, V2_SCHEMA_VERSION, seed_volumes, validated_volumes};

const ADMIN_UID: Uid = 1;
const ADMINISTRATORS_UID: Uid = 2;
const USERS_UID: Uid = 3;
// Reserve the three seed identities in all profiles. An ordinary resource
// with the same spelling as a seed identity still gets an ordinary UID.
pub(super) const FIRST_ORDINARY_UID: Uid = 4;
pub(crate) const MAX_CANONICAL_COUNTER: u64 = MAX_SAFE_INTEGER as u64;

#[cfg(test)]
#[path = "v2_tests.rs"]
mod tests;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChainedState<S> {
    pub(super) schema_version: u32,
    pub(crate) revision: Revision,
    pub(crate) next_uid: Uid,
    #[serde(flatten)]
    pub(crate) storage: S,
    pub(crate) shares: Vec<ShareV2>,
    pub(crate) users: Vec<User>,
    pub(crate) groups: Vec<Group>,
    pub(crate) permissions: Vec<ShareAcl>,
    pub(crate) consumed_nonces: Vec<ConsumedNonce>,
    pub(crate) approvals: Vec<ApprovalRecord>,
    pub(crate) key_generation: u64,
    pub(crate) time_floor: u64,
    pub(crate) audit_head: AuditHead,
    pub(crate) legacy_audit: Option<LegacyAuditRecord>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ShareAcl {
    pub(crate) share_uid: Uid,
    pub(crate) entries: Vec<AclEntry>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct LegacyStorage {
    pub(crate) volumes: Vec<String>,
}

pub(crate) type StateV2 = ChainedState<LegacyStorage>;

impl StateV2 {
    pub(crate) fn seed(seed: &str, record: Map<String, Value>) -> Result<Self, NasError> {
        let storage = LegacyStorage {
            volumes: seed_volumes(seed)?,
        };
        let mut state = Self::with_genesis(0, storage, &[], record)?;
        if seed == "home-4bay" {
            state.users.push(User {
                uid: ADMIN_UID,
                name: seed_name("admin")?,
                description: None,
                password_set: false,
                password_changed_at: None,
            });
            for (uid, name) in [(ADMINISTRATORS_UID, "administrators"), (USERS_UID, "users")] {
                state.groups.push(Group {
                    uid,
                    name: seed_name(name)?,
                    description: None,
                    members: Vec::new(),
                });
            }
        }
        Ok(state)
    }

    pub(crate) fn from_v1(
        legacy: State,
        legacy_bytes: &[u8],
        record: Map<String, Value>,
    ) -> Result<Self, NasError> {
        let State {
            revision,
            volumes,
            shares,
            ..
        } = legacy;
        let mut state =
            Self::with_genesis(revision, LegacyStorage { volumes }, legacy_bytes, record)?;
        state.shares.reserve(shares.len());
        for Share {
            name,
            volume,
            description,
        } in shares
        {
            let uid = state.allocate_uid()?;
            state.shares.push(ShareV2 {
                uid,
                name,
                volume,
                description,
            });
        }
        state.legacy_audit = Some(scan_legacy_audit(legacy_bytes, revision));
        Ok(state)
    }

    pub(super) fn validate(&self, path: &Path) -> Result<(), LoadError> {
        let volumes = validated_volumes(path, &self.storage.volumes)?;
        self.validate_common(path, |volume| volumes.contains(volume), false)?;
        Ok(())
    }
}

impl<S> ChainedState<S> {
    pub(crate) fn schema_version(&self) -> u32 {
        self.schema_version
    }

    fn with_genesis(
        revision: Revision,
        storage: S,
        legacy_bytes: &[u8],
        mut record: Map<String, Value>,
    ) -> Result<Self, NasError> {
        record.insert("revision".into(), revision.into());
        let genesis = audit::genesis(legacy_bytes, record).map_err(|error| {
            NasError::precondition(format!("Cannot seal the audit chain start: {error}"))
        })?;
        Ok(Self {
            schema_version: V2_SCHEMA_VERSION,
            revision,
            next_uid: FIRST_ORDINARY_UID,
            storage,
            shares: Vec::new(),
            users: Vec::new(),
            groups: Vec::new(),
            permissions: Vec::new(),
            consumed_nonces: Vec::new(),
            approvals: Vec::new(),
            key_generation: 1,
            time_floor: 0,
            audit_head: persistent_anchor(genesis.head)?,
            legacy_audit: None,
        })
    }

    /// Takes the next identity from the profile-wide counter. UIDs used in
    /// fingerprints must fit c1, so the next value after the last valid UID
    /// is reserved as the exhaustion marker.
    pub(crate) fn allocate_uid(&mut self) -> Result<Uid, NasError> {
        let uid = self.next_uid;
        if !(FIRST_ORDINARY_UID..=MAX_CANONICAL_COUNTER).contains(&uid) {
            return Err(NasError::precondition("State UID counter is exhausted."));
        }
        self.next_uid += 1;
        Ok(uid)
    }

    pub(crate) fn principal_is_builtin(&self, principal: Principal) -> bool {
        match principal {
            Principal::User(ADMIN_UID) => self.users.iter().any(|user| user.uid == ADMIN_UID),
            Principal::Group(uid @ (ADMINISTRATORS_UID | USERS_UID)) => {
                self.groups.iter().any(|group| group.uid == uid)
            }
            _ => false,
        }
    }

    pub(crate) fn audit_anchor(&self) -> Anchor {
        let AuditHead {
            seq,
            hash,
            offset,
            unconfirmed,
        } = &self.audit_head;
        Anchor {
            seq: *seq,
            hash: hash.clone(),
            offset: *offset,
            unconfirmed: unconfirmed.as_bytes().to_vec(),
        }
    }

    pub(crate) fn set_audit_anchor(&mut self, anchor: Anchor) -> Result<(), NasError> {
        self.audit_head = persistent_anchor(anchor)?;
        Ok(())
    }

    pub(super) fn validate_common(
        &self,
        path: &Path,
        volume_exists: impl Fn(&str) -> bool,
        preserve_expired_tokens: bool,
    ) -> Result<HashSet<Uid>, LoadError> {
        let corrupt = |reason| LoadError::Corrupt(format!("State at {} {reason}.", path.display()));
        if self.revision > MAX_CANONICAL_COUNTER
            || !(FIRST_ORDINARY_UID..=MAX_CANONICAL_COUNTER + 1).contains(&self.next_uid)
            || !(1..=MAX_CANONICAL_COUNTER).contains(&self.key_generation)
            || self.time_floor > MAX_CANONICAL_COUNTER
        {
            return Err(corrupt("has counters outside the canonical range"));
        }

        let mut share_names = HashSet::new();
        let mut user_names = HashSet::new();
        let mut group_names = HashSet::new();
        let mut share_uids = HashSet::new();
        if self.shares.iter().any(|share| {
            share.uid < FIRST_ORDINARY_UID
                || share.uid >= self.next_uid
                || !share_uids.insert(share.uid)
                || !volume_exists(&share.volume)
                || !share_names.insert(share.name.comparison_key())
        }) {
            return Err(corrupt(
                "has a share with an invalid identity, name or volume",
            ));
        }
        let mut users = HashSet::new();
        for user in &self.users {
            let valid_uid = user.uid == ADMIN_UID || user.uid >= FIRST_ORDINARY_UID;
            if !valid_uid
                || user.uid >= self.next_uid
                || share_uids.contains(&user.uid)
                || !users.insert(user.uid)
                || !user_names.insert(user.name.comparison_key())
                || user.password_set != user.password_changed_at.is_some()
                || user
                    .password_changed_at
                    .is_some_and(|time| time > MAX_CANONICAL_COUNTER)
            {
                return Err(corrupt(
                    "has a user with an invalid identity, name or password metadata",
                ));
            }
        }
        let mut groups = HashSet::new();
        for group in &self.groups {
            let valid_uid = matches!(group.uid, ADMINISTRATORS_UID | USERS_UID)
                || group.uid >= FIRST_ORDINARY_UID;
            let mut members = HashSet::new();
            if !valid_uid
                || group.uid >= self.next_uid
                || share_uids.contains(&group.uid)
                || users.contains(&group.uid)
                || !groups.insert(group.uid)
                || !group_names.insert(group.name.comparison_key())
                || group
                    .members
                    .iter()
                    .any(|uid| !users.contains(uid) || !members.insert(*uid))
            {
                return Err(corrupt(
                    "has a group with an invalid identity, name or membership",
                ));
            }
        }
        if !self.valid_seed_identities() {
            return Err(corrupt("has inconsistent built-in identities"));
        }

        let mut acl_shares = HashSet::new();
        for acl in &self.permissions {
            let mut principals = HashSet::new();
            if !share_uids.contains(&acl.share_uid)
                || !acl_shares.insert(acl.share_uid)
                || acl.entries.iter().any(|entry| {
                    !principals.insert(entry.principal)
                        || match entry.principal {
                            Principal::User(uid) => !users.contains(&uid),
                            Principal::Group(uid) => !groups.contains(&uid),
                        }
                })
            {
                return Err(corrupt("has duplicate or dangling share permissions"));
            }
        }

        if !self.valid_token_records(preserve_expired_tokens) {
            return Err(corrupt("has duplicate, expired or invalid token records"));
        }
        if !self.valid_audit_metadata() {
            return Err(corrupt("has invalid audit metadata"));
        }
        share_uids.extend(users);
        share_uids.extend(groups);
        Ok(share_uids)
    }

    fn valid_seed_identities(&self) -> bool {
        let admin = self.users.iter().find(|user| user.uid == ADMIN_UID);
        let administrators = self
            .groups
            .iter()
            .find(|group| group.uid == ADMINISTRATORS_UID);
        let users = self.groups.iter().find(|group| group.uid == USERS_UID);
        match (admin, administrators, users) {
            (None, None, None) => true,
            (Some(admin), Some(administrators), Some(users)) => {
                admin.name.as_str() == "admin"
                    && administrators.name.as_str() == "administrators"
                    && users.name.as_str() == "users"
            }
            _ => false,
        }
    }

    pub(crate) fn valid_token_records(&self, preserve_expired: bool) -> bool {
        let mut nonces = HashSet::new();
        let valid_expiry = |exp| {
            (1..=MAX_CANONICAL_COUNTER).contains(&exp)
                && (preserve_expired || self.time_floor < exp)
        };
        self.consumed_nonces.iter().all(|entry| {
            lowercase_hex(&entry.nonce, 32)
                && valid_expiry(entry.exp)
                && nonces.insert(&entry.nonce)
        }) && self.approvals.iter().all(|entry| {
            lowercase_hex(&entry.nonce, 32)
                && lowercase_hex(&entry.token_digest, 64)
                && !entry.approved_by.is_empty()
                && entry.kg == self.key_generation
                && entry.approved_at <= self.time_floor
                && entry.approved_at < entry.exp
                && valid_expiry(entry.exp)
                && nonces.insert(&entry.nonce)
        })
    }

    fn valid_audit_metadata(&self) -> bool {
        let head = &self.audit_head;
        (1..=MAX_CANONICAL_COUNTER).contains(&head.seq)
            && lowercase_hex(&head.hash, 64)
            && (head.unconfirmed.is_empty() || head.unconfirmed.ends_with('\n'))
            && self
                .legacy_audit
                .as_ref()
                // A later reanchor can follow truncation that removed part
                // of the legacy bytes. Keep the migration evidence intact.
                .is_none_or(|legacy| valid_legacy_audit(legacy, self.revision))
    }
}

pub(super) fn seed_name(name: &str) -> Result<Name, NasError> {
    Name::new(name).map_err(|error| NasError::internal(format!("Invalid built-in name: {error}")))
}

fn persistent_anchor(anchor: Anchor) -> Result<AuditHead, NasError> {
    let unconfirmed = String::from_utf8(anchor.unconfirmed)
        .map_err(|_| NasError::internal("Canonical audit anchor is not UTF-8."))?;
    Ok(AuditHead {
        seq: anchor.seq,
        hash: anchor.hash,
        offset: anchor.offset,
        unconfirmed,
    })
}

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn scan_legacy_audit(bytes: &[u8], revision: Revision) -> LegacyAuditRecord {
    let mut present = BTreeSet::new();
    let mut lines = 0;
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        lines += 1;
        if let Some(value) = serde_json::from_slice::<Value>(line).ok()
            && let Some(rev) = value.get("revision").and_then(Value::as_u64)
            && (1..=revision).contains(&rev)
        {
            present.insert(rev);
        }
    }
    let mut missing_revisions = Vec::new();
    let mut next = 1;
    // Emit ranges between observed revisions. A large gap takes one entry
    // and never causes a loop over all missing revision numbers.
    for observed in present {
        if next < observed {
            missing_revisions.push(RevisionRange {
                from: next,
                to: observed - 1,
            });
        }
        next = observed + 1;
    }
    if next <= revision {
        missing_revisions.push(RevisionRange {
            from: next,
            to: revision,
        });
    }
    LegacyAuditRecord {
        bytes: bytes.len() as u64,
        hash: sha256_hex(bytes),
        lines,
        missing_lf: !bytes.is_empty() && !bytes.ends_with(b"\n"),
        missing_revisions,
    }
}

fn valid_legacy_audit(legacy: &LegacyAuditRecord, revision: Revision) -> bool {
    let valid_size = if legacy.bytes == 0 {
        legacy.lines == 0 && !legacy.missing_lf && legacy.hash == sha256_hex(&[])
    } else {
        (1..=legacy.bytes).contains(&legacy.lines)
    };
    let mut previous = 0;
    valid_size
        && lowercase_hex(&legacy.hash, 64)
        && legacy.missing_revisions.iter().all(|gap| {
            let valid = gap.from > previous && gap.from <= gap.to && gap.to <= revision;
            previous = gap.to;
            valid
        })
}
