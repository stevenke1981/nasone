//! In-memory backend implementing the v2 contract (ADR-002 §4.4, §6.2,
//! §6.4) for invoker tests, until the real mock (C2-01/02) lands.
//!
//! State and audit are held as bytes so tests can compare them byte for
//! byte. Sealing, tail classification, refusal lines and repair use the core
//! `audit` functions. Faults: state replacement failure (before the commit
//! point), an audit append that fails or writes only a prefix (after it), a
//! failing refusal append, a missing audit file, and key problems.
#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use nasone_core::audit::{self, Anchor, TailStatus};
use nasone_core::backend::{
    ApprovalRecord, AuditHead, AuditTailStatus, Backend, BackendInfo, CommitKind, ConsumedNonce,
    Refusal, RefusalOutcome, StateProbe, Txn, V2WriteAttempt, V2WriteDecision, V2WriteOutcome,
    View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{AclEntry, Revision, Share, ShareInput, ShareV2, Uid};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::token::TokenKey;
use serde::Serialize;
use serde_json::{Map, Value, json};

/// The persisted v2 state.
#[derive(Clone, Debug, Serialize)]
pub struct V2State {
    pub revision: Revision,
    pub next_uid: Uid,
    pub shares: Vec<ShareV2>,
    pub acl: Vec<(Uid, Vec<AclEntry>)>,
    pub volumes: Vec<String>,
    pub consumed_nonces: Vec<ConsumedNonce>,
    pub approvals: Vec<ApprovalRecord>,
    pub key_generation: u64,
    pub time_floor: u64,
    pub audit_head: AuditHead,
    #[serde(skip)]
    legacy: Vec<Share>,
}

/// State of `token.key` as seen by the backend.
#[derive(Clone, Debug)]
pub enum KeyFile {
    Ok(TokenKey),
    Missing,
    Unprotected,
    /// A key whose generation differs from the state's (returned as is so
    /// the invoker's own generation check is exercised).
    OtherGeneration(TokenKey),
}

/// What an audit append after the commit point does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendFault {
    /// Nothing is written; the append reports an error.
    Fail,
    /// Only the first `n` bytes reach the file; the append reports an error.
    Prefix(usize),
    /// Everything is written but the flush reports an error.
    FlushError,
}

/// Faults for the next operations (each is used once).
#[derive(Default, Debug)]
pub struct Faults {
    pub state_persist: bool,
    pub audit_append: Option<AppendFault>,
    pub refusal_append: bool,
}

struct Disk {
    state: V2State,
    state_bytes: Vec<u8>,
    audit: Vec<u8>,
    audit_exists: bool,
    key: KeyFile,
    faults: Faults,
    /// Error every `audit_bytes` read returns (e.g. a missing file).
    audit_read: Option<NasError>,
}

type Hook = Box<dyn Fn() + Send + Sync>;

/// The backend.
pub struct MemV2 {
    disk: Mutex<Disk>,
    on_lock: Mutex<Option<Hook>>,
    /// Number of state replacements.
    pub commits: AtomicUsize,
    /// Number of `write_v2` callbacks run.
    pub callbacks: AtomicUsize,
    pub supported: &'static [&'static str],
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn to_anchor(h: &AuditHead) -> Anchor {
    Anchor {
        seq: h.seq,
        hash: h.hash.clone(),
        offset: h.offset,
        unconfirmed: h.unconfirmed.as_bytes().to_vec(),
    }
}

fn to_head(a: Anchor) -> AuditHead {
    AuditHead {
        seq: a.seq,
        hash: a.hash,
        offset: a.offset,
        unconfirmed: String::from_utf8(a.unconfirmed).unwrap_or_default(),
    }
}

fn serialize(state: &V2State) -> Vec<u8> {
    serde_json::to_vec(state).unwrap_or_default()
}

/// A locked snapshot: view and transaction.
pub struct Snap<'a> {
    /// Taken under the state lock (`read_locked`, `write_v2`). Like the
    /// real mock, audit and key observations need it (`read` is unlocked).
    locked: bool,
    st: V2State,
    audit: &'a [u8],
    key: KeyFile,
    audit_error: Option<NasError>,
}

impl Snap<'_> {
    fn require_lock(&self) -> Result<(), NasError> {
        if self.locked {
            Ok(())
        } else {
            Err(NasError::precondition("A locked v2 snapshot is required."))
        }
    }
}

impl View for Snap<'_> {
    fn revision(&self) -> Revision {
        self.st.revision
    }
    fn shares(&self) -> &[Share] {
        &self.st.legacy
    }
    fn volume_exists(&self, name: &str) -> bool {
        self.st.volumes.iter().any(|v| v == name)
    }
    fn schema_version(&self) -> u32 {
        2
    }
    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.st.shares)
    }
    fn share_acl(&self, share: Uid) -> Result<&[AclEntry], NasError> {
        if !self.st.shares.iter().any(|s| s.uid == share) {
            return Err(NasError::not_found("no such share"));
        }
        Ok(self
            .st
            .acl
            .iter()
            .find(|(u, _)| *u == share)
            .map_or(&[][..], |(_, e)| e.as_slice()))
    }
    fn audit_head(&self) -> Result<&AuditHead, NasError> {
        Ok(&self.st.audit_head)
    }
    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        self.require_lock()?;
        Ok(
            match audit::classify_tail(self.audit, &to_anchor(&self.st.audit_head)).status {
                TailStatus::Valid => AuditTailStatus::Valid,
                TailStatus::Pending => AuditTailStatus::Pending,
                TailStatus::Broken => AuditTailStatus::Broken,
            },
        )
    }
    fn legacy_audit(&self) -> Result<Option<nasone_core::backend::LegacyAuditRecord>, NasError> {
        // Profiles of this backend are created as v2, never migrated.
        Ok(None)
    }
    fn audit_bytes(&self) -> Result<Vec<u8>, NasError> {
        self.require_lock()?;
        if let Some(e) = &self.audit_error {
            return Err(e.clone());
        }
        Ok(self.audit.to_vec())
    }
    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(self.st.time_floor)
    }
    fn key_generation(&self) -> Result<u64, NasError> {
        Ok(self.st.key_generation)
    }
    fn token_key(&self) -> Result<TokenKey, NasError> {
        self.require_lock()?;
        match &self.key {
            KeyFile::Ok(k) if k.generation() == self.st.key_generation => Ok(k.clone()),
            KeyFile::Ok(_) => Err(NasError::precondition("generation mismatch")
                .with_reason(reason::KEY_GENERATION_MISMATCH)),
            KeyFile::OtherGeneration(k) => Ok(k.clone()),
            KeyFile::Missing => {
                Err(NasError::precondition("token.key is missing").with_reason(reason::KEY_MISSING))
            }
            KeyFile::Unprotected => Err(NasError::precondition("token.key is not protected")
                .with_reason(reason::KEY_UNPROTECTED)),
        }
    }
    fn consumed_nonce(&self, nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        Ok(self.st.consumed_nonces.iter().find(|n| n.nonce == nonce))
    }
    fn approval(&self, nonce: &str) -> Result<Option<&ApprovalRecord>, NasError> {
        Ok(self.st.approvals.iter().find(|a| a.nonce == nonce))
    }
}

impl Txn for Snap<'_> {
    fn create_share(&mut self, share: Share) -> Result<(), NasError> {
        self.create_share_v2(share).map(|_| ())
    }
    fn create_share_v2(&mut self, input: ShareInput) -> Result<ShareV2, NasError> {
        let key = input.name.comparison_key();
        if self
            .st
            .shares
            .iter()
            .any(|s| s.name.comparison_key() == key)
        {
            return Err(NasError::already_exists("share exists"));
        }
        let share = ShareV2 {
            uid: self.st.next_uid,
            name: input.name,
            volume: input.volume,
            description: input.description,
        };
        self.st.next_uid += 1;
        self.st.shares.push(share.clone());
        Ok(share)
    }
    fn update_share(&mut self, uid: Uid, description: Option<String>) -> Result<ShareV2, NasError> {
        let s = self
            .st
            .shares
            .iter_mut()
            .find(|s| s.uid == uid)
            .ok_or_else(|| NasError::not_found("no such share"))?;
        s.description = description;
        Ok(s.clone())
    }
    fn delete_share(&mut self, uid: Uid) -> Result<(), NasError> {
        let before = self.st.shares.len();
        self.st.shares.retain(|s| s.uid != uid);
        if self.st.shares.len() == before {
            return Err(NasError::not_found("no such share"));
        }
        self.st.acl.retain(|(u, _)| *u != uid);
        Ok(())
    }
    fn consume_nonce(&mut self, consumed: ConsumedNonce) -> Result<(), NasError> {
        if self
            .st
            .consumed_nonces
            .iter()
            .any(|n| n.nonce == consumed.nonce)
        {
            return Err(
                NasError::new(ErrorCode::PlanInvalid, "replayed").with_reason(reason::REPLAYED)
            );
        }
        self.st.approvals.retain(|a| a.nonce != consumed.nonce);
        self.st.consumed_nonces.push(consumed);
        Ok(())
    }
    fn record_approval(&mut self, approval: ApprovalRecord) -> Result<(), NasError> {
        self.st.approvals.push(approval);
        Ok(())
    }
    fn advance_time_floor(&mut self, now: u64) -> Result<(), NasError> {
        self.st.time_floor = self.st.time_floor.max(now);
        let floor = self.st.time_floor;
        self.st.consumed_nonces.retain(|n| n.exp > floor);
        self.st.approvals.retain(|a| a.exp > floor);
        Ok(())
    }
}

/// The initial key of generation 1.
pub fn initial_key() -> TokenKey {
    TokenKey::new(1, [7; 32])
}

impl MemV2 {
    /// A v2 profile right after `nas init`: revision 0, one `chain_start`
    /// line on disk, key generation 1, volume `volume1`, no shares.
    pub fn new(supported: &'static [&'static str]) -> Self {
        let mut rec = Map::new();
        rec.insert("revision".into(), json!(0));
        let g = audit::genesis(&[], rec).unwrap_or_else(|_| unreachable!());
        let state = V2State {
            revision: 0,
            next_uid: 1,
            shares: Vec::new(),
            acl: Vec::new(),
            volumes: vec!["volume1".into()],
            consumed_nonces: Vec::new(),
            approvals: Vec::new(),
            key_generation: 1,
            time_floor: 0,
            audit_head: to_head(g.head),
            legacy: Vec::new(),
        };
        let state_bytes = serialize(&state);
        Self {
            disk: Mutex::new(Disk {
                state,
                state_bytes,
                audit: g.append,
                audit_exists: true,
                key: KeyFile::Ok(initial_key()),
                faults: Faults::default(),
                audit_read: None,
            }),
            on_lock: Mutex::new(None),
            commits: AtomicUsize::new(0),
            callbacks: AtomicUsize::new(0),
            supported,
        }
    }

    /// Runs `hook` each time the exclusive lock is taken (e.g. to advance a
    /// test clock while the request was "queued").
    pub fn set_on_lock(&self, hook: impl Fn() + Send + Sync + 'static) {
        *lock(&self.on_lock) = Some(Box::new(hook));
    }

    pub fn clear_on_lock(&self) {
        *lock(&self.on_lock) = None;
    }

    /// `(state bytes, audit bytes)` as on disk.
    pub fn files(&self) -> (Vec<u8>, Vec<u8>) {
        let d = lock(&self.disk);
        (d.state_bytes.clone(), d.audit.clone())
    }

    pub fn state(&self) -> V2State {
        lock(&self.disk).state.clone()
    }

    pub fn audit_lines(&self) -> Vec<Value> {
        let d = lock(&self.disk);
        String::from_utf8_lossy(&d.audit)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    pub fn tail(&self) -> TailStatus {
        let d = lock(&self.disk);
        audit::classify_tail(&d.audit, &to_anchor(&d.state.audit_head)).status
    }

    pub fn faults(&self, f: impl FnOnce(&mut Faults)) {
        f(&mut lock(&self.disk).faults);
    }

    pub fn set_key(&self, key: KeyFile) {
        lock(&self.disk).key = key;
    }

    /// Edits the state directly (an out-of-band change, persisted).
    pub fn edit(&self, f: impl FnOnce(&mut V2State)) {
        let mut d = lock(&self.disk);
        f(&mut d.state);
        d.state_bytes = serialize(&d.state);
    }

    /// Makes every later `audit_bytes` read fail with `error` (`None`
    /// restores normal reads).
    pub fn set_audit_read_error(&self, error: Option<NasError>) {
        lock(&self.disk).audit_read = error;
    }

    /// Edits the audit bytes directly.
    pub fn edit_audit(&self, f: impl FnOnce(&mut Vec<u8>, &mut bool)) {
        let mut d = lock(&self.disk);
        let Disk {
            audit,
            audit_exists,
            ..
        } = &mut *d;
        f(audit, audit_exists);
    }

    /// Adds a share with `acl` entries (persisted, no audit), returning it.
    pub fn seed_share(&self, name: &str, acl: Vec<AclEntry>) -> ShareV2 {
        let mut d = lock(&self.disk);
        let share = ShareV2 {
            uid: d.state.next_uid,
            name: nasone_core::domain::Name::new(name).unwrap_or_else(|_| unreachable!()),
            volume: "volume1".into(),
            description: None,
        };
        d.state.next_uid += 1;
        d.state.shares.push(share.clone());
        if !acl.is_empty() {
            d.state.acl.push((share.uid, acl));
        }
        d.state_bytes = serialize(&d.state);
        share
    }

    fn refusal_locked(d: &mut Disk, refusal: &Refusal) -> RefusalOutcome {
        if !d.audit_exists {
            return RefusalOutcome::NotRecorded(
                NasError::backend("audit.jsonl does not exist; nothing was created")
                    .with_reason("audit_missing"),
            );
        }
        let mut record = refusal.record().clone();
        record.insert("revision".into(), json!(d.state.revision));
        match audit::refusal_append(&d.audit, &to_anchor(&d.state.audit_head), record) {
            Ok((_, bytes)) => {
                if std::mem::take(&mut d.faults.refusal_append) {
                    return RefusalOutcome::NotRecorded(
                        NasError::backend("refusal append failed (injected)")
                            .with_reason("refusal_append"),
                    );
                }
                d.audit.extend_from_slice(&bytes);
                RefusalOutcome::Recorded
            }
            Err(blocked) => RefusalOutcome::NotRecorded(
                NasError::precondition("the refusal cannot be appended")
                    .with_reason(blocked.reason()),
            ),
        }
    }
}

impl Backend for MemV2 {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "memv2",
            simulated: true,
            supported: self.supported,
        }
    }

    fn probe(&self) -> StateProbe {
        StateProbe::Healthy {
            revision: lock(&self.disk).state.revision,
        }
    }

    fn init(&self, _seed: &str) -> Result<Revision, NasError> {
        Err(NasError::already_exists("state exists"))
    }

    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        let d = lock(&self.disk);
        let snap = Snap {
            locked: false,
            st: d.state.clone(),
            audit: &d.audit,
            key: d.key.clone(),
            audit_error: d.audit_read.clone(),
        };
        f(&snap)
    }

    fn write(&self, _attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        Err(WriteError::Uncommitted(NasError::internal(
            "a v2 profile is written only through write_v2",
        )))
    }

    fn read_locked(
        &self,
        f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>,
    ) -> Result<(), NasError> {
        let d = lock(&self.disk);
        let snap = Snap {
            locked: true,
            st: d.state.clone(),
            audit: &d.audit,
            key: d.key.clone(),
            audit_error: d.audit_read.clone(),
        };
        f(&snap)
    }

    fn write_v2(&self, attempt: V2WriteAttempt<'_>) -> Result<V2WriteOutcome, WriteError> {
        let mut d = lock(&self.disk);
        if let Some(hook) = &*lock(&self.on_lock) {
            hook();
        }
        let anchor = to_anchor(&d.state.audit_head);
        let tail = audit::classify_tail(&d.audit, &anchor);
        match attempt {
            V2WriteAttempt::DryRun(f) => {
                self.callbacks.fetch_add(1, Ordering::SeqCst);
                let snap = Snap {
                    locked: true,
                    st: d.state.clone(),
                    audit: &d.audit,
                    key: d.key.clone(),
                    audit_error: d.audit_read.clone(),
                };
                f(&snap).map_err(WriteError::Uncommitted)?;
                Ok(V2WriteOutcome::Planned(d.state.revision))
            }
            V2WriteAttempt::Commit(f) => {
                if let Some(b) = tail.broken {
                    return Err(WriteError::Uncommitted(b.to_error()));
                }
                self.callbacks.fetch_add(1, Ordering::SeqCst);
                let mut snap = Snap {
                    locked: true,
                    st: d.state.clone(),
                    audit: &d.audit,
                    key: d.key.clone(),
                    audit_error: d.audit_read.clone(),
                };
                let decision = f(&mut snap).map_err(WriteError::Uncommitted)?;
                let mut staged = snap.st;
                match decision {
                    V2WriteDecision::Unchanged => Ok(V2WriteOutcome::Unchanged(d.state.revision)),
                    V2WriteDecision::Refuse(refusal) => {
                        let audit = Self::refusal_locked(&mut d, &refusal);
                        let (error, _) = refusal.into_parts();
                        Ok(V2WriteOutcome::Refused { error, audit })
                    }
                    V2WriteDecision::Commit { kind, mut audit } => {
                        if kind == CommitKind::Migrate {
                            return Err(WriteError::Uncommitted(NasError::precondition(
                                "Schema migrations require the explicit migration operation.",
                            )));
                        }
                        let revision = d.state.revision + 1;
                        audit.insert("revision".into(), json!(revision));
                        let plan = audit::commit_append(&d.audit, &anchor, kind.line_kind(), audit)
                            .map_err(|e| WriteError::Uncommitted(e.to_error()))?;
                        if std::mem::take(&mut d.faults.state_persist) {
                            return Err(WriteError::Uncommitted(NasError::backend(
                                "cannot replace state.json (injected)",
                            )));
                        }
                        staged.revision = revision;
                        staged.audit_head = to_head(plan.head);
                        // Commit point.
                        d.state_bytes = serialize(&staged);
                        d.state = staged;
                        self.commits.fetch_add(1, Ordering::SeqCst);
                        let committed = |what: &str| WriteError::Committed {
                            revision,
                            source: NasError::backend(format!("{what} (injected)")),
                        };
                        match d.faults.audit_append.take() {
                            None => {
                                d.audit.extend_from_slice(&plan.append);
                                d.audit_exists = true;
                                Ok(V2WriteOutcome::Committed(revision))
                            }
                            Some(AppendFault::Fail) => Err(committed("audit append failed")),
                            Some(AppendFault::Prefix(n)) => {
                                let n = n.min(plan.append.len());
                                d.audit.extend_from_slice(&plan.append[..n]);
                                Err(committed("audit append was cut short"))
                            }
                            Some(AppendFault::FlushError) => {
                                d.audit.extend_from_slice(&plan.append);
                                Err(committed("audit flush failed"))
                            }
                        }
                    }
                }
            }
        }
    }

    fn append_refusal(&self, refusal: &Refusal) -> RefusalOutcome {
        let mut d = lock(&self.disk);
        Self::refusal_locked(&mut d, refusal)
    }
}
