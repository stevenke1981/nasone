//! In-memory backend implementing the v3 contract (ADR-003 §5.1, §6.4) for
//! invoker tests, until the real mock (C3-01/02) lands.
//!
//! The state's `schema_version` is chosen at construction: `3` is a healthy
//! v3 profile, `2` an unmigrated v2 profile that `write_v3` refuses with
//! `older` before running any callback (and `read_v3` likewise), while the
//! v2 reads keep working. State and audit are kept as bytes for byte-for-
//! byte comparisons; sealing, tail classification and refusal lines use the
//! core `audit` functions. Jobs: the duration is `job_secs`, the next
//! settlement fails when `fail_next` is set (a one-shot `job_fail`),
//! `finish_job` releases the claims, freezes progress and keeps the newest
//! 256 terminal Jobs.
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use nasone_core::audit::{self, Anchor, TailStatus};
use nasone_core::backend::{
    ApprovalRecord, AuditHead, AuditTailStatus, Backend, BackendInfo, CommitKind, ConsumedNonce,
    JobKind, JobSettlement, Refusal, RefusalOutcome, StateProbe, Txn, V2WriteAttempt,
    V2WriteOutcome, V3WriteAttempt, V3WriteDecision, V3WriteOutcome, View, WriteAttempt,
    WriteError, WriteOutcome, require_v3,
};
use nasone_core::domain::{
    Disk, DiskHealth, DiskStatus, Job, JobPhase, Name, Pool, PoolStatus, Raid, Revision, Share,
    ShareInput, ShareV2, SmartAttributes, Uid, Volume, VolumeFs,
};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::token::TokenKey;
use serde::Serialize;
use serde_json::{Map, Value, json};

/// Terminal Jobs kept (ADR-003 §6.7).
pub const RETAINED: usize = 256;

/// The persisted state.
#[derive(Clone, Debug, Serialize)]
pub struct V3State {
    pub schema_version: u32,
    pub revision: Revision,
    pub next_uid: Uid,
    pub shares: Vec<ShareV2>,
    pub disks: Vec<Disk>,
    pub pools: Vec<Pool>,
    pub volumes: Vec<Volume>,
    pub jobs: Vec<Job>,
    pub consumed_nonces: Vec<ConsumedNonce>,
    pub approvals: Vec<ApprovalRecord>,
    pub key_generation: u64,
    pub time_floor: u64,
    pub audit_head: AuditHead,
}

#[derive(Default, Debug)]
pub struct Faults {
    pub state_persist: bool,
    pub audit_append: bool,
}

struct Files {
    state: V3State,
    state_bytes: Vec<u8>,
    audit: Vec<u8>,
    key: TokenKey,
    faults: Faults,
}

type Hook = Box<dyn Fn() + Send + Sync>;

pub struct MemV3 {
    files: Mutex<Files>,
    on_lock: Mutex<Option<Hook>>,
    /// Duration every Job start resolves (`NASONE_MOCK_JOB_SECS`).
    pub job_secs: AtomicU64,
    /// The next settlement fails (`job_fail:once`).
    pub fail_next: AtomicBool,
    /// Number of state replacements.
    pub commits: AtomicUsize,
    /// Number of settlement results handed out.
    pub settlements: AtomicUsize,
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

fn serialize(state: &V3State) -> Vec<u8> {
    serde_json::to_vec(state).unwrap_or_default()
}

/// The initial key of generation 1.
pub fn initial_key() -> TokenKey {
    TokenKey::new(1, [9; 32])
}

/// A disk `diskN` in bay `n`, unused and healthy.
pub fn disk(uid: Uid, n: u32) -> Disk {
    Disk {
        uid,
        id: format!("disk{n}"),
        slot: n,
        model: "SIM-4000".into(),
        serial: format!("SN{n:04}"),
        size_bytes: 4_000_000_000_000,
        status: DiskStatus::Unused,
        pool: None,
        health: DiskHealth::Healthy,
        smart: SmartAttributes {
            temperature_c: 30,
            power_on_hours: 100,
            reallocated_sectors: 0,
            pending_sectors: 0,
        },
        last_test: None,
    }
}

/// A locked snapshot: view and transaction.
pub struct Snap<'a> {
    st: V3State,
    audit: &'a [u8],
    key: TokenKey,
    job_secs: u64,
    fail_next: &'a AtomicBool,
    settlements: &'a AtomicUsize,
}

impl Snap<'_> {
    fn v3(&self) -> Result<(), NasError> {
        require_v3(self.st.schema_version)
    }

    fn job_mut(&mut self, id: Uid) -> Result<&mut Job, NasError> {
        self.st
            .jobs
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or_else(|| NasError::not_found(format!("job {id}")))
    }
}

impl View for Snap<'_> {
    fn revision(&self) -> Revision {
        self.st.revision
    }
    fn shares(&self) -> &[Share] {
        &[]
    }
    fn volume_exists(&self, name: &str) -> bool {
        name == "volume1"
    }
    fn schema_version(&self) -> u32 {
        self.st.schema_version
    }
    fn shares_v2(&self) -> Result<&[ShareV2], NasError> {
        Ok(&self.st.shares)
    }
    fn audit_head(&self) -> Result<&AuditHead, NasError> {
        Ok(&self.st.audit_head)
    }
    fn audit_tail_status(&self) -> Result<AuditTailStatus, NasError> {
        Ok(
            match audit::classify_tail(self.audit, &to_anchor(&self.st.audit_head)).status {
                TailStatus::Valid => AuditTailStatus::Valid,
                TailStatus::Pending => AuditTailStatus::Pending,
                TailStatus::Broken => AuditTailStatus::Broken,
            },
        )
    }
    fn audit_bytes(&self) -> Result<Vec<u8>, NasError> {
        Ok(self.audit.to_vec())
    }
    fn legacy_audit(&self) -> Result<Option<nasone_core::backend::LegacyAuditRecord>, NasError> {
        Ok(None)
    }
    fn time_floor(&self) -> Result<u64, NasError> {
        Ok(self.st.time_floor)
    }
    fn key_generation(&self) -> Result<u64, NasError> {
        Ok(self.st.key_generation)
    }
    fn token_key(&self) -> Result<TokenKey, NasError> {
        Ok(self.key.clone())
    }
    fn consumed_nonce(&self, nonce: &str) -> Result<Option<&ConsumedNonce>, NasError> {
        Ok(self.st.consumed_nonces.iter().find(|n| n.nonce == nonce))
    }
    fn approval(&self, nonce: &str) -> Result<Option<&ApprovalRecord>, NasError> {
        Ok(self.st.approvals.iter().find(|a| a.nonce == nonce))
    }
    fn disks(&self) -> Result<&[Disk], NasError> {
        self.v3()?;
        Ok(&self.st.disks)
    }
    fn pools(&self) -> Result<&[Pool], NasError> {
        self.v3()?;
        Ok(&self.st.pools)
    }
    fn volumes(&self) -> Result<&[Volume], NasError> {
        self.v3()?;
        Ok(&self.st.volumes)
    }
    fn jobs(&self) -> Result<&[Job], NasError> {
        self.v3()?;
        Ok(&self.st.jobs)
    }
    fn job_duration_secs(&self, _kind: JobKind) -> Result<u64, NasError> {
        self.v3()?;
        Ok(self.job_secs)
    }
}

impl Txn for Snap<'_> {
    fn create_share(&mut self, _share: Share) -> Result<(), NasError> {
        Err(NasError::internal("first-batch share staging is unused"))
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
            uid: self.allocate_uid()?,
            name: input.name,
            volume: input.volume,
            description: input.description,
        };
        self.st.shares.push(share.clone());
        Ok(share)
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
    fn allocate_uid(&mut self) -> Result<Uid, NasError> {
        let uid = self.st.next_uid;
        self.st.next_uid += 1;
        Ok(uid)
    }
    fn update_disk(&mut self, disk: Disk) -> Result<(), NasError> {
        self.v3()?;
        let slot = self
            .st
            .disks
            .iter_mut()
            .find(|d| d.uid == disk.uid)
            .ok_or_else(|| NasError::not_found("no such disk"))?;
        *slot = disk;
        Ok(())
    }
    fn update_pool(&mut self, pool: Pool) -> Result<(), NasError> {
        self.v3()?;
        let slot = self
            .st
            .pools
            .iter_mut()
            .find(|p| p.uid == pool.uid)
            .ok_or_else(|| NasError::not_found("no such pool"))?;
        *slot = pool;
        Ok(())
    }
    fn start_job(&mut self, job: Job) -> Result<(), NasError> {
        self.v3()?;
        if job.phase != JobPhase::Running || job.id >= self.st.next_uid {
            return Err(NasError::internal(
                "a started Job is running with an allocated id",
            ));
        }
        if self.claiming_job(&job.claims)?.is_some() {
            return Err(NasError::internal("the backend refuses a double claim"));
        }
        self.st.jobs.push(job);
        Ok(())
    }
    fn job_settlement(&mut self, id: Uid) -> Result<JobSettlement, NasError> {
        self.v3()?;
        self.job_mut(id)?;
        self.settlements.fetch_add(1, Ordering::SeqCst);
        Ok(if self.fail_next.swap(false, Ordering::SeqCst) {
            JobSettlement::Failed(NasError::backend("simulated job failure (job_fail)"))
        } else {
            JobSettlement::Succeeded
        })
    }
    fn finish_job(
        &mut self,
        id: Uid,
        phase: JobPhase,
        finished_at: u64,
        error: Option<NasError>,
    ) -> Result<Job, NasError> {
        self.v3()?;
        let finished_rev = self.st.revision + 1;
        let job = self.job_mut(id)?;
        if job.phase.is_terminal() || !phase.is_terminal() {
            return Err(NasError::internal("only the first terminal transition"));
        }
        let progress = job.terminal_progress(phase, finished_at)?;
        job.phase = phase;
        job.finished_at = Some(finished_at);
        job.finished_rev = Some(finished_rev);
        job.progress_pct = Some(progress);
        job.error = error;
        let done = job.clone();
        // Keep the newest 256 terminal Jobs by `finished_rev`.
        let mut terminal: Vec<Revision> =
            self.st.jobs.iter().filter_map(|j| j.finished_rev).collect();
        if terminal.len() > RETAINED {
            terminal.sort_unstable();
            let cut = terminal[terminal.len() - RETAINED - 1];
            self.st
                .jobs
                .retain(|j| j.finished_rev.is_none_or(|r| r > cut));
        }
        Ok(done)
    }
}

impl MemV3 {
    /// A profile right after `nas init` (or a migration) with `disks`
    /// unused disks: revision 0, one `chain_start` line, key generation 1.
    pub fn new(schema_version: u32, disks: u32, supported: &'static [&'static str]) -> Self {
        let mut rec = Map::new();
        rec.insert("revision".into(), json!(0));
        let g = audit::genesis(&[], rec).unwrap_or_else(|_| unreachable!());
        let state = V3State {
            schema_version,
            revision: 0,
            next_uid: Uid::from(disks) + 1,
            shares: Vec::new(),
            disks: (1..=disks).map(|n| disk(Uid::from(n), n)).collect(),
            pools: Vec::new(),
            volumes: Vec::new(),
            jobs: Vec::new(),
            consumed_nonces: Vec::new(),
            approvals: Vec::new(),
            key_generation: 1,
            time_floor: 0,
            audit_head: to_head(g.head),
        };
        let state_bytes = serialize(&state);
        Self {
            files: Mutex::new(Files {
                state,
                state_bytes,
                audit: g.append,
                key: initial_key(),
                faults: Faults::default(),
            }),
            on_lock: Mutex::new(None),
            job_secs: AtomicU64::new(10),
            fail_next: AtomicBool::new(false),
            commits: AtomicUsize::new(0),
            settlements: AtomicUsize::new(0),
            supported,
        }
    }

    /// Runs `hook` each time the exclusive lock is taken.
    pub fn set_on_lock(&self, hook: impl Fn() + Send + Sync + 'static) {
        *lock(&self.on_lock) = Some(Box::new(hook));
    }

    pub fn clear_on_lock(&self) {
        *lock(&self.on_lock) = None;
    }

    /// `(state bytes, audit bytes)` as on disk.
    pub fn files(&self) -> (Vec<u8>, Vec<u8>) {
        let f = lock(&self.files);
        (f.state_bytes.clone(), f.audit.clone())
    }

    pub fn state(&self) -> V3State {
        lock(&self.files).state.clone()
    }

    pub fn job(&self, id: Uid) -> Option<Job> {
        self.state().jobs.into_iter().find(|j| j.id == id)
    }

    pub fn audit_lines(&self) -> Vec<Value> {
        let f = lock(&self.files);
        String::from_utf8_lossy(&f.audit)
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Rewrites one byte of the first audit line (same length), so the
    /// chain no longer matches the recorded head: the tail is `broken`.
    pub fn tamper_audit(&self) {
        let mut f = lock(&self.files);
        let at = f
            .audit
            .iter()
            .position(u8::is_ascii_digit)
            .expect("an audit line with a digit");
        f.audit[at] = if f.audit[at] == b'9' {
            b'8'
        } else {
            f.audit[at] + 1
        };
    }

    pub fn faults(&self, f: impl FnOnce(&mut Faults)) {
        f(&mut lock(&self.files).faults);
    }

    /// Seeds the `home-4bay-degraded` shape (persisted, no audit): `pool1`
    /// (RAID 5) over `disk1`..`disk3` with `disk2` failed, `degraded`, and
    /// `volume1` on it; the other disks stay unused. Returns the pool and
    /// the volume.
    pub fn seed_degraded_pool(&self) -> (Pool, Volume) {
        let mut f = lock(&self.files);
        let pool_uid = f.state.next_uid;
        let volume_uid = pool_uid + 1;
        f.state.next_uid += 2;
        let members: Vec<Uid> = f.state.disks.iter().take(3).map(|d| d.uid).collect();
        for d in f.state.disks.iter_mut().take(3) {
            d.pool = Some(pool_uid);
            d.status = DiskStatus::InPool;
        }
        f.state.disks[1].status = DiskStatus::Failed;
        let pool = Pool {
            uid: pool_uid,
            name: Name::new("pool1").unwrap_or_else(|_| unreachable!()),
            raid: Raid::Raid5,
            disks: members,
            status: PoolStatus::Degraded,
            size_bytes: 8_000_000_000_000,
        };
        let volume = Volume {
            uid: volume_uid,
            name: Name::new("volume1").unwrap_or_else(|_| unreachable!()),
            pool: pool_uid,
            fs: VolumeFs::Btrfs,
            size_bytes: 6_000_000_000_000,
            used_bytes: 1_000_000_000_000,
        };
        f.state.pools.push(pool.clone());
        f.state.volumes.push(volume.clone());
        f.state_bytes = serialize(&f.state);
        (pool, volume)
    }

    /// Adds a share (persisted, no audit).
    pub fn seed_share(&self, name: &str) -> ShareV2 {
        let mut f = lock(&self.files);
        let share = ShareV2 {
            uid: f.state.next_uid,
            name: Name::new(name).unwrap_or_else(|_| unreachable!()),
            volume: "volume1".into(),
            description: None,
        };
        f.state.next_uid += 1;
        f.state.shares.push(share.clone());
        f.state_bytes = serialize(&f.state);
        share
    }

    fn snap<'a>(&'a self, f: &'a Files) -> Snap<'a> {
        Snap {
            st: f.state.clone(),
            audit: &f.audit,
            key: f.key.clone(),
            job_secs: self.job_secs.load(Ordering::SeqCst),
            fail_next: &self.fail_next,
            settlements: &self.settlements,
        }
    }

    fn refusal_locked(f: &mut Files, refusal: &Refusal) -> RefusalOutcome {
        if f.state.schema_version < 3 {
            return RefusalOutcome::Skipped;
        }
        let mut record = refusal.record().clone();
        record.insert("revision".into(), json!(f.state.revision));
        match audit::refusal_append(&f.audit, &to_anchor(&f.state.audit_head), record) {
            Ok((_, bytes)) => {
                f.audit.extend_from_slice(&bytes);
                RefusalOutcome::Recorded
            }
            Err(blocked) => RefusalOutcome::NotRecorded(
                NasError::precondition("the refusal cannot be appended")
                    .with_reason(blocked.reason()),
            ),
        }
    }
}

impl Backend for MemV3 {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "memv3",
            simulated: true,
            supported: self.supported,
        }
    }

    fn probe(&self) -> StateProbe {
        StateProbe::Healthy {
            revision: lock(&self.files).state.revision,
        }
    }

    fn init(&self, _seed: &str) -> Result<Revision, NasError> {
        Err(NasError::already_exists("state exists"))
    }

    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        let files = lock(&self.files);
        f(&self.snap(&files))
    }

    fn write(&self, _attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        Err(WriteError::Uncommitted(NasError::internal(
            "this profile is written only through write_v3",
        )))
    }

    fn read_locked(
        &self,
        f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>,
    ) -> Result<(), NasError> {
        let files = lock(&self.files);
        f(&self.snap(&files))
    }

    fn write_v2(&self, _attempt: V2WriteAttempt<'_>) -> Result<V2WriteOutcome, WriteError> {
        Err(WriteError::Uncommitted(NasError::internal(
            "a third-batch backend is written only through write_v3",
        )))
    }

    fn write_v3(&self, attempt: V3WriteAttempt<'_>) -> Result<V3WriteOutcome, WriteError> {
        let mut files = lock(&self.files);
        if let Some(hook) = &*lock(&self.on_lock) {
            hook();
        }
        // ADR-003 §5.1: the version read under this lock decides first.
        require_v3(files.state.schema_version).map_err(WriteError::Uncommitted)?;
        let anchor = to_anchor(&files.state.audit_head);
        let tail = audit::classify_tail(&files.audit, &anchor);
        match attempt {
            V3WriteAttempt::DryRun(f) => {
                f(&self.snap(&files)).map_err(WriteError::Uncommitted)?;
                Ok(V3WriteOutcome::Planned(files.state.revision))
            }
            V3WriteAttempt::Commit(f) => {
                if let Some(b) = tail.broken {
                    return Err(WriteError::Uncommitted(b.to_error()));
                }
                let mut snap = self.snap(&files);
                let decision = f(&mut snap).map_err(WriteError::Uncommitted)?;
                let mut staged = snap.st;
                match decision {
                    V3WriteDecision::Unchanged => {
                        Ok(V3WriteOutcome::Unchanged(files.state.revision))
                    }
                    V3WriteDecision::Refuse(refusal) => {
                        let audit = Self::refusal_locked(&mut files, &refusal);
                        let (error, _) = refusal.into_parts();
                        Ok(V3WriteOutcome::Refused { error, audit })
                    }
                    V3WriteDecision::Commit { kind, mut audit } => {
                        if kind == CommitKind::Migrate {
                            return Err(WriteError::Uncommitted(NasError::precondition(
                                "Schema migrations require the explicit migration operation.",
                            )));
                        }
                        let revision = files.state.revision + 1;
                        audit.insert("revision".into(), json!(revision));
                        let plan =
                            audit::commit_append(&files.audit, &anchor, kind.line_kind(), audit)
                                .map_err(|e| WriteError::Uncommitted(e.to_error()))?;
                        if std::mem::take(&mut files.faults.state_persist) {
                            return Err(WriteError::Uncommitted(NasError::backend(
                                "cannot replace state.json (injected)",
                            )));
                        }
                        staged.revision = revision;
                        staged.audit_head = to_head(plan.head);
                        // Commit point.
                        files.state_bytes = serialize(&staged);
                        files.state = staged;
                        self.commits.fetch_add(1, Ordering::SeqCst);
                        if std::mem::take(&mut files.faults.audit_append) {
                            return Err(WriteError::Committed {
                                revision,
                                source: NasError::backend("audit append failed (injected)"),
                            });
                        }
                        files.audit.extend_from_slice(&plan.append);
                        Ok(V3WriteOutcome::Committed(revision))
                    }
                }
            }
        }
    }

    fn append_refusal(&self, refusal: &Refusal) -> RefusalOutcome {
        let mut files = lock(&self.files);
        Self::refusal_locked(&mut files, refusal)
    }
}
