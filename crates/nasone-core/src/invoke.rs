//! Invocation contract shared by front ends (ADR-001 §3.1, ADR-002 §9):
//! [`Actor`], [`Approval`], [`InvokeRequest`], the [`Invoker`] trait and the
//! [`Clock`] abstraction.
//!
//! [`Ctx`] is what capabilities receive. [`LocalInvoker`] is the in-process
//! pipeline and the only permission boundary (ADR-001 §5.1–5.3).

use std::cell::Cell;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::audit::{Anchor, classify_tail};
use crate::backend::{
    AuditTailStatus, Backend, CommitKind, ConsumedNonce, Refusal, RefusalContext, RefusalOutcome,
    Txn, V2WriteAttempt, V2WriteDecision, V2WriteOutcome, View, WriteAttempt, WriteError,
    WriteOutcome,
};
use crate::domain::Revision;
use crate::envelope::{Confirmation, Envelope, EnvelopePlan, Meta, Plan, Warning, warning};
use crate::error::{ErrorCode, NasError, reason};
use crate::policy::{
    DEFAULT_PROFILE, PolicyRequest, Profile, ResolvedProfile, evaluate, load_profiles_config,
    profile_dir, resolve_profile,
};
use crate::registry::{
    ErasedWrite, Handler, RegisteredCapability, Registry, Risk, TransportFields,
    strip_transport_fields,
};
use crate::token::{self, Binding, Caller, TokenKey, TokenPayload, TokenSummary};

/// Who is acting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ActorKind {
    /// A person at a terminal.
    Human,
    /// An automated agent.
    Agent,
}

/// Which front end the request came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Via {
    /// `nas` CLI.
    Cli,
    /// `nas-mcp` server.
    Mcp,
}

/// The caller of a capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct Actor {
    /// Human or agent.
    pub kind: ActorKind,
    /// Display name (e.g. OS user or MCP client name).
    pub name: String,
    /// Front end.
    pub via: Via,
}

impl Actor {
    /// Creates an actor.
    pub fn new(kind: ActorKind, name: impl Into<String>, via: Via) -> Self {
        Self {
            kind,
            name: name.into(),
            via,
        }
    }
}

/// Where a human approval came from (ADR-002 K8, §4.5); recorded in the
/// `commit` audit line as `approval.source`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ApprovalSource {
    /// Interactive confirmation on the CLI's controlling terminal.
    Terminal,
    /// A record written by `nas approve <token>` (found in state, never
    /// carried by a request).
    Ledger,
    /// MCP elicitation accepted by the client (`--approval elicitation`).
    Elicitation,
}

impl ApprovalSource {
    /// Lowercase name (`"terminal"`, `"ledger"`, `"elicitation"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            ApprovalSource::Terminal => "terminal",
            ApprovalSource::Ledger => "ledger",
            ApprovalSource::Elicitation => "elicitation",
        }
    }
}

/// A human approval attached to a request by trusted front-end code
/// (ADR-002 K8).
///
/// It is deliberately **not** `Deserialize` and has private fields: no
/// external input (JSON, MCP arguments, flags) can produce one. Front ends
/// construct it only after their own approval step succeeded:
/// [`Approval::terminal`] after the controlling-terminal prompt,
/// [`Approval::elicitation`] after an accepted MCP elicitation. Ledger
/// approvals are looked up in state by the invoker and never travel in a
/// request. An approval never replaces the plan token: the invoker still
/// verifies the token and binds the approval to it (ADR-002 §4.4 step 7).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Approval {
    source: ApprovalSource,
    by: String,
}

impl Approval {
    /// Approval typed by `by` at the CLI's controlling terminal.
    pub fn terminal(by: impl Into<String>) -> Self {
        Self {
            source: ApprovalSource::Terminal,
            by: by.into(),
        }
    }

    /// Approval accepted through MCP elicitation by client `by`.
    pub fn elicitation(by: impl Into<String>) -> Self {
        Self {
            source: ApprovalSource::Elicitation,
            by: by.into(),
        }
    }

    /// Approval found in the ledger (invoker only).
    pub(crate) fn ledger(by: impl Into<String>) -> Self {
        Self {
            source: ApprovalSource::Ledger,
            by: by.into(),
        }
    }

    /// Source of the approval.
    pub fn source(&self) -> ApprovalSource {
        self.source
    }

    /// Who approved (OS user or client name; for audit only, not
    /// authentication).
    pub fn by(&self) -> &str {
        &self.by
    }
}

/// A request to run one capability.
///
/// Not `Deserialize` (ADR-002 §9): requests are built by front-end code,
/// never parsed from external input, so [`Approval`] cannot be smuggled in.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct InvokeRequest {
    /// Capability id.
    pub capability: String,
    /// Raw input. Transport fields may still be inside; the invoker strips
    /// and checks them.
    pub input: Value,
    /// Dry-run flag given outside `input` (e.g. CLI `--dry-run`): `None` when
    /// not given. `Some(_)` on a read/probe capability is `E_VALIDATION`.
    pub dry_run: Option<bool>,
    /// Plan token given outside `input` (e.g. CLI `--confirm-token`).
    pub confirm_token: Option<String>,
    /// Human approval obtained by the front end, if any.
    pub approval: Option<Approval>,
    /// Caller.
    pub actor: Actor,
}

impl InvokeRequest {
    /// Request with no transport fields and no approval.
    pub fn new(capability: impl Into<String>, input: Value, actor: Actor) -> Self {
        Self {
            capability: capability.into(),
            input,
            dry_run: None,
            confirm_token: None,
            approval: None,
            actor,
        }
    }

    /// Builds a request from raw front-end input, moving `dry_run` and
    /// `confirm_token` out of `input` (ADR-001 §4.1). Fails with
    /// `E_VALIDATION` if they have the wrong type (including an explicit
    /// `null`) or if `input` names a reserved field (`approval`, `actor`).
    /// An explicit `"dry_run": false` is kept as `Some(false)`. Whether the
    /// capability accepts the fields is checked by the invoker.
    pub fn from_raw_input(
        capability: impl Into<String>,
        mut input: Value,
        actor: Actor,
    ) -> Result<Self, NasError> {
        let transport = strip_transport_fields(&mut input)?;
        Ok(Self {
            capability: capability.into(),
            input,
            dry_run: transport.dry_run,
            confirm_token: transport.confirm_token,
            approval: None,
            actor,
        })
    }

    /// Sets `dry_run` (`None` = not given).
    #[must_use]
    pub fn with_dry_run(mut self, dry_run: Option<bool>) -> Self {
        self.dry_run = dry_run;
        self
    }

    /// Sets `confirm_token`.
    #[must_use]
    pub fn with_confirm_token(mut self, token: impl Into<String>) -> Self {
        self.confirm_token = Some(token.into());
        self
    }

    /// Attaches a human approval obtained by the front end.
    #[must_use]
    pub fn with_approval(mut self, approval: Approval) -> Self {
        self.approval = Some(approval);
        self
    }
}

/// Merges a transport value given outside the input with one found inside
/// it: either may be absent; both present must agree, otherwise
/// `E_VALIDATION` (`transport_field_conflict`).
fn merge_transport<T: PartialEq>(
    field: &'static str,
    outer: Option<T>,
    inner: Option<T>,
) -> Result<Option<T>, NasError> {
    match (outer, inner) {
        (Some(a), Some(b)) if a != b => Err(NasError::validation(format!(
            "`{field}` was given twice with different values"
        ))
        .with_detail("field", field)
        .with_reason(crate::error::reason::TRANSPORT_FIELD_CONFLICT)),
        (a, b) => Ok(a.or(b)),
    }
}

/// Context passed to every capability call.
///
/// Inside `ReadCapability::read` and `WriteCapability::{plan, apply}` the
/// backend lock or view is already held: use the supplied view/transaction
/// and never call back into `backend`.
pub struct Ctx<'a> {
    /// Backend of this process.
    pub backend: &'a dyn Backend,
    /// Effective profile.
    pub profile: &'a Profile,
    /// Caller.
    pub actor: Actor,
    /// Request id of this call (also in the envelope and audit line).
    pub request_id: String,
    /// Clock.
    pub clock: &'a dyn Clock,
}

/// Runs capabilities and always answers with an envelope. Front ends only go
/// through this trait so a remote implementation can replace the local one.
pub trait Invoker {
    /// Runs one request.
    fn invoke(&self, req: InvokeRequest) -> Envelope;

    /// The read-only verdict for redeeming a high-risk plan token
    /// (ADR-002 §4.4 steps 0–7) under the shared state lock, without
    /// writing anything: the stateless checks, then the tail, the profile and
    /// policy re-read inside the lock, the effective time read inside the
    /// lock, the key, the token and its binding (policy hash recomputed), the
    /// expiry, the replay check, a re-plan with its fingerprint, and the
    /// approval.
    ///
    /// `Ok(Missing)` means only a human approval is missing: a front end may
    /// ask for one, then must still go through [`invoke`](Self::invoke),
    /// which repeats the whole verdict under the exclusive lock. `Ok(Approved)`
    /// means the request (or the ledger) already carries an approval. `Err`
    /// is the error [`invoke`](Self::invoke) would return for this request
    /// on the same snapshot; do not ask a human then.
    ///
    /// The default refuses with `E_UNSUPPORTED`, so a front end never asks.
    fn approval_verdict(&self, req: &InvokeRequest) -> Result<ApprovalVerdict, NasError> {
        Err(NasError::unsupported(format!(
            "this invoker gives no read-only verdict for `{}`",
            req.capability
        ))
        .with_detail("capability", req.capability.as_str()))
    }
}

/// Result of [`Invoker::approval_verdict`] when steps 0–6 of ADR-002 §4.4
/// pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalVerdict {
    /// Step 7 finds no approval: only a human approval is missing.
    Missing(PendingApproval),
    /// Step 7 passes (the request's approval or a ledger record).
    Approved,
}

/// A verified plan token that only lacks a human approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApproval {
    /// Capability id from the verified payload.
    pub capability: String,
    /// Verified summary (`affected`, `removes`, `data_loss`).
    pub summary: TokenSummary,
    /// Expiry (Unix seconds).
    pub exp: u64,
    /// Effective time inside the lock (Unix seconds).
    pub now: u64,
    /// State revision of the snapshot.
    pub revision: Revision,
}

/// Source of wall-clock time (injectable for tests and audit timestamps).
pub trait Clock: Send + Sync {
    /// Current time.
    fn now(&self) -> SystemTime;

    /// Milliseconds since the Unix epoch (0 if the clock is before it).
    fn now_unix_ms(&self) -> u64 {
        self.now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A clock frozen at a fixed instant (for tests).
#[derive(Debug, Clone, Copy)]
pub struct FixedClock(pub SystemTime);

impl FixedClock {
    /// Clock frozen at `ms` milliseconds after the Unix epoch.
    pub fn from_unix_ms(ms: u64) -> Self {
        Self(UNIX_EPOCH + Duration::from_millis(ms))
    }
}

impl Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// Audit file name inside the profile directory.
pub const AUDIT_FILE: &str = "audit.jsonl";

/// Destination of audit lines. Backends call it while still holding the write
/// lock, after the commit (ADR-001 §5.2 step 8). Tests inject failures here.
pub trait AuditSink: Send + Sync {
    /// Appends one record as one line.
    fn append(&self, record: &Map<String, Value>) -> Result<(), NasError>;
}

/// Appends audit lines to `<state_dir>/profiles/<profile>/audit.jsonl` with a
/// plain append (one `write_all` per line). Creates the file, never the
/// directory (only `nas init` creates directories).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileAuditSink {
    path: PathBuf,
}

impl FileAuditSink {
    /// Sink writing to `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Sink for `profile` under `state_dir`.
    pub fn for_profile(state_dir: &Path, profile: &str) -> Self {
        Self::new(profile_dir(state_dir, profile).join(AUDIT_FILE))
    }

    /// Path of the audit file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AuditSink for FileAuditSink {
    fn append(&self, record: &Map<String, Value>) -> Result<(), NasError> {
        let fail = |what: &str, e: &dyn std::fmt::Display| {
            NasError::backend(format!(
                "cannot {what} audit file {}: {e}",
                self.path.display()
            ))
            .with_detail("file", self.path.display().to_string())
        };
        let mut line = serde_json::to_string(record).map_err(|e| fail("encode", &e))?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| fail("open", &e))?;
        file.write_all(line.as_bytes())
            .map_err(|e| fail("append to", &e))?;
        file.flush().map_err(|e| fail("flush", &e))
    }
}

/// Formats Unix milliseconds as RFC 3339 UTC (`2026-12-07T01:02:03.004Z`).
pub fn format_rfc3339_ms(unix_ms: u64) -> String {
    let secs = unix_ms / 1000;
    let ms = unix_ms % 1000;
    let days = i64::try_from(secs / 86_400).unwrap_or(i64::MAX / 2);
    let rem = secs % 86_400;
    // Civil-from-days (H. Hinnant), valid for the proleptic Gregorian calendar.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Fields of one audit line (ADR-001 §5.3).
#[derive(Debug, Clone, Copy)]
pub struct AuditEntry<'a> {
    /// Time in Unix milliseconds.
    pub unix_ms: u64,
    /// Request id.
    pub request_id: &'a str,
    /// Caller.
    pub actor: &'a Actor,
    /// Profile name.
    pub profile: &'a str,
    /// Capability id.
    pub capability: &'a str,
    /// Capability risk.
    pub risk: Risk,
    /// Validated input (transport fields stripped).
    pub input: &'a Value,
    /// Dry-run flag (always false for committed changes in the first batch).
    pub dry_run: bool,
    /// Committed revision.
    pub revision: Revision,
}

impl AuditEntry<'_> {
    /// The audit object: `ts, request_id, actor, profile, capability, risk,
    /// input, dry_run, result{ok, code}, revision`.
    pub fn to_record(&self) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert("ts".into(), json!(format_rfc3339_ms(self.unix_ms)));
        m.insert("request_id".into(), json!(self.request_id));
        m.insert(
            "actor".into(),
            serde_json::to_value(self.actor).unwrap_or(Value::Null),
        );
        m.insert("profile".into(), json!(self.profile));
        m.insert("capability".into(), json!(self.capability));
        m.insert("risk".into(), json!(self.risk.as_str()));
        m.insert("input".into(), self.input.clone());
        m.insert("dry_run".into(), json!(self.dry_run));
        m.insert("result".into(), json!({ "ok": true, "code": null }));
        m.insert("revision".into(), json!(self.revision));
        m
    }
}

// LocalInvoker
// ---------------------------------------------------------------------------

/// Successful result of one dispatch.
enum Outcome {
    /// Capability output (`data`).
    Data(Value),
    /// Dry-run plan, with a confirmation for high-risk capabilities.
    Plan(EnvelopePlan),
}

/// What one dispatch observed besides its result.
#[derive(Default)]
struct Observed {
    /// Revision read or committed, if any.
    revision: Option<Revision>,
    /// Warnings for the envelope.
    warnings: Vec<Warning>,
    /// Name of the profile the call was evaluated under, once resolved.
    profile: Option<String>,
}

/// Result of a high-risk issue step under the lock (ADR-002 §4.1 step 1).
struct Issued {
    plan: Plan,
    key: TokenKey,
    now: u64,
    tail: AuditTailStatus,
    profile: Profile,
}

/// Steps 0–6 of ADR-002 §4.4 passed on one locked snapshot.
struct Checked {
    payload: TokenPayload,
    digest: String,
    now: u64,
}

/// `E_CONFIRMATION_REQUIRED` / `approval_pending` (ADR-002 §4.4 step 7).
fn approval_pending(cap: &RegisteredCapability) -> NasError {
    NasError::new(
        ErrorCode::ConfirmationRequired,
        format!(
            "`{}` needs a human approval of this plan token: run `nas approve <token>` at a \
             terminal",
            cap.id()
        ),
    )
    .with_detail("capability", cap.id())
    .with_reason(reason::APPROVAL_PENDING)
}

/// The `audit_chain_broken` refusal of a commit on a broken tail, with the
/// break as `Backend::write_v2` reports it (ADR-002 §4.4 step 0).
fn broken_tail_error(view: &dyn View) -> NasError {
    let exact = view.audit_head().ok().and_then(|head| {
        let bytes = view.audit_bytes().ok()?;
        let anchor = Anchor {
            seq: head.seq,
            hash: head.hash.clone(),
            offset: head.offset,
            unconfirmed: head.unconfirmed.clone().into_bytes(),
        };
        classify_tail(&bytes, &anchor).broken
    });
    exact.map_or_else(
        || {
            NasError::precondition("the audit chain is broken")
                .with_reason(reason::AUDIT_CHAIN_BROKEN)
                .with_hint("see `nas audit verify`; recover with `nas audit reanchor`")
        },
        |b| b.to_error(),
    )
}

/// The in-process invoker and the only permission boundary (ADR-001 §5,
/// ADR-002 §4.4).
///
/// **Outside the lock** it only makes stateless refusals, in this order:
/// capability lookup, stripping transport fields (`dry_run`,
/// `confirm_token`; the reserved `approval`/`actor` are `E_VALIDATION`),
/// the transport check, the secret-input `Via` check
/// (`secret_input_not_allowed_via_mcp`, before any decoding), input
/// validation, and the plan-token syntax (`malformed`).
///
/// **Read and probe** capabilities then evaluate the policy (re-resolved
/// for this call) and run; they never write.
///
/// **Write-level** capabilities evaluate the policy and run inside one
/// [`Backend::write_v2`] call: the backend re-reads state and classifies
/// the audit tail under its exclusive lock, the invoker plans (and
/// applies), and the backend seals the audit line and commits in the
/// ADR-002 §6.2 order. A commit with a non-empty plan also advances
/// `time_floor` to `max(clock, time_floor)` and purges expired nonces and
/// approvals in the same transaction (§4.4 step 8).
///
/// **High-risk** (`destructive`/`admin`) capabilities run the whole verdict
/// of ADR-002 §4.4 inside the exclusive lock of one `write_v2` call:
///
/// 0. (backend) healthy v2 state, read-only tail classification, a broken
///    tail refuses commits with `audit_chain_broken`; effective time
///    `now = max(clock, time_floor)`;
/// 1. policy: `config.toml` re-read and the profile re-resolved (never the
///    startup profile) — `E_CONFIG`, `E_PERMISSION_DENIED`;
/// 2. key: [`View::token_key`] (protection, platform, generation checked by
///    the backend) and its generation against `key_generation`;
/// 3. token present (`token_missing`), MAC (`signature`, `malformed`), then
///    `cap`, `input_mac`, `caller`, `profile`, `policy` (`policy_changed`);
/// 4. expiry against the effective time (`expired`, including time spent
///    queued for the lock);
/// 5. replay (`replayed`), before re-planning, so a deleted target still
///    reports `replayed`;
/// 6. re-plan and fingerprint (`state_changed`); domain errors surface here;
/// 7. approval: the request's front-end [`Approval`] or a matching,
///    unexpired ledger record (`approval_pending`);
/// 8. commit: `apply`, consume the nonce (which also drops its ledger
///    record), advance `time_floor` to `now` (pruning expired records), and
///    let the backend seal, replace the state (commit point) and append,
///    completing a pending tail in the same append.
///
/// A dry-run of a high-risk capability runs steps 0–2 and `plan()` under the
/// lock, then signs the token after unlocking and returns
/// `plan.confirmation`. It never repairs the tail and warns with
/// `W_AUDIT_TAIL_PENDING`/`W_AUDIT_CHAIN_BROKEN`.
///
/// Refusals of a validated, non-dry-run high-risk request with
/// `E_PERMISSION_DENIED` (policy), `E_CONFIRMATION_REQUIRED`,
/// `E_PLAN_INVALID` or `E_PLAN_STALE` become a [`Refusal`]: the backend
/// appends one `refusal` line only on a valid tail; otherwise the original
/// error is kept and `W_REFUSAL_NOT_RECORDED` explains why (ADR-002 §6.4).
/// A failure after the commit point is `E_PARTIAL` (`committed: true`); the
/// nonce is consumed, so resending the token reports `replayed`.
///
/// Backends that predate the v2 contract (their `write_v2` returns
/// `E_UNSUPPORTED` without running the callback) keep the first-batch write
/// path for write-level capabilities; high-risk capabilities then fail
/// closed (policy denial first, otherwise `E_UNSUPPORTED`).
pub struct LocalInvoker {
    registry: Arc<Registry>,
    backend: Arc<dyn Backend>,
    profile: Profile,
    config_error: Option<NasError>,
    config_dir: Option<PathBuf>,
    process_max_risk: Risk,
    clock: Arc<dyn Clock>,
    os_user: String,
    seq: AtomicU64,
}

/// OS user name from the process environment (`USERNAME` on Windows,
/// `USER` elsewhere, then the other one), `"unknown"` if neither is set.
pub fn os_user_from_env() -> String {
    let order: [&str; 2] = if cfg!(windows) {
        ["USERNAME", "USER"]
    } else {
        ["USER", "USERNAME"]
    };
    order
        .iter()
        .filter_map(|k| std::env::var(k).ok())
        .find(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

fn plan_error(code: ErrorCode, message: &str, why: &'static str) -> NasError {
    NasError::new(code, message.to_owned())
        .with_reason(why)
        .with_hint("run the command with --dry-run again to get a new token")
}

/// Whether `e` is the default "v2 not implemented" answer of a first-batch
/// backend that never ran the callback.
fn is_v2_unsupported(e: &WriteError, invoked: bool) -> bool {
    !invoked && matches!(e, WriteError::Uncommitted(e) if e.code == ErrorCode::Unsupported)
}

impl LocalInvoker {
    /// Creates an invoker with process `--max-risk = write`, the system
    /// clock and the OS user from the environment.
    ///
    /// Without [`with_config_dir`](Self::with_config_dir) every call uses
    /// `profile` as its policy source (tests, embedded use); front ends set
    /// the config dir so each call re-reads `config.toml`.
    pub fn new(
        registry: Arc<Registry>,
        backend: Arc<dyn Backend>,
        profile: ResolvedProfile,
    ) -> Self {
        Self {
            registry,
            backend,
            profile: profile.profile,
            config_error: profile.config_error,
            config_dir: None,
            process_max_risk: Risk::Write,
            clock: Arc::new(SystemClock),
            os_user: os_user_from_env(),
            seq: AtomicU64::new(0),
        }
    }

    /// Re-reads `<state_dir>/config.toml` and re-resolves the profile on
    /// every call (ADR-002 §4.4 step 1). The profile given to
    /// [`new`](Self::new) then only names the profile and serves
    /// [`profile`](Self::profile) / [`config_error`](Self::config_error).
    #[must_use]
    pub fn with_config_dir(mut self, state_dir: impl Into<PathBuf>) -> Self {
        self.config_dir = Some(state_dir.into());
        self
    }

    /// Sets the process-wide `--max-risk`.
    #[must_use]
    pub fn with_max_risk(mut self, max_risk: Risk) -> Self {
        self.process_max_risk = max_risk;
        self
    }

    /// Replaces the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Replaces the OS user bound into plan tokens (`caller.os_user`).
    #[must_use]
    pub fn with_os_user(mut self, os_user: impl Into<String>) -> Self {
        self.os_user = os_user.into();
        self
    }

    /// Profile resolved at startup.
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// Config error that forced the read-only fallback at startup, if any.
    pub fn config_error(&self) -> Option<&NasError> {
        self.config_error.as_ref()
    }

    /// Registry used for lookups.
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// Process-wide `--max-risk`.
    pub fn process_max_risk(&self) -> Risk {
        self.process_max_risk
    }

    /// OS user bound into plan tokens.
    pub fn os_user(&self) -> &str {
        &self.os_user
    }

    fn next_request_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!(
            "req-{:x}-{:x}-{n:x}",
            self.clock.now_unix_ms(),
            std::process::id()
        )
    }

    /// The profile in effect for this call: re-read from `config.toml` when
    /// a config dir is set, otherwise the one given at construction.
    fn current_profile(&self) -> Result<ResolvedProfile, NasError> {
        match &self.config_dir {
            Some(dir) => resolve_profile(&self.profile.name, load_profiles_config(dir)),
            None => Ok(ResolvedProfile {
                profile: self.profile.clone(),
                config_error: self.config_error.clone(),
            }),
        }
    }

    /// ADR-001 §5.1 policy for `cap` under `resolved`.
    fn check_policy(
        &self,
        cap: &RegisteredCapability,
        resolved: &ResolvedProfile,
    ) -> Result<(), NasError> {
        evaluate(&PolicyRequest {
            capability: cap.id(),
            risk: cap.spec().risk,
            profile: &resolved.profile,
            config_degraded: resolved.config_error.is_some(),
            backend_supported: self.backend.info().supported,
            process_max_risk: self.process_max_risk,
        })
        .into_result()
        .map_err(|e| match (&resolved.config_error, e.code) {
            (Some(cause), ErrorCode::Config) => e
                .with_detail("cause", cause.message.as_str())
                .with_hint("fix config.toml; see `nas doctor`"),
            _ => e,
        })
    }

    /// Resolves the profile, records its name and checks the policy.
    fn resolve_and_check(
        &self,
        cap: &RegisteredCapability,
        observed: &mut Observed,
    ) -> Result<Profile, NasError> {
        let resolved = self.current_profile()?;
        observed.profile = Some(resolved.profile.name.clone());
        self.check_policy(cap, &resolved)?;
        Ok(resolved.profile)
    }

    fn caller(&self, actor: &Actor) -> Caller {
        Caller {
            via: actor.via,
            os_user: self.os_user.clone(),
        }
    }

    fn ctx<'a>(&'a self, profile: &'a Profile, actor: &Actor, request_id: &str) -> Ctx<'a> {
        Ctx {
            backend: &*self.backend,
            profile,
            actor: actor.clone(),
            request_id: request_id.to_owned(),
            clock: &*self.clock,
        }
    }

    /// Effective time `max(clock, time_floor)` in Unix seconds (ADR-002
    /// §4.4 step 0).
    fn effective_now(&self, view: &dyn View) -> Result<u64, NasError> {
        Ok((self.clock.now_unix_ms() / 1000).max(view.time_floor()?))
    }

    /// Step 2: the protected key of the snapshot, whose generation must be
    /// the state's `key_generation`.
    fn checked_key(view: &dyn View) -> Result<TokenKey, NasError> {
        let key = view.token_key()?;
        let expected = view.key_generation()?;
        if key.generation() != expected {
            return Err(NasError::precondition(format!(
                "token.key has generation {} but the state expects {expected}",
                key.generation()
            ))
            .with_reason(reason::KEY_GENERATION_MISMATCH)
            .with_hint("run `nas key rotate` at a terminal"));
        }
        Ok(key)
    }

    /// The input as recorded in audit lines: declared fields only, secret
    /// fields as `"[redacted]"` (ADR-002 §8).
    fn audit_input(cap: &RegisteredCapability, input: &Value) -> Value {
        if !cap.has_secret_input() {
            return input.clone();
        }
        let mut out = Map::new();
        for field in cap.fields() {
            if let Some(v) = input.get(&field.name) {
                let v = if field.secret {
                    Value::from("[redacted]")
                } else {
                    v.clone()
                };
                out.insert(field.name.clone(), v);
            }
        }
        Value::Object(out)
    }

    /// Fields of a `commit` line before the backend adds `revision` and the
    /// chain fields (ADR-001 §5.3, ADR-002 §6.1).
    #[allow(clippy::too_many_arguments)]
    fn commit_record(
        &self,
        cap: &RegisteredCapability,
        req: &InvokeRequest,
        request_id: &str,
        profile: &str,
        input: &Value,
        approval: Option<(&Approval, &Caller)>,
    ) -> Map<String, Value> {
        let mut m = Map::new();
        m.insert(
            "ts".into(),
            json!(format_rfc3339_ms(self.clock.now_unix_ms())),
        );
        m.insert("request_id".into(), json!(request_id));
        m.insert(
            "actor".into(),
            serde_json::to_value(&req.actor).unwrap_or(Value::Null),
        );
        m.insert("profile".into(), json!(profile));
        m.insert("capability".into(), json!(cap.id()));
        m.insert("risk".into(), json!(cap.spec().risk.as_str()));
        m.insert("input".into(), Self::audit_input(cap, input));
        m.insert("dry_run".into(), json!(false));
        m.insert("result".into(), json!({ "ok": true, "code": null }));
        if let Some((approval, caller)) = approval {
            m.insert(
                "caller".into(),
                serde_json::to_value(caller).unwrap_or(Value::Null),
            );
            m.insert(
                "approval".into(),
                json!({ "source": approval.source().as_str(), "by": approval.by() }),
            );
        }
        m
    }

    fn refusal_context<'a>(
        &self,
        cap: &'a RegisteredCapability,
        req: &'a InvokeRequest,
        caller: &'a Caller,
        request_id: &'a str,
        profile: &'a str,
        input: &'a Value,
    ) -> RefusalContext<'a> {
        RefusalContext {
            unix_ms: self.clock.now_unix_ms(),
            request_id,
            actor: &req.actor,
            caller,
            profile,
            capability: cap,
            dry_run: false,
            input,
        }
    }

    /// Adds `W_REFUSAL_NOT_RECORDED` when an eligible refusal was not
    /// appended.
    fn note_refusal(outcome: RefusalOutcome, observed: &mut Observed) {
        if let RefusalOutcome::NotRecorded(cause) = outcome {
            let why = cause.reason().unwrap_or(cause.code.as_str()).to_owned();
            observed.warnings.push(Warning::new(
                warning::W_REFUSAL_NOT_RECORDED,
                format!(
                    "{why}: the refusal was not recorded in the audit chain ({})",
                    cause.message
                ),
            ));
        }
    }

    fn tail_warning(tail: AuditTailStatus, observed: &mut Observed) {
        match tail {
            AuditTailStatus::Valid => {}
            AuditTailStatus::Pending => observed.warnings.push(Warning::new(
                warning::W_AUDIT_TAIL_PENDING,
                "committed audit lines are not on disk yet; the next committed write or \
                 `nas audit repair` completes them",
            )),
            AuditTailStatus::Broken => observed.warnings.push(Warning::new(
                warning::W_AUDIT_CHAIN_BROKEN,
                "the audit chain is broken; writes are refused until `nas audit reanchor`",
            )),
        }
    }

    /// The input without transport fields, and the transport fields given
    /// as request fields or still inside the raw input (both must agree).
    fn transport(req: &InvokeRequest) -> Result<(Value, TransportFields), NasError> {
        let mut input = req.input.clone();
        let t = strip_transport_fields(&mut input)?;
        let transport = TransportFields {
            dry_run: merge_transport("dry_run", req.dry_run, t.dry_run)?,
            confirm_token: merge_transport(
                "confirm_token",
                req.confirm_token.clone(),
                t.confirm_token,
            )?,
        };
        Ok((input, transport))
    }

    fn dispatch(
        &self,
        req: &InvokeRequest,
        request_id: &str,
        observed: &mut Observed,
    ) -> (bool, Result<Outcome, NasError>) {
        let (input, transport) = match Self::transport(req) {
            Ok(t) => t,
            Err(e) => return (req.dry_run == Some(true), Err(e)),
        };
        let dry_run = transport.is_dry_run();
        let result = self.run(req, input, &transport, request_id, observed);
        (dry_run, result)
    }

    /// The stateless checks made outside the lock, in order: capability
    /// lookup, the transport check, the secret-input `Via` check (before any
    /// decoding) and input validation. Returns the capability and its
    /// handler.
    fn admit(
        &self,
        req: &InvokeRequest,
        input: &Value,
        transport: &TransportFields,
    ) -> Result<(&RegisteredCapability, &Handler), NasError> {
        let cap = self.registry.get(&req.capability).ok_or_else(|| {
            NasError::not_found(format!("unknown capability `{}`", req.capability))
                .with_detail("capability", req.capability.as_str())
                .with_hint("see `nas help`")
        })?;
        let id = cap.id();
        cap.check_transport(transport)?;
        if cap.has_secret_input() && req.actor.via == Via::Mcp {
            // ADR-002 K12, §8: refused before the input is decoded.
            return Err(NasError::new(
                ErrorCode::PermissionDenied,
                format!("`{id}` takes secret input and is available only through the `nas` CLI"),
            )
            .with_detail("capability", id)
            .with_reason(reason::SECRET_INPUT_NOT_ALLOWED_VIA_MCP));
        }
        cap.validate_input(input)?;
        let handler = cap.handler().ok_or_else(|| {
            NasError::internal(format!("`{id}` is registered without a handler"))
                .with_detail("capability", id)
        })?;
        Ok((cap, handler))
    }

    fn run(
        &self,
        req: &InvokeRequest,
        input: Value,
        transport: &TransportFields,
        request_id: &str,
        observed: &mut Observed,
    ) -> Result<Outcome, NasError> {
        let (cap, handler) = self.admit(req, &input, transport)?;
        match handler {
            Handler::Probe(h) => {
                let profile = self.resolve_and_check(cap, observed)?;
                let cx = self.ctx(&profile, &req.actor, request_id);
                h.run(&cx, &input).map(Outcome::Data)
            }
            Handler::Read(h) => {
                let profile = self.resolve_and_check(cap, observed)?;
                let cx = self.ctx(&profile, &req.actor, request_id);
                let mut out = None;
                self.backend.read(&mut |view: &dyn View| {
                    observed.revision = Some(view.revision());
                    out = Some(h.read(&cx, view, &input)?);
                    Ok(())
                })?;
                out.map(Outcome::Data)
                    .ok_or_else(|| NasError::internal("backend did not call the read callback"))
            }
            Handler::Write(h) if cap.is_high_risk() => {
                if transport.is_dry_run() {
                    self.issue(cap, h, &input, req, request_id, observed)
                } else {
                    self.redeem(cap, h, &input, transport, req, request_id, observed)
                }
            }
            Handler::Write(h) => {
                let profile = self.resolve_and_check(cap, observed)?;
                if transport.is_dry_run() {
                    self.plan_write(h, &input, &profile, req, request_id, observed)
                } else {
                    self.commit_write(cap, h, &input, &profile, req, request_id, observed)
                }
            }
        }
    }

    /// Write-level dry-run: plan under the lock, never write.
    fn plan_write(
        &self,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        profile: &Profile,
        req: &InvokeRequest,
        request_id: &str,
        observed: &mut Observed,
    ) -> Result<Outcome, NasError> {
        let cx = self.ctx(profile, &req.actor, request_id);
        let invoked = Cell::new(false);
        let mut plan = None;
        let mut tail = AuditTailStatus::Valid;
        let result = self
            .backend
            .write_v2(V2WriteAttempt::DryRun(&mut |view: &dyn View| {
                invoked.set(true);
                tail = view.audit_tail_status()?;
                plan = Some(h.plan(&cx, view, input)?);
                Ok(())
            }));
        match result {
            Ok(V2WriteOutcome::Planned(r)) => observed.revision = Some(r),
            Ok(_) => return Err(NasError::internal("backend wrote during a dry-run")),
            Err(e) if is_v2_unsupported(&e, invoked.get()) => {
                return self.legacy_plan(h, input, &cx, request_id, observed);
            }
            Err(e) => return Err(self.write_error(e, request_id, observed)),
        }
        Self::tail_warning(tail, observed);
        plan.map(|p| Outcome::Plan(EnvelopePlan::new(p)))
            .ok_or_else(|| NasError::internal("backend did not call the plan callback"))
    }

    /// Write-level commit: plan, apply and let the backend seal and commit.
    ///
    /// A non-empty plan also advances `time_floor` to the effective time and
    /// purges expired records in the same transaction (ADR-002 §4.4 step 8);
    /// an unchanged plan or any failure before the commit writes nothing.
    #[allow(clippy::too_many_arguments)]
    fn commit_write(
        &self,
        cap: &RegisteredCapability,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        profile: &Profile,
        req: &InvokeRequest,
        request_id: &str,
        observed: &mut Observed,
    ) -> Result<Outcome, NasError> {
        let cx = self.ctx(profile, &req.actor, request_id);
        let invoked = Cell::new(false);
        let mut output = None;
        let result = self
            .backend
            .write_v2(V2WriteAttempt::Commit(&mut |txn: &mut dyn Txn| {
                invoked.set(true);
                // Step 0: effective time, as on the high-risk path.
                let now = self.effective_now(&*txn)?;
                let plan = h.plan(&cx, &*txn, input)?;
                output = Some(h.apply(&cx, txn, input)?);
                if plan.steps.is_empty() {
                    // Idempotent and already satisfied: no commit, no
                    // revision, no audit line (staged changes discarded).
                    return Ok(V2WriteDecision::Unchanged);
                }
                // Step 8 (ADR-002 §4.4): the time floor and the purge of
                // expired nonces and approvals commit with the change.
                txn.advance_time_floor(now)?;
                Ok(V2WriteDecision::Commit {
                    kind: CommitKind::Change,
                    audit: self.commit_record(cap, req, request_id, &profile.name, input, None),
                })
            }));
        match result {
            Ok(V2WriteOutcome::Committed(r) | V2WriteOutcome::Unchanged(r)) => {
                observed.revision = Some(r);
            }
            Ok(_) => return Err(NasError::internal("backend did not commit the write")),
            Err(e) if is_v2_unsupported(&e, invoked.get()) => {
                return self.legacy_commit(cap, h, input, &cx, req, request_id, observed);
            }
            Err(e) => return Err(self.write_error(e, request_id, observed)),
        }
        output
            .map(Outcome::Data)
            .ok_or_else(|| NasError::internal("backend did not call the apply callback"))
    }

    /// First-batch dry-run path for backends without `write_v2`.
    fn legacy_plan(
        &self,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        cx: &Ctx<'_>,
        request_id: &str,
        observed: &mut Observed,
    ) -> Result<Outcome, NasError> {
        let mut plan = None;
        let mut plan_fn = |view: &dyn View| {
            plan = Some(h.plan(cx, view, input)?);
            Ok(())
        };
        match self.backend.write(WriteAttempt::DryRun(&mut plan_fn)) {
            Ok(WriteOutcome::Planned(r)) => observed.revision = Some(r),
            Ok(WriteOutcome::Committed(r)) => {
                observed.revision = Some(r);
                return Err(NasError::internal("backend committed a dry-run"));
            }
            Err(e) => return Err(self.write_error(e, request_id, observed)),
        }
        plan.map(|p| Outcome::Plan(EnvelopePlan::new(p)))
            .ok_or_else(|| NasError::internal("backend did not call the plan callback"))
    }

    /// First-batch commit path for backends without `write_v2`.
    #[allow(clippy::too_many_arguments)]
    fn legacy_commit(
        &self,
        cap: &RegisteredCapability,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        cx: &Ctx<'_>,
        req: &InvokeRequest,
        request_id: &str,
        observed: &mut Observed,
    ) -> Result<Outcome, NasError> {
        let mut output = None;
        let mut apply = |txn: &mut dyn Txn| {
            let view: &dyn View = &*txn;
            h.plan(cx, view, input)?;
            output = Some(h.apply(cx, txn, input)?);
            Ok(())
        };
        let audit_input = Self::audit_input(cap, input);
        let mut audit = |rev: Revision| {
            Ok(AuditEntry {
                unix_ms: self.clock.now_unix_ms(),
                request_id,
                actor: &req.actor,
                profile: &cx.profile.name,
                capability: cap.id(),
                risk: cap.spec().risk,
                input: &audit_input,
                dry_run: false,
                revision: rev,
            }
            .to_record())
        };
        let result = self.backend.write(WriteAttempt::Commit {
            apply: &mut apply,
            audit: &mut audit,
        });
        match result {
            Ok(WriteOutcome::Committed(r)) => observed.revision = Some(r),
            Ok(WriteOutcome::Planned(r)) => {
                observed.revision = Some(r);
                return Err(NasError::internal("backend did not commit the write"));
            }
            Err(e) => return Err(self.write_error(e, request_id, observed)),
        }
        output
            .map(Outcome::Data)
            .ok_or_else(|| NasError::internal("backend did not call the apply callback"))
    }

    /// High-risk capabilities on a backend without `write_v2`: fail closed,
    /// reporting a policy denial first.
    fn legacy_high_risk(
        &self,
        cap: &RegisteredCapability,
        observed: &mut Observed,
        unsupported: WriteError,
    ) -> NasError {
        if let Err(e) = self.resolve_and_check(cap, observed) {
            return e;
        }
        match unsupported {
            WriteError::Uncommitted(e) | WriteError::Committed { source: e, .. } => e
                .with_detail("capability", cap.id())
                .with_hint("plan tokens need a backend with the v2 state contract"),
        }
    }

    /// High-risk dry-run (ADR-002 §4.1 step 1): steps 0–2 and `plan()` under
    /// the lock, signing after unlock.
    fn issue(
        &self,
        cap: &RegisteredCapability,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        req: &InvokeRequest,
        request_id: &str,
        observed: &mut Observed,
    ) -> Result<Outcome, NasError> {
        let invoked = Cell::new(false);
        let mut issued = None;
        let mut profile_name = None;
        let result = self
            .backend
            .write_v2(V2WriteAttempt::DryRun(&mut |view: &dyn View| {
                invoked.set(true);
                // Step 0 (the backend loaded a healthy v2 snapshot).
                let now = self.effective_now(view)?;
                let tail = view.audit_tail_status()?;
                // Step 1.
                let resolved = self.current_profile()?;
                profile_name = Some(resolved.profile.name.clone());
                self.check_policy(cap, &resolved)?;
                // Step 2.
                let key = Self::checked_key(view)?;
                let cx = self.ctx(&resolved.profile, &req.actor, request_id);
                let plan = h.plan(&cx, view, input)?;
                issued = Some(Issued {
                    plan,
                    key,
                    now,
                    tail,
                    profile: resolved.profile,
                });
                Ok(())
            }));
        if profile_name.is_some() {
            observed.profile = profile_name;
        }
        match result {
            Ok(V2WriteOutcome::Planned(r)) => observed.revision = Some(r),
            Ok(_) => return Err(NasError::internal("backend wrote during a dry-run")),
            Err(e) if is_v2_unsupported(&e, invoked.get()) => {
                return Err(self.legacy_high_risk(cap, observed, e));
            }
            Err(e) => return Err(self.write_error(e, request_id, observed)),
        }
        let Issued {
            plan,
            key,
            now,
            tail,
            profile,
        } = issued.ok_or_else(|| NasError::internal("backend did not call the plan callback"))?;
        // Signing happens after the lock is released (the key is owned).
        let payload = TokenPayload {
            kg: key.generation(),
            nonce: token::new_nonce()?,
            cap: cap.id().to_owned(),
            input_mac: token::input_mac(&key, input)?,
            caller: self.caller(&req.actor),
            profile: profile.name.to_ascii_lowercase(),
            policy: token::policy_hash(&profile, self.process_max_risk),
            fp: plan.fingerprint.clone(),
            iat: now,
            exp: token::expiry(now, profile.token_ttl()),
            summary: plan_summary(&plan),
        };
        let token = token::issue(&key, &payload)?;
        let approve_command = approve_command(&profile.name, &token);
        Self::tail_warning(tail, observed);
        Ok(Outcome::Plan(EnvelopePlan::confirmed(
            plan,
            Confirmation {
                token,
                expires_at: format_rfc3339_ms(payload.exp.saturating_mul(1000)),
                approve_command,
            },
        )))
    }

    /// High-risk execution: the ADR-002 §4.4 verdict and commit.
    #[allow(clippy::too_many_arguments)]
    fn redeem(
        &self,
        cap: &RegisteredCapability,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        transport: &TransportFields,
        req: &InvokeRequest,
        request_id: &str,
        observed: &mut Observed,
    ) -> Result<Outcome, NasError> {
        let caller = self.caller(&req.actor);
        let token = transport.confirm_token.as_deref();
        // Token syntax is the last stateless check (outside the lock). A
        // malformed token is an eligible refusal.
        if let Some(t) = token
            && let Err(e) = token::parse(t)
        {
            let ctx =
                self.refusal_context(cap, req, &caller, request_id, &self.profile.name, input);
            return Err(match Refusal::new(ctx, e) {
                Ok(refusal) => {
                    Self::note_refusal(self.backend.append_refusal(&refusal), observed);
                    refusal.into_parts().0
                }
                Err(e) => e,
            });
        }
        let invoked = Cell::new(false);
        let mut output = None;
        let mut profile_name = None;
        let result = self
            .backend
            .write_v2(V2WriteAttempt::Commit(&mut |txn: &mut dyn Txn| {
                invoked.set(true);
                let resolved = self.current_profile()?;
                profile_name = Some(resolved.profile.name.clone());
                match self.verdict(
                    cap, h, input, token, &caller, &resolved, req, request_id, txn,
                ) {
                    Ok((out, decision)) => {
                        output = Some(out);
                        Ok(decision)
                    }
                    Err(e) => {
                        let ctx = self.refusal_context(
                            cap,
                            req,
                            &caller,
                            request_id,
                            &resolved.profile.name,
                            input,
                        );
                        Refusal::new(ctx, e).map(V2WriteDecision::Refuse)
                    }
                }
            }));
        if profile_name.is_some() {
            observed.profile = profile_name;
        }
        match result {
            Ok(V2WriteOutcome::Committed(r) | V2WriteOutcome::Unchanged(r)) => {
                observed.revision = Some(r);
            }
            Ok(V2WriteOutcome::Refused { error, audit }) => {
                Self::note_refusal(audit, observed);
                return Err(error);
            }
            Ok(_) => return Err(NasError::internal("backend did not commit the write")),
            Err(e) if is_v2_unsupported(&e, invoked.get()) => {
                return Err(self.legacy_high_risk(cap, observed, e));
            }
            Err(e) => return Err(self.write_error(e, request_id, observed)),
        }
        output
            .map(Outcome::Data)
            .ok_or_else(|| NasError::internal("backend did not call the apply callback"))
    }

    /// Steps 1–8 of ADR-002 §4.4 on the locked snapshot `txn`. Returns the
    /// output and the decision, or the refusal error. Staged changes are
    /// discarded by the backend on error and on `Unchanged`.
    ///
    /// Steps 0–7 are [`check_token`](Self::check_token) and
    /// [`find_approval`](Self::find_approval), the same code the read-only
    /// [`Invoker::approval_verdict`] runs under the shared lock.
    ///
    /// A re-planned plan with no steps (an idempotent change that already
    /// holds) still commits once the token and its approval verified: step 8
    /// has no exception for an empty plan, and ADR-001 §5.4 makes the nonce
    /// single-use with its consumption in the redeeming commit. The commit
    /// changes no resource, but consumes the nonce, removes the ledger
    /// record, advances `time_floor`, increments `revision` and appends a
    /// `commit` line, so a second redeem of the same token is `replayed`
    /// (step 5). The output is the handler's own (`changed: false`).
    #[allow(clippy::too_many_arguments)]
    fn verdict(
        &self,
        cap: &RegisteredCapability,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        token: Option<&str>,
        caller: &Caller,
        resolved: &ResolvedProfile,
        req: &InvokeRequest,
        request_id: &str,
        txn: &mut dyn Txn,
    ) -> Result<(Value, V2WriteDecision), NasError> {
        let profile = &resolved.profile;
        let cx = self.ctx(profile, &req.actor, request_id);
        let (checked, approval) = {
            let view: &dyn View = &*txn;
            let checked = self.check_token(cap, h, input, token, caller, resolved, &cx, view)?;
            let approval = Self::find_approval(req.approval.as_ref(), &checked, view)?
                .ok_or_else(|| approval_pending(cap))?;
            (checked, approval)
        };
        let Checked { payload, now, .. } = checked;
        // Step 8: stage the change with the nonce and the time floor.
        // An empty plan stages no resource change; the commit below still
        // consumes the nonce (no `Unchanged` shortcut for a redeemed token).
        let output = h.apply(&cx, txn, input)?;
        txn.consume_nonce(ConsumedNonce {
            nonce: payload.nonce.clone(),
            exp: payload.exp,
        })?;
        txn.advance_time_floor(now)?;
        let record = self.commit_record(
            cap,
            req,
            request_id,
            &profile.name,
            input,
            Some((&approval, caller)),
        );
        Ok((
            output,
            V2WriteDecision::Commit {
                kind: CommitKind::Change,
                audit: record,
            },
        ))
    }

    /// Steps 0 (effective time, read inside the lock) through 6 of ADR-002
    /// §4.4 on the locked snapshot `view`: policy (on `resolved`, re-read for
    /// this call), key, token presence, signature and binding (with the
    /// policy hash recomputed from `resolved`), expiry, replay, re-plan and
    /// fingerprint. Never writes.
    #[allow(clippy::too_many_arguments)]
    fn check_token(
        &self,
        cap: &RegisteredCapability,
        h: &Arc<dyn ErasedWrite>,
        input: &Value,
        token: Option<&str>,
        caller: &Caller,
        resolved: &ResolvedProfile,
        cx: &Ctx<'_>,
        view: &dyn View,
    ) -> Result<Checked, NasError> {
        let profile = &resolved.profile;
        // Step 0: effective time (tail classified by the caller).
        let now = self.effective_now(view)?;
        // Step 1: policy, re-read for this call.
        self.check_policy(cap, resolved)?;
        // Step 2: key.
        let key = Self::checked_key(view)?;
        // Step 3: token present, signature, binding.
        let Some(token) = token else {
            return Err(NasError::new(
                ErrorCode::ConfirmationRequired,
                format!(
                    "`{}` needs a plan token: run it with --dry-run first, have a human \
                     approve the token, then run it with the token",
                    cap.id()
                ),
            )
            .with_detail("capability", cap.id())
            .with_reason(reason::TOKEN_MISSING));
        };
        let payload = token::verify(&key, token)?;
        let input_mac = token::input_mac(&key, input)?;
        let profile_key = profile.name.to_ascii_lowercase();
        let policy = token::policy_hash(profile, self.process_max_risk);
        payload.check_binding(&Binding {
            cap: cap.id(),
            input_mac: &input_mac,
            caller,
            profile: &profile_key,
            policy: &policy,
        })?;
        // Step 4: expiry at the effective time (queued time included).
        payload.check_expiry(now)?;
        // Step 5: replay, before re-planning.
        if view.consumed_nonce(&payload.nonce)?.is_some() {
            return Err(plan_error(
                ErrorCode::PlanInvalid,
                "plan token rejected: it was already used",
                reason::REPLAYED,
            ));
        }
        // Step 6: re-plan; domain errors surface here.
        let plan = h.plan(cx, view, input)?;
        if plan.fingerprint != payload.fp {
            return Err(plan_error(
                ErrorCode::PlanStale,
                "plan token is stale: the target changed since the dry-run",
                reason::STATE_CHANGED,
            ));
        }
        Ok(Checked {
            digest: token::token_digest(token),
            payload,
            now,
        })
    }

    /// Step 7 of ADR-002 §4.4: the front end's approval, else a matching,
    /// unexpired ledger record; `None` when neither exists
    /// (`approval_pending`).
    fn find_approval(
        approval: Option<&Approval>,
        checked: &Checked,
        view: &dyn View,
    ) -> Result<Option<Approval>, NasError> {
        if let Some(a) = approval {
            return Ok(Some(a.clone()));
        }
        let p = &checked.payload;
        Ok(match view.approval(&p.nonce)? {
            Some(rec) if rec.matches_token(&checked.digest, &p.nonce, p.kg, checked.now) => {
                Some(Approval::ledger(rec.approved_by.clone()))
            }
            _ => None,
        })
    }

    /// [`Invoker::approval_verdict`] for this invoker.
    fn read_only_verdict(&self, req: &InvokeRequest) -> Result<ApprovalVerdict, NasError> {
        // Outside the lock: the same stateless checks as `invoke`.
        let (input, transport) = Self::transport(req)?;
        let (cap, handler) = self.admit(req, &input, &transport)?;
        let h = match handler {
            Handler::Write(h) if cap.is_high_risk() && !transport.is_dry_run() => h,
            _ => {
                return Err(NasError::validation(format!(
                    "`{}` is not the redemption of a high-risk plan token",
                    cap.id()
                ))
                .with_detail("capability", cap.id()));
            }
        };
        let token = transport.confirm_token.as_deref();
        if let Some(t) = token {
            token::parse(t)?;
        }
        let caller = self.caller(&req.actor);
        let request_id = self.next_request_id();
        let invoked = Cell::new(false);
        let mut verdict = None;
        let result = self.backend.read_locked(&mut |view: &dyn View| {
            invoked.set(true);
            // Step 0: a broken tail refuses a commit before anything else,
            // exactly as `Backend::write_v2` does; a pending tail would be
            // completed by the commit, so it does not stop the verdict.
            if view.audit_tail_status()? == AuditTailStatus::Broken {
                return Err(broken_tail_error(view));
            }
            // Step 1: the profile re-resolved inside the lock.
            let resolved = self.current_profile()?;
            let cx = self.ctx(&resolved.profile, &req.actor, &request_id);
            let checked = self.check_token(cap, h, &input, token, &caller, &resolved, &cx, view)?;
            verdict = Some(
                match Self::find_approval(req.approval.as_ref(), &checked, view)? {
                    Some(_) => ApprovalVerdict::Approved,
                    None => ApprovalVerdict::Missing(PendingApproval {
                        capability: checked.payload.cap.clone(),
                        summary: checked.payload.summary.clone(),
                        exp: checked.payload.exp,
                        now: checked.now,
                        revision: view.revision(),
                    }),
                },
            );
            Ok(())
        });
        match result {
            Ok(()) => verdict
                .ok_or_else(|| NasError::internal("backend did not call the snapshot reader")),
            Err(e) if !invoked.get() && e.code == ErrorCode::Unsupported => Err(
                self.legacy_high_risk(cap, &mut Observed::default(), WriteError::Uncommitted(e))
            ),
            Err(e) => Err(e),
        }
    }

    fn write_error(&self, e: WriteError, request_id: &str, observed: &mut Observed) -> NasError {
        match e {
            WriteError::Uncommitted(e) => e,
            WriteError::Committed {
                revision: r,
                source,
            } => {
                observed.revision = Some(r);
                NasError::partial(
                    format!(
                        "change committed at revision {r} but the audit append failed: {}",
                        source.message
                    ),
                    r,
                    request_id,
                )
                .with_detail(
                    "cause",
                    serde_json::to_value(&source).unwrap_or(Value::Null),
                )
                .with_hint(
                    "do not retry; verify with `nas share list` and `nas audit verify`; \
                     the next committed write or `nas audit repair` completes the audit tail",
                )
            }
        }
    }
}

/// Token summary of a plan (ADR-002 §4.2 `summary`): `affected` and
/// `data_loss` from the plan; `removes` are the targets of its
/// `action = "remove"` steps, in plan order (the cascaded permission entries
/// and memberships, which capabilities list sorted by UID; the principal
/// itself is the `action = "delete"` step and is in `affected`).
pub fn plan_summary(plan: &Plan) -> TokenSummary {
    let removes = plan
        .steps
        .iter()
        .filter(|s| s.action == "remove")
        .map(|s| s.target.clone())
        .collect();
    TokenSummary {
        affected: plan.affected.clone(),
        removes,
        data_loss: plan.data_loss,
    }
}

/// The command a human runs to approve `token` for `profile`
/// (`plan.confirmation.approve_command`).
pub fn approve_command(profile: &str, token: &str) -> String {
    if profile.eq_ignore_ascii_case(DEFAULT_PROFILE) {
        format!("nas approve {token}")
    } else {
        format!("nas --profile {profile} approve {token}")
    }
}

impl Invoker for LocalInvoker {
    fn approval_verdict(&self, req: &InvokeRequest) -> Result<ApprovalVerdict, NasError> {
        self.read_only_verdict(req)
    }

    fn invoke(&self, req: InvokeRequest) -> Envelope {
        let start = Instant::now();
        let request_id = self.next_request_id();
        let mut observed = Observed::default();
        let (dry_run, result) = self.dispatch(&req, &request_id, &mut observed);
        let info = self.backend.info();
        let meta = Meta {
            profile: observed
                .profile
                .take()
                .unwrap_or_else(|| self.profile.name.clone()),
            backend: info.kind.to_owned(),
            simulated: info.simulated,
            revision: observed.revision,
            duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        let envelope = match result {
            Ok(Outcome::Data(data)) => Envelope::success(req.capability, request_id, data, meta),
            Ok(Outcome::Plan(plan)) => Envelope::dry_run(req.capability, request_id, plan, meta),
            Err(e) => Envelope::failure(req.capability, request_id, dry_run, e, meta),
        };
        envelope.with_warnings(observed.warnings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::Meta;
    use crate::error::ErrorCode;
    use serde_json::json;

    fn actor() -> Actor {
        Actor::new(ActorKind::Agent, "claude", Via::Mcp)
    }

    #[test]
    fn actor_serde() {
        assert_eq!(
            serde_json::to_value(actor()).ok(),
            Some(json!({"kind": "agent", "name": "claude", "via": "mcp"}))
        );
    }

    #[test]
    fn from_raw_input_strips_transport_fields() {
        let r = InvokeRequest::from_raw_input(
            "share.create",
            json!({"name": "m", "dry_run": true, "confirm_token": "t"}),
            actor(),
        )
        .expect("ok");
        assert_eq!(r.input, json!({"name": "m"}));
        assert_eq!(r.dry_run, Some(true));
        assert_eq!(r.confirm_token.as_deref(), Some("t"));
        assert!(r.approval.is_none());

        // explicit false is kept distinct from absence
        let r =
            InvokeRequest::from_raw_input("x.y", json!({"dry_run": false}), actor()).expect("ok");
        assert_eq!(r.dry_run, Some(false));
        let r = InvokeRequest::from_raw_input("x.y", json!({}), actor()).expect("ok");
        assert_eq!(r.dry_run, None);

        for reserved in [
            json!({"approval": {"source": "terminal", "by": "me"}}),
            json!({"actor": "human"}),
            json!({"approval": null}),
        ] {
            let e = InvokeRequest::from_raw_input("share.delete", reserved.clone(), actor())
                .expect_err("reserved");
            assert_eq!(e.code, ErrorCode::Validation, "{reserved}");
            assert_eq!(e.reason(), Some("reserved_field"), "{reserved}");
        }

        for bad in [
            json!({"dry_run": "x"}),
            json!({"dry_run": null}),
            json!({"dry_run": 1}),
            json!({"confirm_token": null}),
            json!({"confirm_token": 7}),
        ] {
            let e = InvokeRequest::from_raw_input("share.create", bad.clone(), actor())
                .expect_err("bad");
            assert_eq!(e.code, ErrorCode::Validation, "{bad}");
            assert_eq!(e.details["reason"], json!("type_mismatch"), "{bad}");
        }

        let r = InvokeRequest::new("share.list", json!({}), actor()).with_dry_run(Some(true));
        assert!(r.dry_run == Some(true) && r.confirm_token.is_none());
    }

    #[test]
    fn approval_is_front_end_only() {
        let a = Approval::terminal("alice");
        assert_eq!(a.source(), ApprovalSource::Terminal);
        assert_eq!(a.by(), "alice");
        assert_eq!(
            serde_json::to_value(&a).ok(),
            Some(json!({"source": "terminal", "by": "alice"}))
        );
        assert_eq!(
            Approval::elicitation("claude-code").source().as_str(),
            "elicitation"
        );
        assert_eq!(Approval::ledger("bob").source(), ApprovalSource::Ledger);
        let r = InvokeRequest::new("share.delete", json!({"name": "m"}), actor())
            .with_confirm_token("nt1.a.b")
            .with_approval(a.clone());
        assert_eq!(r.approval, Some(a));
        assert_eq!(r.confirm_token.as_deref(), Some("nt1.a.b"));
    }

    #[test]
    fn transport_merge_rules() {
        assert_eq!(
            merge_transport::<bool>("dry_run", None, None).ok(),
            Some(None)
        );
        assert_eq!(
            merge_transport("dry_run", Some(true), None).ok(),
            Some(Some(true))
        );
        assert_eq!(
            merge_transport("dry_run", None, Some(false)).ok(),
            Some(Some(false))
        );
        assert_eq!(
            merge_transport("dry_run", Some(true), Some(true)).ok(),
            Some(Some(true))
        );
        let e = merge_transport("dry_run", Some(true), Some(false)).expect_err("conflict");
        assert_eq!(e.reason(), Some("transport_field_conflict"));
    }

    struct Echo;

    impl Invoker for Echo {
        fn invoke(&self, req: InvokeRequest) -> Envelope {
            Envelope::success(
                req.capability,
                "r",
                req.input,
                Meta {
                    profile: "default".into(),
                    backend: "test".into(),
                    simulated: true,
                    revision: None,
                    duration_ms: 0,
                },
            )
        }
    }

    #[test]
    fn invoker_is_object_safe() {
        let inv: &dyn Invoker = &Echo;
        let env = inv.invoke(InvokeRequest::new("a.b", json!({"x": 1}), actor()));
        assert!(env.ok);
        assert_eq!(env.data, Some(json!({"x": 1})));
    }

    #[test]
    fn rfc3339_formatting() {
        assert_eq!(format_rfc3339_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            format_rfc3339_ms(951_782_400_000),
            "2000-02-29T00:00:00.000Z"
        );
        assert_eq!(
            format_rfc3339_ms(1_796_605_323_004),
            "2026-12-07T01:02:03.004Z"
        );
    }

    #[test]
    fn audit_record_shape() {
        let a = actor();
        let input = json!({"name": "media"});
        let rec = AuditEntry {
            unix_ms: 0,
            request_id: "r1",
            actor: &a,
            profile: "default",
            capability: "share.create",
            risk: Risk::Write,
            input: &input,
            dry_run: false,
            revision: 4,
        }
        .to_record();
        assert_eq!(
            Value::Object(rec),
            json!({
                "ts": "1970-01-01T00:00:00.000Z",
                "request_id": "r1",
                "actor": {"kind": "agent", "name": "claude", "via": "mcp"},
                "profile": "default",
                "capability": "share.create",
                "risk": "write",
                "input": {"name": "media"},
                "dry_run": false,
                "result": {"ok": true, "code": null},
                "revision": 4
            })
        );
    }

    #[test]
    fn file_audit_sink_appends_lines() {
        let dir = std::env::temp_dir().join(format!(
            "nasone-audit-test-{}-{}",
            std::process::id(),
            SystemClock.now_unix_ms()
        ));
        let profile = profile_dir(&dir, "default");
        let sink = FileAuditSink::for_profile(&dir, "default");
        assert_eq!(sink.path(), profile.join(AUDIT_FILE));
        let mut rec = Map::new();
        rec.insert("revision".into(), json!(1));
        // the profile directory does not exist: append fails, nothing is created
        let err = sink.append(&rec).expect_err("no dir");
        assert_eq!(err.code, ErrorCode::Backend);
        assert!(!dir.exists());

        std::fs::create_dir_all(&profile).expect("mkdir");
        sink.append(&rec).expect("append 1");
        rec.insert("revision".into(), json!(2));
        sink.append(&rec).expect("append 2");
        let text = std::fs::read_to_string(sink.path()).expect("read");
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect();
        assert_eq!(lines, vec![json!({"revision": 1}), json!({"revision": 2})]);
        assert!(text.ends_with('\n'));
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn clocks() {
        let c = FixedClock::from_unix_ms(1_234);
        assert_eq!(c.now_unix_ms(), 1_234);
        let c: &dyn Clock = &SystemClock;
        assert!(c.now_unix_ms() > 1_600_000_000_000);
    }
}
