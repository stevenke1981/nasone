//! Invocation contract shared by front ends (ADR-001 §3.1, ADR-002 §9):
//! [`Actor`], [`Approval`], [`InvokeRequest`], the [`Invoker`] trait and the
//! [`Clock`] abstraction.
//!
//! [`Ctx`] is what capabilities receive. [`LocalInvoker`] is the in-process
//! pipeline and the only permission boundary (ADR-001 §5.1–5.3).

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::backend::{Backend, Txn, View, WriteAttempt, WriteError, WriteOutcome};
use crate::domain::Revision;
use crate::envelope::{Envelope, Meta, Plan};
use crate::error::{ErrorCode, NasError};
use crate::policy::{PolicyRequest, Profile, ResolvedProfile, evaluate, profile_dir};
use crate::registry::{Handler, Registry, Risk, TransportFields, strip_transport_fields};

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
    #[allow(dead_code)] // used by the L2-01 verdict pipeline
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

// ---------------------------------------------------------------------------
// LocalInvoker
// ---------------------------------------------------------------------------

enum Outcome {
    Data(Value),
    Plan(Plan),
}

/// The in-process invoker: lookup → strip transport fields → input
/// validation → policy → execution (ADR-001 §5.1–5.2).
///
/// Probe and read requests never write files. Writes run entirely inside one
/// `Backend::write` call: the backend takes the lock and re-reads state, the
/// invoker plans, returns the plan for dry-runs, otherwise applies; the
/// backend commits `revision + 1` and appends the audit line produced here
/// before releasing the lock. An audit failure after commit becomes
/// `E_PARTIAL` (`committed: true`, never retried).
pub struct LocalInvoker {
    registry: Arc<Registry>,
    backend: Arc<dyn Backend>,
    profile: Profile,
    config_error: Option<NasError>,
    process_max_risk: Risk,
    clock: Arc<dyn Clock>,
    seq: AtomicU64,
}

impl LocalInvoker {
    /// Creates an invoker with process `--max-risk = write` and the system
    /// clock.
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
            process_max_risk: Risk::Write,
            clock: Arc::new(SystemClock),
            seq: AtomicU64::new(0),
        }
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

    /// Effective profile.
    pub fn profile(&self) -> &Profile {
        &self.profile
    }

    /// Config error that forced the read-only fallback, if any.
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

    fn next_request_id(&self) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!(
            "req-{:x}-{:x}-{n:x}",
            self.clock.now_unix_ms(),
            std::process::id()
        )
    }

    fn run(
        &self,
        req: &InvokeRequest,
        input: Value,
        transport: &TransportFields,
        request_id: &str,
        revision: &mut Option<Revision>,
    ) -> Result<Outcome, NasError> {
        let dry_run = transport.is_dry_run();
        let cap = self.registry.get(&req.capability).ok_or_else(|| {
            NasError::not_found(format!("unknown capability `{}`", req.capability))
                .with_detail("capability", req.capability.as_str())
                .with_hint("see `nas help`")
        })?;
        let id = cap.id();
        cap.check_transport(transport)?;
        cap.validate_input(&input)?;
        let info = self.backend.info();
        let risk = cap.spec().risk;
        evaluate(&PolicyRequest {
            capability: id,
            risk,
            profile: &self.profile,
            config_degraded: self.config_error.is_some(),
            backend_supported: info.supported,
            process_max_risk: self.process_max_risk,
        })
        .into_result()
        .map_err(|e| match (&self.config_error, e.code) {
            (Some(cause), ErrorCode::Config) => e
                .with_detail("cause", cause.message.as_str())
                .with_hint("fix config.toml; see `nas doctor`"),
            _ => e,
        })?;
        if risk.is_high() {
            // Plan tokens and approvals (ADR-002 §4.4) are wired by L2-01.
            // Until then high-risk capabilities fail closed.
            return Err(if !dry_run && transport.confirm_token.is_none() {
                NasError::new(
                    ErrorCode::ConfirmationRequired,
                    format!("`{id}` needs a plan token: run it with --dry-run first"),
                )
                .with_detail("capability", id)
                .with_reason(crate::error::reason::TOKEN_MISSING)
            } else {
                NasError::unsupported(format!(
                    "plan tokens for `{id}` are not available in this build"
                ))
                .with_detail("capability", id)
            });
        }
        let handler = cap.handler().ok_or_else(|| {
            NasError::internal(format!("`{id}` is registered without a handler"))
                .with_detail("capability", id)
        })?;
        let cx = Ctx {
            backend: &*self.backend,
            profile: &self.profile,
            actor: req.actor.clone(),
            request_id: request_id.to_owned(),
            clock: &*self.clock,
        };
        match handler {
            Handler::Probe(h) => h.run(&cx, &input).map(Outcome::Data),
            Handler::Read(h) => {
                let mut out = None;
                self.backend.read(&mut |view: &dyn View| {
                    *revision = Some(view.revision());
                    out = Some(h.read(&cx, view, &input)?);
                    Ok(())
                })?;
                out.map(Outcome::Data)
                    .ok_or_else(|| NasError::internal("backend did not call the read callback"))
            }
            Handler::Write(h) if dry_run => {
                let mut plan = None;
                let mut plan_fn = |view: &dyn View| {
                    plan = Some(h.plan(&cx, view, &input)?);
                    Ok(())
                };
                match self.backend.write(WriteAttempt::DryRun(&mut plan_fn)) {
                    Ok(WriteOutcome::Planned(r)) => *revision = Some(r),
                    Ok(WriteOutcome::Committed(r)) => {
                        *revision = Some(r);
                        return Err(NasError::internal("backend committed a dry-run"));
                    }
                    Err(e) => return Err(self.write_error(e, request_id, revision)),
                }
                plan.map(Outcome::Plan)
                    .ok_or_else(|| NasError::internal("backend did not call the plan callback"))
            }
            Handler::Write(h) => {
                let mut output = None;
                let mut apply = |txn: &mut dyn Txn| {
                    let view: &dyn View = &*txn;
                    h.plan(&cx, view, &input)?;
                    output = Some(h.apply(&cx, txn, &input)?);
                    Ok(())
                };
                let mut audit = |rev: Revision| {
                    Ok(AuditEntry {
                        unix_ms: self.clock.now_unix_ms(),
                        request_id,
                        actor: &req.actor,
                        profile: &self.profile.name,
                        capability: id,
                        risk,
                        input: &input,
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
                    Ok(WriteOutcome::Committed(r)) => *revision = Some(r),
                    Ok(WriteOutcome::Planned(r)) => {
                        *revision = Some(r);
                        return Err(NasError::internal("backend did not commit the write"));
                    }
                    Err(e) => return Err(self.write_error(e, request_id, revision)),
                }
                output
                    .map(Outcome::Data)
                    .ok_or_else(|| NasError::internal("backend did not call the apply callback"))
            }
        }
    }

    fn write_error(
        &self,
        e: WriteError,
        request_id: &str,
        revision: &mut Option<Revision>,
    ) -> NasError {
        match e {
            WriteError::Uncommitted(e) => e,
            WriteError::Committed {
                revision: r,
                source,
            } => {
                *revision = Some(r);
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
                .with_hint("do not retry; verify with `nas share list` and `nas doctor`")
            }
        }
    }
}

impl Invoker for LocalInvoker {
    fn invoke(&self, req: InvokeRequest) -> Envelope {
        let start = Instant::now();
        let request_id = self.next_request_id();
        let mut input = req.input.clone();
        let mut revision = None;
        // Transport fields may arrive as request fields or still inside the
        // raw input; both are checked against what the capability exposes.
        let merged = strip_transport_fields(&mut input).and_then(|t| {
            Ok(TransportFields {
                dry_run: merge_transport("dry_run", req.dry_run, t.dry_run)?,
                confirm_token: merge_transport(
                    "confirm_token",
                    req.confirm_token.clone(),
                    t.confirm_token,
                )?,
            })
        });
        let (dry_run, result) = match merged {
            Ok(transport) => {
                let r = self.run(&req, input, &transport, &request_id, &mut revision);
                (transport.is_dry_run(), r)
            }
            Err(e) => (req.dry_run == Some(true), Err(e)),
        };
        let info = self.backend.info();
        let meta = Meta {
            profile: self.profile.name.clone(),
            backend: info.kind.to_owned(),
            simulated: info.simulated,
            revision,
            duration_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        match result {
            Ok(Outcome::Data(data)) => Envelope::success(req.capability, request_id, data, meta),
            Ok(Outcome::Plan(plan)) => Envelope::dry_run(req.capability, request_id, plan, meta),
            Err(e) => Envelope::failure(req.capability, request_id, dry_run, e, meta),
        }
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
