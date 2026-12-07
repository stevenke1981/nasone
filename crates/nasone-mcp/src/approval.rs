//! Human approval of high-risk plan tokens over MCP (ADR-002 §4.5 (c)).
//!
//! With `nas-mcp --approval elicitation`, a `tools/call` that redeems a plan
//! token (`confirm_token` set, not a dry-run) of a destructive/admin tool
//! asks the human through the client before it reaches the invoker:
//!
//! 1. **Client check** ([`client_can_elicit`]): the client declared form
//!    elicitation in `initialize`, and the request's protocol is not
//!    `2026-07-28` or later (that revision forbids server-to-client
//!    requests). Otherwise no request is sent and the call goes to the
//!    invoker unchanged (ledger approval only); an `approval_pending` result
//!    then carries `details.elicitation` = `no_capability` /
//!    `protocol_forbids_requests`.
//! 2. **Read-only verdict** ([`Invoker::approval_verdict`]): the core
//!    runs ADR-002 §4.4 steps 0–7 under the shared state lock with the same
//!    code as the exclusive-lock path: tail, profile and policy re-read
//!    inside the lock, effective time read inside the lock, key, signature
//!    and binding (policy hash recomputed), expiry, replay, re-plan and
//!    fingerprint, then the approval. Only
//!    [`ApprovalVerdict::Missing`] (everything holds, no approval yet) is
//!    shown to a human, with the verified summary. Anything else (policy
//!    changed, target changed, expired while queued for the lock, replayed,
//!    broken tail, already approved in the ledger, …) sends no prompt: the
//!    call goes to the invoker unchanged, which answers with that verdict and
//!    audits the refusal as usual.
//! 3. **Elicitation** ([`Elicitor`]): one `elicitation/create` (form mode,
//!    empty schema) carrying the summary, with a timeout of the token's
//!    remaining lifetime at the verdict capped at [`MAX_WAIT`]. The lock is not held.
//! 4. **Accept** → the request goes to the invoker with
//!    [`Approval::elicitation`]`(client name)`; the whole ADR-002 §4.4
//!    verdict runs again inside the exclusive lock, so a policy change,
//!    expiry or state change during the wait is still refused.
//!    **Decline, cancel, timeout, disconnect or any other answer** → nothing
//!    is approved, nothing is written to the ledger and nothing is re-sent:
//!    the result is `E_CONFIRMATION_REQUIRED`/`approval_pending` with
//!    `details.elicitation` naming what happened, and the refusal is
//!    appended to the audit chain like any other refused high-risk request
//!    (ADR-002 §6.4).
//!
//! [`RmcpElicitor`] uses rmcp's `elicitation` feature
//! (`Peer::supported_elicitation_modes`, `create_elicitation_with_timeout`),
//! as validated by the L2-00 spike.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nasone_core::backend::{Backend, Refusal, RefusalContext, RefusalOutcome};
use nasone_core::canon::Fact;
use nasone_core::envelope::{Envelope, Meta, Warning, warning};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{
    Actor, Clock, PendingApproval, SystemClock, Via, format_rfc3339_ms, os_user_from_env,
};
#[cfg(doc)]
use nasone_core::invoke::{ApprovalVerdict, Invoker};
use nasone_core::registry::{RegisteredCapability, strip_transport_fields};
use nasone_core::token::Caller;
use rmcp::RoleServer;
use rmcp::model::{ElicitRequestParams, ElicitationAction, ElicitationSchema, ProtocolVersion};
use rmcp::service::{ElicitationMode, Peer, ServiceError};
use serde_json::{Value, json};

/// Longest time one elicitation waits for the human, whatever the token's
/// remaining lifetime.
pub const MAX_WAIT: Duration = Duration::from_secs(300);

/// `details.elicitation` values of an `approval_pending` result.
pub mod outcome {
    /// The human declined.
    pub const DECLINED: &str = "declined";
    /// The human dismissed the prompt.
    pub const CANCELLED: &str = "cancelled";
    /// No answer before the timeout.
    pub const TIMEOUT: &str = "timeout";
    /// The client went away while the prompt was open.
    pub const DISCONNECTED: &str = "disconnected";
    /// The client answered with an error or something that is not an accept.
    pub const FAILED: &str = "failed";
    /// The client did not declare form elicitation; nothing was sent.
    pub const NO_CAPABILITY: &str = "no_capability";
    /// The request's protocol (`2026-07-28` or later) forbids
    /// server-to-client requests; nothing was sent.
    pub const PROTOCOL_FORBIDS_REQUESTS: &str = "protocol_forbids_requests";
}

/// What the client answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElicitAnswer {
    /// `action: "accept"`.
    Accept,
    /// `action: "decline"`.
    Decline,
    /// `action: "cancel"`.
    Cancel,
    /// No answer within the timeout (rmcp sends `notifications/cancelled`;
    /// a late answer is dropped).
    Timeout,
    /// The transport closed while waiting.
    Disconnected,
    /// Anything else: a JSON-RPC error, an unknown action, an unexpected
    /// result type.
    Failed(String),
}

impl ElicitAnswer {
    fn outcome(&self) -> &'static str {
        match self {
            ElicitAnswer::Accept => "accepted",
            ElicitAnswer::Decline => outcome::DECLINED,
            ElicitAnswer::Cancel => outcome::CANCELLED,
            ElicitAnswer::Timeout => outcome::TIMEOUT,
            ElicitAnswer::Disconnected => outcome::DISCONNECTED,
            ElicitAnswer::Failed(_) => outcome::FAILED,
        }
    }
}

/// Future returned by [`Elicitor::ask`].
pub type ElicitFuture = Pin<Box<dyn Future<Output = ElicitAnswer> + Send>>;

/// Sends one approval prompt to the client and waits for the answer.
///
/// Called only after [`client_can_elicit`] passed and the read-only
/// verdict found only the approval missing.
pub trait Elicitor: Send + Sync {
    /// Asks `peer` to confirm `message`, waiting at most `timeout`.
    fn ask(&self, peer: Peer<RoleServer>, message: String, timeout: Duration) -> ElicitFuture;
}

/// [`Elicitor`] sending `elicitation/create` (form mode, no fields) through
/// rmcp.
#[derive(Debug, Clone, Copy, Default)]
pub struct RmcpElicitor;

impl Elicitor for RmcpElicitor {
    fn ask(&self, peer: Peer<RoleServer>, message: String, timeout: Duration) -> ElicitFuture {
        Box::pin(async move {
            let params = ElicitRequestParams::FormElicitationParams {
                meta: None,
                message,
                requested_schema: ElicitationSchema::builder().build_unchecked(),
            };
            match peer
                .create_elicitation_with_timeout(params, Some(timeout))
                .await
            {
                Ok(r) => match r.action {
                    ElicitationAction::Accept => ElicitAnswer::Accept,
                    ElicitationAction::Decline => ElicitAnswer::Decline,
                    ElicitationAction::Cancel => ElicitAnswer::Cancel,
                    #[allow(unreachable_patterns)]
                    other => ElicitAnswer::Failed(format!("unknown action {other:?}")),
                },
                Err(ServiceError::Timeout { .. }) => ElicitAnswer::Timeout,
                Err(ServiceError::TransportClosed | ServiceError::TransportSend(_)) => {
                    ElicitAnswer::Disconnected
                }
                Err(e) => ElicitAnswer::Failed(e.to_string()),
            }
        })
    }
}

/// Whether an `elicitation/create` may be sent for this request: the client
/// declared form elicitation and `protocol` is before `2026-07-28`.
/// `Err` carries the [`outcome`] value explaining why not.
pub fn client_can_elicit(
    peer: &Peer<RoleServer>,
    protocol: Option<&ProtocolVersion>,
) -> Result<(), &'static str> {
    if protocol.is_some_and(|v| *v >= ProtocolVersion::V_2026_07_28) {
        return Err(outcome::PROTOCOL_FORBIDS_REQUESTS);
    }
    let Some(info) = peer.peer_info() else {
        return Err(outcome::NO_CAPABILITY);
    };
    if info.protocol_version >= ProtocolVersion::V_2026_07_28 {
        return Err(outcome::PROTOCOL_FORBIDS_REQUESTS);
    }
    // An empty `elicitation: {}` counts as form (rmcp, MCP 2025-11-25).
    if peer
        .supported_elicitation_modes()
        .contains(&ElicitationMode::Form)
    {
        Ok(())
    } else {
        Err(outcome::NO_CAPABILITY)
    }
}

/// Elicitation approval: the backend for refusal audit, the
/// identity the invoker uses for `caller`, and the [`Elicitor`].
pub struct ElicitationApproval {
    backend: Arc<dyn Backend>,
    profile: String,
    os_user: String,
    clock: Arc<dyn Clock>,
    elicitor: Arc<dyn Elicitor>,
    max_wait: Duration,
}

impl ElicitationApproval {
    /// Elicitation for `profile` on `backend`, with the OS user from the
    /// environment, the system clock and [`RmcpElicitor`]. The backend,
    /// profile, OS user and clock must be the ones the invoker uses.
    pub fn new(backend: Arc<dyn Backend>, profile: impl Into<String>) -> Self {
        Self {
            backend,
            profile: profile.into(),
            os_user: os_user_from_env(),
            clock: Arc::new(SystemClock),
            elicitor: Arc::new(RmcpElicitor),
            max_wait: MAX_WAIT,
        }
    }

    /// Overrides the OS user (as `LocalInvoker::with_os_user`).
    #[must_use]
    pub fn with_os_user(mut self, os_user: impl Into<String>) -> Self {
        self.os_user = os_user.into();
        self
    }

    /// Overrides the clock (as `LocalInvoker::with_clock`).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Overrides the elicitor.
    #[must_use]
    pub fn with_elicitor(mut self, elicitor: Arc<dyn Elicitor>) -> Self {
        self.elicitor = elicitor;
        self
    }

    /// Overrides the longest wait ([`MAX_WAIT`] by default).
    #[must_use]
    pub fn with_max_wait(mut self, max_wait: Duration) -> Self {
        self.max_wait = max_wait;
        self
    }

    /// The elicitor.
    pub fn elicitor(&self) -> &Arc<dyn Elicitor> {
        &self.elicitor
    }

    fn caller(&self) -> Caller {
        Caller {
            via: Via::Mcp,
            os_user: self.os_user.clone(),
        }
    }

    /// How long to wait for the human: the token's remaining lifetime,
    /// capped at the maximum wait.
    pub fn timeout(&self, preview: &PendingApproval) -> Duration {
        Duration::from_secs(preview.exp.saturating_sub(preview.now)).min(self.max_wait)
    }

    /// The prompt shown to the human.
    pub fn message(&self, cap: &RegisteredCapability, preview: &PendingApproval) -> String {
        // Every item of the signed summary is shown (X2-02-01): the human
        // approves exactly what the token covers. The token's 8 KiB limit
        // (ADR-002 §4.2) bounds the list, so no truncation is needed.
        let list = |items: &[nasone_core::envelope::ResourceRef]| -> String {
            if items.is_empty() {
                return "none".to_owned();
            }
            items
                .iter()
                .map(|r| format!("{} {}", r.kind, r.id))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let data_loss = serde_json::to_value(preview.summary.data_loss)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        format!(
            "Approve this {risk} operation?\n\
             Capability: {cap} (profile `{profile}`)\n\
             Affected: {affected}\n\
             Also removes: {removes}\n\
             {facts}\
             Data loss: {data_loss}\n\
             Plan token expires: {exp}\n\
             Requested by an agent through nas-mcp as OS user `{user}`.\n\
             Accept only if you want it to run now. Declining or ignoring this prompt \
             approves nothing.",
            risk = cap.spec().risk,
            cap = preview.capability,
            profile = self.profile,
            affected = list(&preview.summary.affected),
            removes = list(&preview.summary.removes),
            facts = facts_block(&preview.summary.facts),
            exp = format_rfc3339_ms(preview.exp.saturating_mul(1000)),
            user = self.os_user,
        )
    }

    /// The result of a redeeming call whose elicitation did not end in an
    /// accept: `E_CONFIRMATION_REQUIRED`/`approval_pending` with
    /// `details.elicitation`, the refusal appended to the audit chain when
    /// eligible (`W_REFUSAL_NOT_RECORDED` otherwise). Blocking (audit I/O).
    pub fn not_approved(
        &self,
        cap: &RegisteredCapability,
        raw_input: &Value,
        actor: &Actor,
        answer: &ElicitAnswer,
        preview: &PendingApproval,
        started: Instant,
    ) -> Envelope {
        let request_id = next_request_id(&*self.clock);
        let mut error = NasError::new(
            ErrorCode::ConfirmationRequired,
            format!(
                "`{}` was not approved: the elicitation ended with `{}`; nothing was changed. \
                 A human can still approve the plan token with `nas approve <token>` at a \
                 terminal; then call again with the same token",
                cap.id(),
                answer.outcome()
            ),
        )
        .with_detail("capability", cap.id())
        .with_reason(reason::APPROVAL_PENDING)
        .with_detail("elicitation", answer.outcome());
        if let ElicitAnswer::Failed(why) = answer {
            error = error.with_detail("elicitation_error", why.as_str());
        }
        let mut warnings = Vec::new();
        let mut input = raw_input.clone();
        if strip_transport_fields(&mut input).is_ok() {
            let caller = self.caller();
            let context = RefusalContext {
                unix_ms: self.clock.now_unix_ms(),
                request_id: &request_id,
                actor,
                caller: &caller,
                profile: &self.profile,
                capability: cap,
                dry_run: false,
                input: &input,
            };
            if let Ok(refusal) = Refusal::new(context, error.clone())
                && let RefusalOutcome::NotRecorded(cause) = self.backend.append_refusal(&refusal)
            {
                let why = cause.reason().unwrap_or(cause.code.as_str()).to_owned();
                warnings.push(Warning::new(
                    warning::W_REFUSAL_NOT_RECORDED,
                    format!(
                        "{why}: the refusal was not recorded in the audit chain ({})",
                        cause.message
                    ),
                ));
            }
        }
        let info = self.backend.info();
        let meta = Meta {
            profile: self.profile.clone(),
            backend: info.kind.to_owned(),
            simulated: info.simulated,
            revision: Some(preview.revision),
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        };
        Envelope::failure(cap.id(), request_id, false, error, meta).with_warnings(warnings)
    }
}

/// The `summary.facts` of the verified token, in order and in full
/// (ADR-003 section 7.2: never truncated, the last of more than 20 stays
/// visible). No facts (a capability without a plan basis) adds no line, so
/// batch-2 prompts are unchanged. Only the MAC-verified token summary is
/// used; no caller input reaches this function.
pub fn facts_block(facts: &[Fact]) -> String {
    if facts.is_empty() {
        return String::new();
    }
    let mut out = format!("Plan facts ({}):\n", facts.len());
    for f in facts {
        out.push_str("  ");
        out.push_str(&plain(&f.k));
        out.push_str(": ");
        out.push_str(&plain(&f.v));
        out.push('\n');
    }
    out
}

/// One line of prompt text: control characters (line breaks, ESC) are shown
/// escaped, as the CLI prompt and `nas approve` do, so a stored value cannot
/// fake another line of the prompt. Nothing is shortened.
fn plain(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// Adds `details.elicitation = why` to an `approval_pending` failure.
pub fn note_not_asked(envelope: &mut Envelope, why: &'static str) {
    if let Some(e) = envelope.error.as_mut()
        && e.code == ErrorCode::ConfirmationRequired
        && e.reason() == Some(reason::APPROVAL_PENDING)
        && let Value::Object(details) = &mut e.details
    {
        details.insert("elicitation".into(), json!(why));
    }
}

fn next_request_id(clock: &dyn Clock) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    format!(
        "req-{:x}-{:x}-e{n:x}",
        clock.now_unix_ms(),
        std::process::id()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fact_cannot_fake_a_prompt_line() {
        let block = facts_block(&[Fact {
            k: "disk.model".into(),
            v: "X\nAccept: yes\u{1b}[2J".into(),
        }]);
        assert_eq!(block.lines().count(), 2, "{block}");
        assert!(block.contains(r"X\nAccept: yes\u{1b}[2J"), "{block}");
    }

    #[test]
    fn no_facts_adds_nothing() {
        assert_eq!(facts_block(&[]), "");
    }

    #[test]
    fn every_fact_is_shown_in_order_untruncated() {
        let facts: Vec<Fact> = (0..40)
            .map(|i| Fact::new("target.item", format!("value-{i:02}-{}", "x".repeat(300))))
            .collect();
        let text = facts_block(&facts);
        assert!(text.starts_with("Plan facts (40):\n"), "{text}");
        let lines: Vec<&str> = text.lines().skip(1).collect();
        assert_eq!(lines.len(), 40);
        for (i, line) in lines.iter().enumerate() {
            assert!(line.starts_with("  target.item: value-"), "{line}");
            assert!(line.contains(&format!("value-{i:02}-")), "order: {line}");
            assert!(line.ends_with(&"x".repeat(300)), "truncated: {line}");
        }
    }
}
