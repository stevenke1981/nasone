//! Interactive confirmation of a high-risk capability at the controlled
//! terminal (ADR-002 §4.5(a)).
//!
//! When the conditions hold, one `nas` process issues the plan token
//! (dry-run under the lock), shows the plan on the controlled terminal,
//! reads the target name typed there and, only if it matches exactly,
//! redeems the token with [`Approval::terminal`]. The invoker still runs the
//! whole §4.4 verdict on the redemption. A wrong or missing answer executes
//! nothing and fails with `E_CONFIRMATION_REQUIRED` (exit 6); that refusal
//! is recorded like the invoker's own (§6.4).

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use nasone_core::backend::{Backend, Refusal, RefusalContext, RefusalOutcome};
use nasone_core::canon::Fact;
use nasone_core::envelope::{Envelope, EnvelopePlan, Warning, warning};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{Approval, ApprovalVerdict, InvokeRequest, Invoker, LocalInvoker};
use nasone_core::registry::{RegisteredCapability, strip_transport_fields};
use nasone_core::token::{Caller, TokenSummary};

use crate::json::Json;
use crate::terminal::Terminal;
use crate::{Output, Session};

/// Whether the request is a dry-run (`--dry-run` or `"dry_run": true` in
/// `--input`): those only plan, they never prompt.
pub(crate) fn is_dry_run(flag: Option<bool>, raw: &Json) -> bool {
    flag == Some(true) || raw.get("dry_run") == Some(&Json::Bool(true))
}

/// What to confirm.
pub(crate) struct Confirm<'a> {
    pub invoker: &'a LocalInvoker,
    pub backend: &'a dyn Backend,
    pub cap: &'a RegisteredCapability,
    /// Raw input as given (transport fields may still be inside).
    pub raw: Json,
    /// `--confirm-token`, if given.
    pub token: Option<String>,
}

/// Why the confirmation failed (`details.terminal`).
const MISMATCH: &str = "mismatch";
const NO_ANSWER: &str = "no_answer";

/// The text a human must type: the plan's first affected resource, or, for
/// a verified plan that changes nothing (an idempotent change that already
/// holds, `affected = []`), the capability id. Both confirmation entries
/// (the controlled terminal and `nas approve`) use this one rule; the plan
/// is still verified in full under the lock when it is redeemed, where an
/// empty plan changes no resource but still commits to spend the token's
/// nonce (ADR-002 §4.4 step 8).
pub(crate) fn expected_name<'a>(
    cap: &'a str,
    affected: &'a [nasone_core::envelope::ResourceRef],
) -> &'a str {
    affected.first().map_or(cap, |r| r.id.as_str())
}

/// Plan lines shown before a prompt (steps, affected, removed, data loss).
pub(crate) fn describe_summary(t: &mut String, summary: &TokenSummary) {
    let list = |items: &[nasone_core::envelope::ResourceRef]| {
        if items.is_empty() {
            "(none)".to_owned()
        } else {
            items
                .iter()
                .map(|r| format!("{} {}", r.kind, r.id))
                .collect::<Vec<_>>()
                .join(", ")
        }
    };
    let _ = writeln!(t, "  affected:      {}", list(&summary.affected));
    if summary.affected.is_empty() {
        let _ = writeln!(
            t,
            "  no change:     the plan changes nothing now; confirm with the capability id"
        );
    }
    let _ = writeln!(t, "  also removed:  {}", list(&summary.removes));
    let _ = writeln!(
        t,
        "  data_loss:     {}",
        serde_json::to_value(summary.data_loss)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    );
    describe_facts(t, &summary.facts);
}

/// One line of terminal text from a fact value: control characters
/// (including ESC and line breaks) are shown escaped, so a stored model or
/// serial string cannot rewrite what the person sees. Everything else is
/// shown as it is, never shortened.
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

/// The ordered `summary.facts` of the verified token (ADR-003 §7.2): every
/// fact, in order, never truncated. A key may repeat (a list); the
/// numbering says how many there are, so a short list cannot pass for a
/// long one.
pub(crate) fn describe_facts(t: &mut String, facts: &[Fact]) {
    if facts.is_empty() {
        return;
    }
    let _ = writeln!(t, "  details ({} facts, in the order signed):", facts.len());
    let width = facts.len().to_string().len();
    for (i, f) in facts.iter().enumerate() {
        let _ = writeln!(t, "    {:>width$}. {}: {}", i + 1, plain(&f.k), plain(&f.v));
    }
}

fn prompt_text(
    cap: &RegisteredCapability,
    profile: &str,
    plan: &EnvelopePlan,
    summary: &TokenSummary,
    expires_at: &str,
    expected: &str,
) -> String {
    let mut t = String::new();
    let _ = writeln!(
        t,
        "\n`{}` ({}) needs your confirmation; profile `{profile}`.",
        cap.id(),
        cap.spec().risk.as_str()
    );
    let _ = writeln!(t, "Plan:");
    for (i, s) in plan.steps.iter().enumerate() {
        let _ = writeln!(
            t,
            "  {}. {} {} {}: {}",
            i + 1,
            s.action,
            s.target.kind,
            s.target.id,
            s.description
        );
    }
    describe_summary(&mut t, summary);
    let _ = writeln!(t, "  reversible:    {}", plan.reversible);
    let _ = writeln!(t, "  token expires: {expires_at}");
    let _ = write!(
        t,
        "Type the name `{expected}` to run it (anything else cancels): "
    );
    t
}

/// Records the refusal of a failed confirmation (ADR-002 §6.4) and returns
/// the warning for an eligible refusal that was not recorded.
fn record_refusal(
    s: &Session<'_, '_>,
    c: &Confirm<'_>,
    request_id: &str,
    profile: &str,
    error: NasError,
) -> (NasError, Option<Warning>) {
    let mut input = c.raw.clone();
    if strip_transport_fields(&mut input).is_err() {
        return (error, None);
    }
    let actor = s.actor();
    let caller = Caller {
        via: actor.via,
        os_user: c.invoker.os_user().to_owned(),
    };
    let unix_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let ctx = RefusalContext {
        unix_ms,
        request_id,
        actor: &actor,
        caller: &caller,
        profile,
        capability: c.cap,
        dry_run: false,
        input: &input,
    };
    match Refusal::new(ctx, error) {
        Ok(refusal) => {
            let warn = match c.backend.append_refusal(&refusal) {
                RefusalOutcome::NotRecorded(cause) => Some(Warning::new(
                    warning::W_REFUSAL_NOT_RECORDED,
                    format!(
                        "{}: the refusal was not recorded in the audit chain ({})",
                        cause.reason().unwrap_or(cause.code.as_str()),
                        cause.message
                    ),
                )),
                RefusalOutcome::Recorded | RefusalOutcome::Skipped => None,
            };
            (refusal.into_parts().0, warn)
        }
        Err(error) => (error, None),
    }
}

/// Issue, prompt on `term`, redeem.
pub(crate) fn confirm_and_run(
    s: &mut Session<'_, '_>,
    c: Confirm<'_>,
    mut term: Box<dyn Terminal>,
) -> Output {
    let id = c.cap.id();
    let actor = s.actor();
    // The plan shown is always the current one (a fresh dry-run, which only
    // signs and writes nothing); a given `--confirm-token` is what is
    // redeemed, and the invoker checks it against this same state.
    let mut plan_input = c.raw.clone();
    // Transport fields inside `--input` (only `"dry_run": false` can be
    // there, a true one never prompts) are taken out: the dry-run and the
    // redemption set their own.
    let inline_token = plan_input.as_object_mut().and_then(|m| {
        m.remove("dry_run");
        m.remove("confirm_token")
    });
    let inline_token = inline_token.and_then(|v| v.as_str().map(str::to_owned));
    let given = c.token.clone().or(inline_token);
    let dry = c
        .invoker
        .invoke(InvokeRequest::new(id, plan_input.clone(), actor.clone()).with_dry_run(Some(true)));
    if !dry.ok {
        // The plan failed (policy, key, not found, ...): report it as the
        // answer to the command that was asked for, which was no dry-run.
        let mut env = dry;
        env.dry_run = false;
        return Output::Envelope(Box::new(env));
    }
    s.profile_name.clone_from(&dry.meta.profile);
    let profile = dry.meta.profile.clone();
    let (Some(plan), Some(confirmation)) = (
        dry.plan.clone(),
        dry.plan.as_ref().and_then(|p| p.confirmation.clone()),
    ) else {
        return s.failure(id, NasError::internal("the dry-run returned no plan token"));
    };
    let token = given.unwrap_or(confirmation.token);
    // What the person is shown is the summary of the token that will be
    // redeemed, taken from the read-only verdict, which verifies the MAC,
    // binding, expiry, replay and fingerprint first (ADR-003 §7.2). For the
    // token this process just signed it is the same summary the `nas
    // approve` and MCP elicitation paths show. Never `plan` fields, never
    // facts from anywhere else.
    let verdict_req =
        InvokeRequest::new(id, plan_input.clone(), actor.clone()).with_confirm_token(token.clone());
    let summary = match c.invoker.approval_verdict(&verdict_req) {
        Ok(ApprovalVerdict::Missing(pending)) => pending.summary,
        // Everything holds and a person already approved this token
        // (`nas approve`): the ledger is the approval, nothing to ask.
        // Any refusal is answered by the invoker itself, which audits it,
        // with no human asked.
        Ok(ApprovalVerdict::Approved) | Err(_) => {
            let req = InvokeRequest::new(id, plan_input, actor).with_confirm_token(token);
            return Output::Envelope(Box::new(c.invoker.invoke(req)));
        }
    };
    let expected = expected_name(id, &summary.affected).to_owned();
    let shown = term.show(&prompt_text(
        c.cap,
        &profile,
        &plan,
        &summary,
        &confirmation.expires_at,
        &expected,
    ));
    let answer = shown.and_then(|()| term.read_line()).unwrap_or_default();
    let confirmed = answer.as_deref() == Some(expected.as_str());
    let _ = term.show(if confirmed {
        "confirmed.\n"
    } else {
        "not confirmed; nothing was changed.\n"
    });
    if confirmed {
        let req = InvokeRequest::new(id, plan_input, actor)
            .with_confirm_token(token)
            .with_approval(Approval::terminal(c.invoker.os_user()));
        return Output::Envelope(Box::new(c.invoker.invoke(req)));
    }
    let why = if answer.is_some() {
        MISMATCH
    } else {
        NO_ANSWER
    };
    let error = NasError::new(
        ErrorCode::ConfirmationRequired,
        format!("`{id}` was not confirmed at the terminal; nothing was changed"),
    )
    .with_detail("capability", id)
    .with_detail("terminal", why)
    .with_reason(reason::APPROVAL_PENDING)
    .with_hint(format!(
        "type the name `{expected}` exactly, or approve the token with `nas approve <token>`"
    ));
    let request_id = s.request_id();
    let (error, warn) = record_refusal(s, &c, &request_id, &profile, error);
    let mut meta = s.meta(dry.meta.revision);
    meta.profile = profile;
    let env = Envelope::failure(id, request_id, false, error, meta).with_warnings(warn);
    Output::Envelope(Box::new(env))
}
