//! `nas job wait <id> [--timeout SECS]` (ADR-003 §6.3, gate J5).
//!
//! A CLI built-in; `job.wait` is a reserved leaf, so MCP cannot reach it.
//! The command only calls capabilities through the [`Invoker`]:
//!
//! 1. once a second, `job.get` (a shared-lock read; no lock is held between
//!    polls);
//! 2. a terminal phase, or `observed.due`, calls `job.settle` and prints
//!    that envelope as the answer (settling a finished Job returns its
//!    record and writes nothing);
//! 3. `job.settle` answering `job_running` (the clock moved back) keeps
//!    polling;
//! 4. any other failure (`E_NOT_FOUND`, `E_STATE_VERSION`, a policy
//!    refusal, ...) is the answer as it is;
//! 5. after `--timeout` seconds on a monotonic clock the answer is
//!    `E_TIMEOUT` (exit 9). A timeout or an interrupt never cancels or
//!    settles anything and writes no file.

use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nasone_core::envelope::Envelope;
use nasone_core::error::{NasError, reason};
use nasone_core::invoke::{Actor, InvokeRequest, Invoker, LocalInvoker};
use nasone_core::registry::Risk;
use serde_json::{Value, json};

use crate::compose::RegistryEnv;
use crate::{Output, Session, tree};

/// Envelope capability of `nas job wait`.
pub const CAP_JOB_WAIT: &str = "cli.job.wait";

const POLL: Duration = Duration::from_secs(1);

/// The wall of the wait: a monotonic clock and a sleep, injectable so the
/// decision loop is tested without real time.
pub(crate) trait Pace {
    /// Time since the wait began (monotonic).
    fn elapsed(&self) -> Duration;
    /// Blocks for `d`.
    fn sleep(&mut self, d: Duration);
}

/// [`Pace`] over [`Instant`] and the thread sleep.
struct Monotonic(Instant);

impl Pace for Monotonic {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// How the wait ended.
#[derive(Debug)]
pub(crate) enum WaitEnd {
    /// The envelope to print as is (`job.settle`'s, or a failure).
    Answer(Box<Envelope>),
    /// The timeout passed with the Job still running.
    TimedOut {
        /// Number of `job.get` polls.
        polls: u64,
        /// `observed.eta_secs` of the last poll, if it had one.
        eta_secs: Option<u64>,
    },
}

fn request(invoker_actor: &Actor, capability: &str, id: u64) -> InvokeRequest {
    InvokeRequest::new(capability, json!({ "id": id }), invoker_actor.clone())
}

fn internal(of: &Envelope, message: &str) -> Envelope {
    Envelope::failure(
        of.capability.clone(),
        of.request_id.clone(),
        false,
        NasError::internal(message.to_owned()),
        of.meta.clone(),
    )
}

/// The decision loop of `nas job wait` (see the module doc).
pub(crate) fn wait_loop(
    invoker: &dyn Invoker,
    actor: &Actor,
    id: u64,
    timeout: Duration,
    pace: &mut dyn Pace,
) -> WaitEnd {
    let mut polls = 0_u64;
    let mut eta_secs = None;
    loop {
        polls += 1;
        let got = invoker.invoke(request(actor, "job.get", id));
        if !got.ok {
            return WaitEnd::Answer(Box::new(got));
        }
        let data = got.data.clone().unwrap_or(Value::Null);
        let Some(phase) = data.pointer("/job/phase").and_then(Value::as_str) else {
            return WaitEnd::Answer(Box::new(internal(&got, "job.get returned no job phase")));
        };
        // `observed` sits inside `job` in the product's `job.get` (a
        // projection of the record plus its observation); the core fixtures
        // put it next to `job`. Either way it is the read's own value.
        let observed = |key: &str| {
            data.pointer(&format!("/job/observed/{key}"))
                .or_else(|| data.pointer(&format!("/observed/{key}")))
        };
        let due = observed("due").and_then(Value::as_bool);
        eta_secs = observed("eta_secs").and_then(Value::as_u64).or(eta_secs);
        let terminal = matches!(phase, "succeeded" | "failed" | "cancelled");
        if terminal || due == Some(true) {
            let settled = invoker.invoke(request(actor, "job.settle", id));
            let still_running = !settled.ok
                && settled.error.as_ref().and_then(NasError::reason) == Some(reason::JOB_RUNNING);
            if !still_running {
                return WaitEnd::Answer(Box::new(settled));
            }
            // The clock moved back between the two calls: not due after
            // all. Use the Job's own ETA and poll again.
            eta_secs = settled
                .error
                .as_ref()
                .and_then(|e| e.details.get("eta_secs"))
                .and_then(Value::as_u64)
                .or(eta_secs);
        }
        let elapsed = pace.elapsed();
        if elapsed >= timeout {
            return WaitEnd::TimedOut { polls, eta_secs };
        }
        pace.sleep(POLL.min(timeout - elapsed));
    }
}

/// `E_TIMEOUT` for a wait that gave up.
fn timeout_error(id: u64, timeout: Duration, polls: u64, eta_secs: Option<u64>) -> NasError {
    let mut e = NasError::timeout(format!(
        "job {id} is still running after {} s; it is unaffected",
        timeout.as_secs()
    ))
    .with_detail("job_id", id)
    .with_detail("timeout_secs", timeout.as_secs())
    .with_detail("polls", polls)
    .with_detail("phase", "running")
    .with_hint(
        "nothing was changed: the Job keeps its state. Run `nas job wait` again with a longer \
         --timeout, or check it with `nas job get`",
    );
    if let Some(eta) = eta_secs {
        e = e.with_detail("eta_secs", eta);
    }
    e
}

/// `nas job wait` (ADR-003 §6.3).
pub(crate) fn wait(
    s: &mut Session<'_, '_>,
    id: u64,
    timeout_secs: Option<u64>,
    err: &mut dyn Write,
) -> Output {
    let timeout = Duration::from_secs(timeout_secs.unwrap_or(tree::WAIT_DEFAULT_SECS));
    let invoker = match build_invoker(s, err) {
        Ok(i) => i,
        Err(e) => return s.failure(CAP_JOB_WAIT, e),
    };
    let actor = s.actor();
    let mut pace = Monotonic(Instant::now());
    match wait_loop(&invoker, &actor, id, timeout, &mut pace) {
        WaitEnd::Answer(env) => Output::Envelope(env),
        WaitEnd::TimedOut { polls, eta_secs } => {
            let _ = writeln!(err, "nas: job {id} is still running; giving up the wait");
            s.failure(CAP_JOB_WAIT, timeout_error(id, timeout, polls, eta_secs))
        }
    }
}

/// The invoker `job.get` and `job.settle` go through: the same one a
/// capability command builds (re-reads `config.toml` for each call).
fn build_invoker(s: &mut Session<'_, '_>, err: &mut dyn Write) -> Result<LocalInvoker, NasError> {
    let (state_dir, resolved) = crate::maint::prepare(s, CAP_JOB_WAIT, "job wait", err)?;
    let backend = s.rt.compose.backend(&state_dir, &resolved.profile.name)?;
    let env = RegistryEnv {
        state_dir: state_dir.clone(),
        config_error: resolved.config_error.clone(),
    };
    let registry = Arc::new(s.rt.compose.registry(Some(&env))?);
    s.rt.compose.registry_shared(&registry);
    Ok(LocalInvoker::new(registry, backend, resolved)
        .with_config_dir(state_dir)
        .with_max_risk(Risk::Admin))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::VecDeque;

    use nasone_core::envelope::Meta;
    use nasone_core::invoke::{ActorKind, Via};

    use super::*;

    fn meta() -> Meta {
        Meta {
            profile: "default".to_owned(),
            backend: "mock".to_owned(),
            simulated: true,
            revision: Some(1),
            duration_ms: 0,
        }
    }

    fn ok(cap: &str, data: Value) -> Envelope {
        Envelope::success(cap, "r", data, meta())
    }

    fn fail(cap: &str, e: NasError) -> Envelope {
        Envelope::failure(cap, "r", false, e, meta())
    }

    fn get(phase: &str, due: bool, eta: u64) -> Envelope {
        ok(
            "job.get",
            json!({"job": {"id": 7, "phase": phase},
                   "observed": {"due": due, "eta_secs": eta, "progress_pct": 0}}),
        )
    }

    fn settled(phase: &str) -> Envelope {
        ok("job.settle", json!({"job": {"id": 7, "phase": phase}}))
    }

    fn running(eta: u64) -> Envelope {
        fail(
            "job.settle",
            NasError::precondition("not due")
                .with_reason(reason::JOB_RUNNING)
                .with_detail("eta_secs", eta),
        )
    }

    /// An invoker that answers from a script and records the calls.
    struct Script {
        get: RefCell<VecDeque<Envelope>>,
        settle: RefCell<VecDeque<Envelope>>,
        calls: RefCell<Vec<String>>,
    }

    impl Script {
        fn new(get: Vec<Envelope>, settle: Vec<Envelope>) -> Self {
            Self {
                get: RefCell::new(get.into()),
                settle: RefCell::new(settle.into()),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl Invoker for Script {
        fn invoke(&self, req: InvokeRequest) -> Envelope {
            self.calls.borrow_mut().push(req.capability.clone());
            let q = match req.capability.as_str() {
                "job.get" => &self.get,
                "job.settle" => &self.settle,
                other => panic!("unexpected capability {other}"),
            };
            let mut q = q.borrow_mut();
            // The last answer repeats.
            if q.len() > 1 {
                q.pop_front()
            } else {
                q.front().cloned()
            }
            .expect("scripted answer")
        }
    }

    /// Virtual time: `sleep` advances `elapsed`.
    #[derive(Default)]
    struct Virtual {
        now: Duration,
        slept: Vec<Duration>,
    }

    impl Pace for Virtual {
        fn elapsed(&self) -> Duration {
            self.now
        }
        fn sleep(&mut self, d: Duration) {
            self.slept.push(d);
            self.now += d;
        }
    }

    fn actor() -> Actor {
        Actor::new(ActorKind::Agent, "t", Via::Cli)
    }

    fn run(inv: &Script, timeout: u64) -> (WaitEnd, Virtual) {
        let mut pace = Virtual::default();
        let end = wait_loop(inv, &actor(), 7, Duration::from_secs(timeout), &mut pace);
        (end, pace)
    }

    fn answer(end: WaitEnd) -> Envelope {
        match end {
            WaitEnd::Answer(e) => *e,
            other => panic!("expected an answer, got {other:?}"),
        }
    }

    #[test]
    fn the_observation_may_sit_inside_the_job() {
        let nested = |due: bool| {
            ok(
                "job.get",
                json!({"job": {"id": 7, "phase": "running",
                               "observed": {"due": due, "eta_secs": 2}}}),
            )
        };
        let inv = Script::new(
            vec![nested(false), nested(true)],
            vec![settled("succeeded")],
        );
        let (end, pace) = run(&inv, 60);
        assert!(answer(end).ok);
        assert_eq!(*inv.calls.borrow(), ["job.get", "job.get", "job.settle"]);
        assert_eq!(pace.slept, [POLL]);
    }

    #[test]
    fn a_terminal_job_is_settled_once_and_returned_at_once() {
        for phase in ["succeeded", "failed", "cancelled"] {
            let inv = Script::new(vec![get(phase, false, 0)], vec![settled(phase)]);
            let (end, pace) = run(&inv, 60);
            let env = answer(end);
            assert!(env.ok && env.capability == "job.settle", "{phase}");
            assert_eq!(*inv.calls.borrow(), ["job.get", "job.settle"], "{phase}");
            assert!(pace.slept.is_empty(), "no waiting for a finished Job");
        }
    }

    #[test]
    fn a_running_job_is_polled_each_second_until_due_then_settled() {
        let inv = Script::new(
            vec![
                get("running", false, 3),
                get("running", false, 2),
                get("running", true, 0),
            ],
            vec![settled("succeeded")],
        );
        let (end, pace) = run(&inv, 60);
        assert!(answer(end).ok);
        assert_eq!(
            *inv.calls.borrow(),
            ["job.get", "job.get", "job.get", "job.settle"]
        );
        assert_eq!(pace.slept, [POLL, POLL]);
    }

    #[test]
    fn job_running_from_settle_keeps_polling_with_the_eta() {
        // The read saw `due`, the clock then moved back: settle says
        // `job_running`; the wait goes on and settles later.
        let inv = Script::new(
            vec![
                get("running", true, 0),
                get("running", false, 4),
                get("running", true, 0),
            ],
            vec![running(4), settled("succeeded")],
        );
        let (end, _) = run(&inv, 60);
        assert!(answer(end).ok);
        assert_eq!(
            *inv.calls.borrow(),
            ["job.get", "job.settle", "job.get", "job.get", "job.settle"]
        );
    }

    #[test]
    fn the_timeout_is_monotonic_and_reports_the_last_eta_without_a_settle() {
        let inv = Script::new(vec![get("running", false, 3599)], vec![settled("x")]);
        let (end, pace) = run(&inv, 3);
        let WaitEnd::TimedOut { polls, eta_secs } = end else {
            panic!("expected a timeout");
        };
        assert_eq!(polls, 4, "polls at 0, 1, 2 and 3 s");
        assert_eq!(eta_secs, Some(3599));
        assert_eq!(pace.now, Duration::from_secs(3));
        assert!(!inv.calls.borrow().iter().any(|c| c == "job.settle"));
        let e = timeout_error(7, Duration::from_secs(3), polls, eta_secs);
        assert_eq!(e.code, nasone_core::error::ErrorCode::Timeout);
        assert_eq!(e.exit_code(), 9);
        assert_eq!(e.details["job_id"], json!(7));
        assert_eq!(e.details["eta_secs"], json!(3599));
    }

    #[test]
    fn a_short_timeout_still_polls_once_and_never_oversleeps() {
        let inv = Script::new(vec![get("running", false, 9)], vec![settled("x")]);
        let mut pace = Virtual::default();
        let end = wait_loop(&inv, &actor(), 7, Duration::from_millis(400), &mut pace);
        assert!(matches!(end, WaitEnd::TimedOut { polls: 2, .. }));
        assert_eq!(pace.slept, [Duration::from_millis(400)]);
    }

    #[test]
    fn other_failures_are_the_answer_unchanged() {
        let not_found = fail("job.get", NasError::not_found("job"));
        let inv = Script::new(vec![not_found.clone()], vec![]);
        let (end, _) = run(&inv, 60);
        assert_eq!(answer(end), not_found);
        assert_eq!(*inv.calls.borrow(), ["job.get"]);

        let denied = fail("job.settle", NasError::permission_denied("no"));
        let inv = Script::new(vec![get("succeeded", false, 0)], vec![denied.clone()]);
        let (end, _) = run(&inv, 60);
        assert_eq!(answer(end), denied);
    }

    #[test]
    fn a_job_get_without_a_phase_is_an_internal_error() {
        let inv = Script::new(vec![ok("job.get", json!({}))], vec![]);
        let (end, _) = run(&inv, 60);
        let env = answer(end);
        assert!(!env.ok);
        assert_eq!(
            env.error.unwrap().code,
            nasone_core::error::ErrorCode::Internal
        );
    }
}
