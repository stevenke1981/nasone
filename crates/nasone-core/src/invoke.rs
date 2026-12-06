//! Invocation contract shared by front ends (ADR-001 §3.1): [`Actor`],
//! [`InvokeRequest`], the [`Invoker`] trait and the [`Clock`] abstraction.
//!
//! [`Ctx`] is what capabilities receive.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::backend::Backend;
use crate::envelope::Envelope;
use crate::error::NasError;
use crate::policy::Profile;
use crate::registry::strip_transport_fields;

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

/// A request to run one capability.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvokeRequest {
    /// Capability id.
    pub capability: String,
    /// Input with transport fields already removed.
    pub input: Value,
    /// Plan only.
    pub dry_run: bool,
    /// Plan token (second batch).
    pub confirm_token: Option<String>,
    /// Caller.
    pub actor: Actor,
}

impl InvokeRequest {
    /// Request with no transport fields set.
    pub fn new(capability: impl Into<String>, input: Value, actor: Actor) -> Self {
        Self {
            capability: capability.into(),
            input,
            dry_run: false,
            confirm_token: None,
            actor,
        }
    }

    /// Builds a request from raw front-end input, moving `dry_run` and
    /// `confirm_token` out of `input` (ADR-001 §4.1). Fails with
    /// `E_VALIDATION` if they have the wrong type.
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
            actor,
        })
    }

    /// Sets `dry_run`.
    #[must_use]
    pub fn with_dry_run(mut self, dry_run: bool) -> Self {
        self.dry_run = dry_run;
        self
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
        assert!(r.dry_run);
        assert_eq!(r.confirm_token.as_deref(), Some("t"));

        let e = InvokeRequest::from_raw_input("share.create", json!({"dry_run": "x"}), actor())
            .expect_err("bad");
        assert_eq!(e.code, ErrorCode::Validation);

        let r = InvokeRequest::new("share.list", json!({}), actor()).with_dry_run(true);
        assert!(r.dry_run && r.confirm_token.is_none());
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
    fn clocks() {
        let c = FixedClock::from_unix_ms(1_234);
        assert_eq!(c.now_unix_ms(), 1_234);
        let c: &dyn Clock = &SystemClock;
        assert!(c.now_unix_ms() > 1_600_000_000_000);
    }
}
