//! JSON values without a direct `serde_json` dependency.
//!
//! `nasone-cli` does not depend on `serde_json` (or `serde`) directly, but the
//! core API speaks `serde_json::Value`. [`Json`] names that type through the
//! signature of [`InputValidator`]; parsing uses `Value: FromStr` and printing
//! uses `Value: Display`. The envelope is converted field by field in
//! [`envelope_to_json`], which yields exactly what `serde_json::to_value`
//! would (object keys are sorted because `preserve_order` is off).
//!
//! WIRE: once `serde_json` is a dependency of `nasone-cli`, `Json` becomes
//! `serde_json::Value` and `envelope_to_json` becomes `serde_json::to_value`.

use nasone_core::envelope::{DataLoss, Envelope, Meta, Plan, ResourceRef, Warning};
use nasone_core::error::NasError;
use nasone_core::registry::InputValidator;

/// Extracts the argument type of a one-argument function pointer.
pub trait FnArg {
    /// Argument type.
    type Arg: ?Sized;
}

impl<A: ?Sized, R> FnArg for for<'a> fn(&'a A) -> R {
    type Arg = A;
}

/// `serde_json::Value`, as used throughout `nasone-core`.
pub type Json = <InputValidator as FnArg>::Arg;

/// An empty JSON object.
pub fn object() -> Json {
    Json::Object(Default::default())
}

/// Builds a JSON object from key/value pairs.
pub fn obj<K: Into<String>>(pairs: impl IntoIterator<Item = (K, Json)>) -> Json {
    let mut v = object();
    if let Json::Object(m) = &mut v {
        for (k, x) in pairs {
            m.insert(k.into(), x);
        }
    }
    v
}

/// Inserts `key` into a JSON object (no-op for non-objects).
pub fn insert(target: &mut Json, key: impl Into<String>, value: Json) {
    if let Json::Object(m) = target {
        m.insert(key.into(), value);
    }
}

/// Parses JSON text.
pub fn parse(text: &str) -> Result<Json, String> {
    text.parse::<Json>().map_err(|e| e.to_string())
}

fn opt<T>(v: Option<T>, f: impl FnOnce(T) -> Json) -> Json {
    v.map_or(Json::Null, f)
}

fn resource(r: &ResourceRef) -> Json {
    obj([
        ("kind", Json::from(r.kind.as_str())),
        ("id", Json::from(r.id.as_str())),
    ])
}

fn data_loss(d: DataLoss) -> &'static str {
    match d {
        DataLoss::None => "none",
        DataLoss::Possible => "possible",
        DataLoss::Certain => "certain",
    }
}

/// Plan as JSON (same shape as its `Serialize` impl).
pub fn plan_to_json(p: &Plan) -> Json {
    let steps = p
        .steps
        .iter()
        .map(|s| {
            obj([
                ("action", Json::from(s.action.as_str())),
                ("target", resource(&s.target)),
                ("description", Json::from(s.description.as_str())),
            ])
        })
        .collect::<Vec<_>>();
    obj([
        ("steps", Json::Array(steps)),
        (
            "affected",
            Json::Array(p.affected.iter().map(resource).collect()),
        ),
        ("data_loss", Json::from(data_loss(p.data_loss))),
        ("reversible", Json::from(p.reversible)),
        ("fingerprint", Json::from(p.fingerprint.as_str())),
    ])
}

/// Error object as JSON (same shape as its `Serialize` impl).
pub fn error_to_json(e: &NasError) -> Json {
    obj([
        ("code", Json::from(e.code.as_str())),
        ("message", Json::from(e.message.as_str())),
        ("details", e.details.clone()),
        ("hint", opt(e.hint.as_deref(), Json::from)),
        ("retryable", Json::from(e.retryable)),
    ])
}

fn warning(w: &Warning) -> Json {
    obj([
        ("code", Json::from(w.code.as_str())),
        ("message", Json::from(w.message.as_str())),
    ])
}

fn meta(m: &Meta) -> Json {
    obj([
        ("profile", Json::from(m.profile.as_str())),
        ("backend", Json::from(m.backend.as_str())),
        ("simulated", Json::from(m.simulated)),
        ("revision", opt(m.revision, Json::from)),
        ("duration_ms", Json::from(m.duration_ms)),
    ])
}

/// The envelope as JSON (same shape as its `Serialize` impl, ADR-001 §3.2).
pub fn envelope_to_json(env: &Envelope) -> Json {
    obj([
        ("ok", Json::from(env.ok)),
        ("api_version", Json::from(env.api_version.as_str())),
        ("capability", Json::from(env.capability.as_str())),
        ("request_id", Json::from(env.request_id.as_str())),
        ("dry_run", Json::from(env.dry_run)),
        ("data", env.data.clone().unwrap_or(Json::Null)),
        ("plan", opt(env.plan.as_ref(), plan_to_json)),
        ("error", opt(env.error.as_ref(), error_to_json)),
        (
            "warnings",
            Json::Array(env.warnings.iter().map(warning).collect()),
        ),
        ("meta", meta(&env.meta)),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use nasone_core::envelope::PlanStep;

    fn m() -> Meta {
        Meta {
            profile: "default".into(),
            backend: "mock".into(),
            simulated: true,
            revision: Some(3),
            duration_ms: 1,
        }
    }

    #[test]
    fn success_shape() {
        let env = Envelope::success("a.b", "r1", parse(r#"{"x":1}"#).unwrap(), m());
        let v = envelope_to_json(&env);
        assert_eq!(
            v.to_string(),
            r#"{"api_version":"nasone/v1-draft","capability":"a.b","data":{"x":1},"dry_run":false,"error":null,"meta":{"backend":"mock","duration_ms":1,"profile":"default","revision":3,"simulated":true},"ok":true,"plan":null,"request_id":"r1","warnings":[]}"#
        );
    }

    #[test]
    fn plan_and_error_shape() {
        let t = ResourceRef::new("share", "m");
        let plan = Plan {
            steps: vec![PlanStep {
                action: "create".into(),
                target: t.clone(),
                description: "d".into(),
            }],
            affected: vec![t],
            data_loss: DataLoss::Possible,
            reversible: false,
            fingerprint: "f".into(),
        };
        let v = envelope_to_json(&Envelope::dry_run("a.b", "r", plan, m()));
        assert_eq!(v["plan"]["data_loss"], "possible");
        assert_eq!(v["plan"]["steps"][0]["target"]["kind"], "share");
        assert_eq!(v["data"], Json::Null);
        let e = NasError::validation("bad").with_hint("h");
        let v = envelope_to_json(&Envelope::failure("a.b", "r", false, e, m()));
        assert_eq!(v["error"]["code"], "E_VALIDATION");
        assert_eq!(v["error"]["hint"], "h");
        assert_eq!(v["error"]["details"], object());
        assert_eq!(v["error"]["retryable"], false);
    }
}
