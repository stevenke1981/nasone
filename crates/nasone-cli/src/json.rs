//! Small JSON helpers over `serde_json`.

use nasone_core::envelope::Envelope;

/// `serde_json::Value`, as used throughout `nasone-core`.
pub type Json = serde_json::Value;

/// An empty JSON object.
pub fn object() -> Json {
    Json::Object(serde_json::Map::new())
}

/// Builds a JSON object from key/value pairs.
pub fn obj<K: Into<String>>(pairs: impl IntoIterator<Item = (K, Json)>) -> Json {
    Json::Object(pairs.into_iter().map(|(k, v)| (k.into(), v)).collect())
}

/// Inserts `key` into a JSON object (no-op for non-objects).
pub fn insert(target: &mut Json, key: impl Into<String>, value: Json) {
    if let Json::Object(m) = target {
        m.insert(key.into(), value);
    }
}

/// Parses JSON text.
pub fn parse(text: &str) -> Result<Json, String> {
    serde_json::from_str(text).map_err(|e| e.to_string())
}

/// The envelope as a JSON value (ADR-001 §3.2).
pub fn envelope_to_json(env: &Envelope) -> Json {
    serde_json::to_value(env).unwrap_or_else(|e| {
        serde_json::json!({
            "ok": false,
            "error": {"code": "E_INTERNAL", "message": format!("cannot encode envelope: {e}")}
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nasone_core::envelope::Meta;
    use nasone_core::error::NasError;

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
    fn envelope_shape() {
        let env = Envelope::success("a.b", "r1", parse(r#"{"x":1}"#).unwrap(), m());
        let v = envelope_to_json(&env);
        assert_eq!(v["data"]["x"], 1);
        assert_eq!(v["plan"], Json::Null);
        assert_eq!(v["error"], Json::Null);
        let e = NasError::validation("bad").with_hint("h");
        let v = envelope_to_json(&Envelope::failure("a.b", "r", false, e, m()));
        assert_eq!(v["error"]["code"], "E_VALIDATION");
        assert_eq!(v["error"]["hint"], "h");
        assert_eq!(v["data"], Json::Null);
    }
}
