//! End-to-end check of the F-02 public API: registry → input validation →
//! policy → envelope, as a front end would use it.

use nasone_core::backend::{BackendInfo, Txn, View};
use nasone_core::envelope::{Envelope, Meta, Plan};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::{Actor, ActorKind, Ctx, InvokeRequest, Via};
use nasone_core::policy::{PolicyRequest, Profile, evaluate};
use nasone_core::registry::{CapabilitySpec, Example, Registry, Risk, Stability, WriteCapability};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct ShareCreateInput {
    name: String,
    volume: String,
    description: Option<String>,
}

#[derive(Serialize, JsonSchema)]
struct ShareOut {
    name: String,
}

const SPEC: CapabilitySpec = CapabilitySpec {
    id: "share.create",
    summary: "Create a share",
    description: "Creates share metadata.",
    risk: Risk::Write,
    idempotent: false,
    stability: Stability::Beta,
    errors: &[ErrorCode::AlreadyExists, ErrorCode::NotFound],
    examples: &[Example {
        title: "Create media",
        args: r#"{"name":"media","volume":"volume1"}"#,
        note: "",
    }],
    positional: &["name"],
    tags: &["share"],
};

struct ShareCreate;

impl WriteCapability for ShareCreate {
    type Input = ShareCreateInput;
    type Output = ShareOut;
    const SPEC: CapabilitySpec = SPEC;
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, _: &ShareCreateInput) -> Result<Plan, NasError> {
        Err(NasError::internal("not executed in this test"))
    }
    fn apply(
        &self,
        _: &Ctx<'_>,
        _: &mut dyn Txn,
        _: ShareCreateInput,
    ) -> Result<ShareOut, NasError> {
        Err(NasError::internal("not executed in this test"))
    }
}

fn meta() -> Meta {
    Meta {
        profile: "default".into(),
        backend: "mock".into(),
        simulated: true,
        revision: Some(1),
        duration_ms: 0,
    }
}

#[test]
fn front_end_flow() {
    let mut reg = Registry::new();
    reg.register_write(ShareCreate).expect("register");

    let actor = Actor::new(ActorKind::Agent, "test", Via::Mcp);
    let req = InvokeRequest::from_raw_input(
        "share.create",
        json!({"name": "media", "volume": "volume1", "dry_run": true}),
        actor.clone(),
    )
    .expect("request");
    assert_eq!(req.dry_run, Some(true));

    let cap = reg.get(&req.capability).expect("cap");
    cap.validate_input(&req.input).expect("valid");

    let supported: &[&str] = &["share.create"];
    let profile = Profile::builtin_default();
    let decision = evaluate(&PolicyRequest {
        capability: cap.id(),
        risk: cap.spec().risk,
        profile: &profile,
        config_degraded: false,
        backend_supported: supported,
        process_max_risk: Risk::Read,
    });
    let err = decision
        .into_result()
        .expect_err("process max risk is read");
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    let env = Envelope::failure(cap.id(), "req-1", req.dry_run == Some(true), err, meta());
    env.check_invariants().expect("invariants");
    assert_eq!(env.exit_code(), 5);

    let bad = reg
        .prepare_input("share.create", json!({"name": "media"}))
        .expect_err("missing volume");
    assert_eq!(bad.code, ErrorCode::Validation);

    let catalog = reg.catalog(&BackendInfo {
        kind: "mock",
        simulated: true,
        supported: &["share.create"],
    });
    let v = serde_json::to_value(&catalog).expect("catalog json");
    assert_eq!(v["capabilities"][0]["mcp_tool"], json!("nas_share_create"));
    assert_eq!(v["capabilities"][0]["availability"]["mock"], json!(true));
    assert_eq!(v["capabilities"][0]["positional"], json!(["name"]));

    let out = cap.mcp_output_schema();
    assert_eq!(
        out["properties"]["api_version"]["const"],
        json!("nasone/v2-draft")
    );
}
