//! L3-03: staged `tools/list` expectations (ADR-003 section 8, J11a) over the
//! real composition root (`compose::build_registry`), the same registry the
//! `nas-mcp` binary serves.
//!
//! The batch-2 base (11/15/17/21) is checked today. The M3-1 and M3-2 tables
//! are written out in full and run as soon as the storage and job
//! capabilities (C3-03/C3-04, C3-05..) are registered; until then they are
//! `#[ignore]`d. The stage-aware test below picks the table that matches what
//! the registry holds, so it passes before and after those tasks land.

use std::collections::BTreeSet;
use std::sync::Arc;

use nasone_core::envelope::Envelope;
use nasone_core::invoke::{InvokeRequest, Invoker};
use nasone_core::registry::{
    CapabilityKind, CapabilitySpec, Example, NoInput, RESERVED_LEAVES, Registry, Risk, Stability,
    WriteCapability,
};
use nasone_mcp::compose::build_registry;
use nasone_mcp::{NasMcpServer, ServeOptions, is_listed, project_tool};
use rmcp::model::ErrorCode;
use serde_json::json;

const RISKS: [Risk; 4] = [Risk::Read, Risk::Write, Risk::Destructive, Risk::Admin];

/// Batch-2 base: (id, risk, tags).
const BATCH2: &[(&str, Risk, &[&str])] = &[
    ("audit.verify", Risk::Read, &["audit", "diagnostics"]),
    ("doctor.run", Risk::Read, &["doctor", "diagnostics"]),
    ("group.create", Risk::Write, &["group"]),
    ("group.delete", Risk::Admin, &["group"]),
    ("group.get", Risk::Read, &["group"]),
    ("group.list", Risk::Read, &["group"]),
    ("group.member.add", Risk::Admin, &["group"]),
    ("group.member.remove", Risk::Admin, &["group"]),
    ("share.create", Risk::Write, &["share"]),
    ("share.delete", Risk::Destructive, &["share"]),
    ("share.get", Risk::Read, &["share"]),
    ("share.list", Risk::Read, &["share"]),
    (
        "share.permission.effective",
        Risk::Read,
        &["share", "permission"],
    ),
    ("share.permission.get", Risk::Read, &["share", "permission"]),
    (
        "share.permission.set",
        Risk::Admin,
        &["share", "permission"],
    ),
    ("share.update", Risk::Write, &["share"]),
    ("system.info", Risk::Read, &["system"]),
    ("user.create", Risk::Write, &["user"]),
    ("user.delete", Risk::Destructive, &["user"]),
    ("user.get", Risk::Read, &["user"]),
    ("user.list", Risk::Read, &["user"]),
];

/// ADR-003 section 3, phase column M3-1.
const M31_ADDED: &[(&str, Risk)] = &[
    ("storage.disk.list", Risk::Read),
    ("storage.disk.get", Risk::Read),
    ("storage.smart.get", Risk::Read),
    ("storage.smart.test", Risk::Write),
    ("storage.pool.list", Risk::Read),
    ("storage.pool.get", Risk::Read),
    ("storage.volume.list", Risk::Read),
    ("storage.volume.get", Risk::Read),
    ("job.list", Risk::Read),
    ("job.get", Risk::Read),
    ("job.settle", Risk::Write),
    ("job.cancel", Risk::Write),
];

/// ADR-003 section 3, phase column M3-2.
const M32_ADDED: &[(&str, Risk)] = &[
    ("storage.volume.create", Risk::Write),
    ("storage.pool.create", Risk::Destructive),
    ("storage.pool.delete", Risk::Destructive),
    ("storage.pool.repair", Risk::Destructive),
    ("storage.volume.delete", Risk::Destructive),
];

/// The Job-starting capabilities of each stage (the `job` tag, K29).
const M31_JOB_STARTERS: &[&str] = &["storage.smart.test"];
const M32_JOB_STARTERS: &[&str] = &["storage.pool.repair"];

/// ADR-003 section 8 counts per `--max-risk`: read, write, destructive, admin.
const COUNTS_BATCH2: [usize; 4] = [11, 15, 17, 21];
const COUNTS_M31: [usize; 4] = [20, 27, 29, 33];
const COUNTS_M32: [usize; 4] = [20, 28, 34, 38];

fn registry() -> Registry {
    let dir = std::env::temp_dir().join(format!("nasone-l303-tools-{}", std::process::id()));
    let (registry, _handle) = build_registry(&dir, None).expect("registry");
    registry
}

fn listed(registry: &Registry, max_risk: Risk) -> BTreeSet<String> {
    registry
        .iter()
        .filter(|c| is_listed(c, max_risk))
        .map(|c| c.id().to_owned())
        .collect()
}

fn expected(stage: &[&[(&str, Risk)]], base: bool, max_risk: Risk) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if base {
        out.extend(
            BATCH2
                .iter()
                .filter(|(_, r, _)| *r <= max_risk)
                .map(|(id, _, _)| (*id).to_owned()),
        );
    }
    for added in stage {
        out.extend(
            added
                .iter()
                .filter(|(_, r)| *r <= max_risk)
                .map(|(id, _)| (*id).to_owned()),
        );
    }
    out
}

fn check_stage(registry: &Registry, stage: &[&[(&str, Risk)]], counts: [usize; 4]) {
    for (max_risk, count) in RISKS.into_iter().zip(counts) {
        let got = listed(registry, max_risk);
        assert_eq!(got.len(), count, "--max-risk {max_risk}: {got:?}");
        assert_eq!(
            got,
            expected(stage, true, max_risk),
            "--max-risk {max_risk}"
        );
    }
    // Risk and tags of every listed capability, exactly.
    for (id, risk, tags) in BATCH2 {
        let c = registry.get(id).unwrap_or_else(|| panic!("{id} missing"));
        assert_eq!(c.spec().risk, *risk, "{id}");
        assert_eq!(c.spec().tags, *tags, "{id}");
    }
    for added in stage {
        for (id, risk) in *added {
            let c = registry.get(id).unwrap_or_else(|| panic!("{id} missing"));
            assert_eq!(c.spec().risk, *risk, "{id}");
        }
    }
    // Exactly the declared capabilities carry the `job` tag.
    let mut starters: BTreeSet<&str> = BTreeSet::new();
    if !stage.is_empty() {
        starters.extend(M31_JOB_STARTERS.iter().copied());
    }
    if stage.len() > 1 {
        starters.extend(M32_JOB_STARTERS.iter().copied());
    }
    let tagged: BTreeSet<&str> = registry
        .iter()
        .filter(|c| c.spec().starts_job())
        .map(|c| c.id())
        .collect();
    assert_eq!(tagged, starters);
    // destructiveHint follows the risk (unchanged rule): destructive and
    // admin true, read-only tools read-only, write false.
    for c in registry.iter().filter(|c| is_listed(c, Risk::Admin)) {
        let t = serde_json::to_value(project_tool(c)).expect("tool json");
        let a = &t["annotations"];
        assert_eq!(
            a["destructiveHint"].as_bool().unwrap_or(false),
            c.spec().risk.is_high() && c.kind() == CapabilityKind::Write,
            "{} destructiveHint",
            c.id()
        );
        assert_eq!(
            a["readOnlyHint"].as_bool().unwrap_or(false),
            c.kind() != CapabilityKind::Write,
            "{} readOnlyHint",
            c.id()
        );
        assert!(t["outputSchema"].is_object(), "{}", c.id());
    }
}

fn has_m31(registry: &Registry) -> bool {
    M31_ADDED.iter().all(|(id, _)| registry.get(id).is_some())
}

fn has_m32(registry: &Registry) -> bool {
    M32_ADDED.iter().all(|(id, _)| registry.get(id).is_some())
}

/// Passes at every stage: checks the table of the stage the registry is at
/// (batch 2, M3-1 or M3-2) and refuses a half-registered stage.
#[test]
fn tools_list_matches_the_stage_the_registry_is_at() {
    let r = registry();
    match (has_m31(&r), has_m32(&r)) {
        (false, false) => {
            let any_new = M31_ADDED
                .iter()
                .chain(M32_ADDED)
                .any(|(id, _)| r.get(id).is_some());
            assert!(!any_new, "a stage is only half registered");
            check_stage(&r, &[], COUNTS_BATCH2);
        }
        (true, false) => check_stage(&r, &[M31_ADDED], COUNTS_M31),
        (true, true) => check_stage(&r, &[M31_ADDED, M32_ADDED], COUNTS_M32),
        (false, true) => panic!("M3-2 capabilities without M3-1"),
    }
}

#[test]
fn batch2_base_is_unchanged_at_every_stage() {
    let r = registry();
    for max_risk in RISKS {
        let got = listed(&r, max_risk);
        for (id, risk, _) in BATCH2 {
            assert_eq!(got.contains(*id), *risk <= max_risk, "{id} at {max_risk}");
        }
    }
}

#[test]
#[ignore = "needs C3-03/C3-04"]
fn m31_tools_list_counts_ids_risk_and_tags() {
    let r = registry();
    assert!(has_m31(&r), "storage/job capabilities are not registered");
    assert!(!has_m32(&r), "M3-2 capabilities must not exist at M3-1");
    check_stage(&r, &[M31_ADDED], COUNTS_M31);
}

#[test]
#[ignore = "needs C3-03/C3-04"]
fn m31_has_no_m32_capability() {
    let r = registry();
    assert!(has_m31(&r), "storage/job capabilities are not registered");
    for (id, _) in M32_ADDED {
        assert!(r.get(id).is_none(), "{id} is registered at M3-1");
        for max_risk in RISKS {
            assert!(!listed(&r, max_risk).contains(*id), "{id} listed");
        }
    }
}

// ---------------------------------------------------------------------------
// Naming a capability that is not served, and the reserved `job.wait`
// ---------------------------------------------------------------------------

struct NoInvoker;
impl Invoker for NoInvoker {
    fn invoke(&self, _req: InvokeRequest) -> Envelope {
        panic!("the invoker must not be reached for an unknown tool");
    }
}

fn server(registry: Registry, max_risk: Risk) -> NasMcpServer {
    NasMcpServer::new(
        Arc::new(registry),
        Arc::new(NoInvoker),
        ServeOptions { max_risk },
    )
}

fn tool_name(id: &str) -> String {
    nasone_core::registry::mcp_tool_name(id)
}

async fn assert_unknown_tool(server: &NasMcpServer, id: &str) {
    let name = tool_name(id);
    let err = server
        .call(&name, None, "agent", None)
        .await
        .expect_err(&format!("`{name}` must not be callable"));
    assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{name}: {err:?}");
    assert!(err.message.contains("unknown tool"), "{name}: {err:?}");
    let with_args = server
        .call(
            &name,
            json!({"name": "x", "dry_run": true}).as_object().cloned(),
            "agent",
            None,
        )
        .await
        .expect_err("with arguments too");
    assert_eq!(with_args.code, ErrorCode::INVALID_PARAMS, "{name}");
}

/// The five M3-2-only capabilities are never served at M3-1 (and are not
/// served by the batch-2 registry either): naming them directly is the
/// existing unknown-tool error, at every `--max-risk`.
#[tokio::test]
async fn m32_capabilities_are_absent_and_unknown_when_named() {
    let r = registry();
    if has_m32(&r) {
        return; // M3-2 has landed: this test no longer applies.
    }
    for (id, _) in M32_ADDED {
        assert!(r.get(id).is_none(), "{id} is registered before M3-2");
    }
    for max_risk in RISKS {
        let s = server(registry(), max_risk);
        let tools: BTreeSet<String> = s.tools().iter().map(|t| t.name.to_string()).collect();
        for (id, _) in M32_ADDED {
            assert!(!tools.contains(&tool_name(id)), "{id} listed");
            assert_unknown_tool(&s, id).await;
        }
    }
}

/// `job.wait` is a reserved leaf (ADR-003 section 3: MCP has no wait tool):
/// it is not registered, not listed and not callable, and no capability may
/// take the id.
#[tokio::test]
async fn job_wait_is_not_reachable_over_mcp() {
    assert!(RESERVED_LEAVES.contains(&"job.wait"));
    let r = registry();
    assert!(r.get("job.wait").is_none());
    assert!(r.by_mcp_tool(&tool_name("job.wait")).is_none());
    assert!(r.iter().all(|c| !c.id().ends_with(".wait")));
    for max_risk in RISKS {
        let s = server(registry(), max_risk);
        assert!(
            s.tools()
                .iter()
                .all(|t| !t.name.contains("wait") && !t.name.contains("job_wait")),
            "a wait tool is listed at {max_risk}"
        );
        assert_unknown_tool(&s, "job.wait").await;
    }

    struct Wait;
    impl WriteCapability for Wait {
        type Input = NoInput;
        type Output = NoInput;
        const SPEC: CapabilitySpec = CapabilitySpec {
            id: "job.wait",
            summary: "wait",
            description: "wait",
            risk: Risk::Write,
            idempotent: true,
            stability: Stability::Experimental,
            errors: &[],
            examples: &[Example {
                title: "wait",
                args: "{}",
                note: "",
            }],
            positional: &[],
            tags: &[],
        };
        fn plan(
            &self,
            _: &nasone_core::invoke::Ctx<'_>,
            _: &dyn nasone_core::backend::View,
            _: &NoInput,
        ) -> Result<nasone_core::envelope::Plan, nasone_core::error::NasError> {
            unreachable!("never registered")
        }
        fn apply(
            &self,
            _: &nasone_core::invoke::Ctx<'_>,
            _: &mut dyn nasone_core::backend::Txn,
            _: NoInput,
        ) -> Result<NoInput, nasone_core::error::NasError> {
            unreachable!("never registered")
        }
    }
    let mut fresh = Registry::new();
    assert!(
        fresh.register_write(Wait).is_err(),
        "registry accepted the reserved leaf `job.wait`"
    );
}
