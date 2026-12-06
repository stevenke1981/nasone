//! Built-in system and share capabilities.

use nasone_core::backend::{Txn, View};
use nasone_core::domain::{Share, SystemInfo};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ProbeCapability, ReadCapability, Registry, RegistryError,
    Risk, Stability, WriteCapability,
};
use schemars::JsonSchema;
use serde::Serialize;

/// Registers the built-in system and share capabilities.
///
/// If registration fails, the caller's registry is left intact.
pub fn register_all(registry: &mut Registry) -> Result<(), RegistryError> {
    let mut candidate = registry.clone();
    candidate.register_probe(ProbeSystem)?;
    candidate.register_read(ListShares)?;
    candidate.register_write(CreateShare)?;
    *registry = candidate;
    Ok(())
}

struct ProbeSystem;

impl ProbeCapability for ProbeSystem {
    type Input = NoInput;
    type Output = SystemInfo;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "system.info",
        summary: "Show system and backend information",
        description: "Reports the NASone version, platform, backend, simulation mode, and state status.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[],
        examples: &[Example {
            title: "Inspect the current system",
            args: "{}",
            note: "Available before initialization.",
        }],
        positional: &[],
        tags: &["system"],
    };

    fn run(&self, cx: &Ctx<'_>, _: NoInput) -> Result<SystemInfo, NasError> {
        let backend = cx.backend.info();
        Ok(SystemInfo {
            version: env!("CARGO_PKG_VERSION").into(),
            platform: std::env::consts::OS.into(),
            backend: backend.kind.into(),
            simulated: backend.simulated,
            state: cx.backend.probe(),
        })
    }
}

#[derive(Serialize, JsonSchema)]
struct ShareList {
    shares: Vec<Share>,
}

struct ListShares;

impl ReadCapability for ListShares {
    type Input = NoInput;
    type Output = ShareList;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.list",
        summary: "List shares",
        description: "Lists the shares and their metadata from the current state.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[],
        examples: &[Example {
            title: "List all shares in the active profile",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: &["share"],
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<ShareList, NasError> {
        Ok(ShareList {
            shares: view.shares().to_vec(),
        })
    }
}

struct CreateShare;

impl WriteCapability for CreateShare {
    type Input = Share;
    type Output = Share;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.create",
        summary: "Create a share",
        description: "Adds share metadata to an existing logical volume. On the mock backend this creates no directories.",
        risk: Risk::Write,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[ErrorCode::AlreadyExists, ErrorCode::NotFound],
        examples: &[
            Example {
                title: "Preview a share on volume1",
                args: r#"{"name":"media","volume":"volume1","dry_run":true}"#,
                note: "Uses the home-4bay seed's volume1. The preview leaves state unchanged.",
            },
            Example {
                title: "Create a share on volume1",
                args: r#"{"name":"media","volume":"volume1","description":"Family photos"}"#,
                note: "Run after inspecting the preview.",
            },
        ],
        positional: &["name"],
        tags: &["share"],
    };

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &Share) -> Result<Plan, NasError> {
        if view.shares().iter().any(|share| {
            share
                .name
                .as_str()
                .eq_ignore_ascii_case(input.name.as_str())
        }) {
            return Err(NasError::already_exists(format!(
                "Share `{}` already exists.",
                input.name
            )));
        }
        if !view.volume_exists(&input.volume) {
            return Err(NasError::not_found(format!(
                "Volume `{}` does not exist.",
                input.volume
            )));
        }

        let target = ResourceRef::new("share", input.name.as_str());
        // The draft fingerprint identifies the target and state revision.
        // Token-bound fingerprints are a separate second-batch contract.
        let fingerprint = format!(
            "share.create:v1:{}:{}:{}",
            view.revision(),
            input.name.comparison_key(),
            input.volume
        );
        Ok(Plan {
            steps: vec![PlanStep {
                action: "create".into(),
                target: target.clone(),
                description: format!(
                    "Create share `{}` on volume `{}`.",
                    input.name, input.volume
                ),
            }],
            affected: vec![target],
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint,
        })
    }

    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, input: Share) -> Result<Share, NasError> {
        txn.create_share(input.clone())?;
        Ok(input)
    }
}
