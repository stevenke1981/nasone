//! Built-in system, account, share, storage, and Job capabilities.

mod accounts;
mod job_commands;
mod permissions;
mod pool_repair;
mod shares;
mod storage_commands;
mod storage_queries;

use nasone_core::domain::SystemInfo;
use nasone_core::error::NasError;
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ProbeCapability, Registry, RegistryError, Risk, Stability,
};

/// Registers all built-in operations.
///
/// If registration fails, the caller's registry is left intact.
pub fn register_all(registry: &mut Registry) -> Result<(), RegistryError> {
    let mut candidate = registry.clone();
    candidate.register_probe(ProbeSystem)?;
    shares::register(&mut candidate)?;
    accounts::register(&mut candidate)?;
    permissions::register(&mut candidate)?;
    storage_queries::register(&mut candidate)?;
    job_commands::register(&mut candidate)?;
    storage_commands::register(&mut candidate)?;
    candidate.register_write(pool_repair::RepairPool)?;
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
