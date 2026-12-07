use nasone_core::backend::{Txn, View, v1_migration_required};
use nasone_core::canon;
use nasone_core::domain::{
    AclAccess, Name, Principal, Share, ShareInput, ShareName, ShareV2, Uid, VolumeStatus,
    names_equal,
};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ReadCapability, Registry, RegistryError, Risk, Stability,
    WriteCapability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub(crate) fn register(registry: &mut Registry) -> Result<(), RegistryError> {
    registry.register_read(ListShares)?;
    registry.register_read(GetShare)?;
    registry.register_write(CreateShare)?;
    registry.register_write(UpdateShare)?;
    registry.register_write(DeleteShare)
}

// A v1 profile has no assigned UIDs and no ACL data to summarize.
#[derive(Serialize, JsonSchema)]
#[serde(untagged)]
enum ShareProjection {
    Current(ShareV2),
    Legacy(Share),
}

#[derive(Serialize, JsonSchema)]
struct ShareList {
    shares: Vec<ShareProjection>,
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
        let shares = if view.schema_version() == 1 {
            view.shares()
                .iter()
                .cloned()
                .map(ShareProjection::Legacy)
                .collect()
        } else {
            view.shares_v2()?
                .iter()
                .cloned()
                .map(ShareProjection::Current)
                .collect()
        };
        Ok(ShareList { shares })
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShareByName {
    name: ShareName,
}

#[derive(Default, Serialize, JsonSchema)]
struct PermissionSummary {
    rw: usize,
    ro: usize,
    deny: usize,
}

#[derive(Serialize, JsonSchema)]
struct ShareDetails {
    share: ShareProjection,
    /// Counts of explicit ACL entries. Omitted on legacy profiles.
    #[serde(skip_serializing_if = "Option::is_none")]
    permissions: Option<PermissionSummary>,
}

struct GetShare;

impl ReadCapability for GetShare {
    type Input = ShareByName;
    type Output = ShareDetails;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.get",
        summary: "Show a share and its permission summary",
        description: "Reports the share metadata and, on v2 profiles, counts of explicit permission entries by access level.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound],
        examples: &[Example {
            title: "Inspect the media share",
            args: r#"{"name":"media"}"#,
            note: "",
        }],
        positional: &["name"],
        tags: &["share"],
    };

    fn read(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: ShareByName,
    ) -> Result<ShareDetails, NasError> {
        if view.schema_version() == 1 {
            let share = view
                .shares()
                .iter()
                .find(|share| matches_name(&share.name, &input.name))
                .ok_or_else(|| missing_share(&input.name))?;
            return Ok(ShareDetails {
                share: ShareProjection::Legacy(share.clone()),
                permissions: None,
            });
        }

        let share = current_share(view, &input.name)?;
        let mut permissions = PermissionSummary::default();
        for entry in view.share_acl(share.uid)? {
            match entry.access {
                AclAccess::Rw => permissions.rw += 1,
                AclAccess::Ro => permissions.ro += 1,
                AclAccess::Deny => permissions.deny += 1,
            }
        }
        Ok(ShareDetails {
            share: ShareProjection::Current(share.clone()),
            permissions: Some(permissions),
        })
    }
}

struct CreateShare;

impl WriteCapability for CreateShare {
    type Input = ShareInput;
    type Output = ShareV2;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.create",
        summary: "Create a share",
        description: "Adds share metadata to an existing logical volume. On the mock backend this creates no directories.",
        risk: Risk::Write,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::AlreadyExists,
            ErrorCode::NotFound,
            ErrorCode::StateVersion,
            ErrorCode::Precondition,
        ],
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

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &ShareInput) -> Result<Plan, NasError> {
        let volume =
            share_creation_volume(view, input)?.map_or(input.volume.as_str(), Name::as_str);
        let target = ResourceRef::new("share", input.name.as_str());
        Ok(Plan {
            steps: vec![PlanStep {
                action: "create".into(),
                target: target.clone(),
                description: format!("Create share `{}` on volume `{}`.", input.name, volume),
            }],
            affected: vec![target],
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint: fingerprint(Self::SPEC.id, &json!(input), &json!([]))?,
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        mut input: ShareInput,
    ) -> Result<ShareV2, NasError> {
        if let Some(volume) = share_creation_volume(txn, &input)? {
            input.volume = volume.as_str().to_owned();
        }
        txn.create_share_v2(input)
    }
}

fn share_creation_volume<'a>(
    view: &'a dyn View,
    input: &ShareInput,
) -> Result<Option<&'a Name>, NasError> {
    if current_shares(view)?
        .iter()
        .any(|share| matches_name(&share.name, &input.name))
    {
        return Err(NasError::already_exists(format!(
            "Share `{}` already exists.",
            input.name
        )));
    }
    let missing_volume =
        || NasError::not_found(format!("Volume `{}` does not exist.", input.volume));
    if view.schema_version() < 3 {
        return if view.volume_exists(&input.volume) {
            Ok(None)
        } else {
            Err(missing_volume())
        };
    }
    let volume = view.volume(&input.volume)?.ok_or_else(missing_volume)?;
    let pool = view.pool_by_uid(volume.pool)?.ok_or_else(|| {
        NasError::state_corrupt(format!(
            "Volume `{}` references missing pool UID {}.",
            volume.name, volume.pool
        ))
    })?;
    if VolumeStatus::from(pool.status) == VolumeStatus::Crashed {
        return Err(
            NasError::precondition(format!("Volume `{}` is unavailable.", volume.name))
                .with_reason(reason::VOLUME_UNAVAILABLE)
                .with_detail("volume", volume.name.as_str()),
        );
    }
    Ok(Some(&volume.name))
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct UpdateDescription {
    name: ShareName,
    /// Replacement description, or null to clear it.
    description: Description,
}

#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
enum Description {
    Text(String),
    Clear,
}

impl Description {
    fn as_deref(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            Self::Clear => None,
        }
    }
}

struct UpdateShare;

impl WriteCapability for UpdateShare {
    type Input = UpdateDescription;
    type Output = ShareV2;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.update",
        summary: "Update a share description",
        description: "Replaces the share description. Supply null in JSON to clear it.",
        risk: Risk::Write,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Replace the media share description",
            args: r#"{"name":"media","description":"Family photos and videos"}"#,
            note: "",
        }],
        positional: &["name"],
        tags: &["share"],
    };

    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &UpdateDescription,
    ) -> Result<Plan, NasError> {
        let share = current_share(view, &input.name)?;
        let mut steps = Vec::new();
        let mut affected = Vec::new();
        // The invoker can recognize an unchanged update from an empty step list.
        if share.description.as_deref() != input.description.as_deref() {
            let target = ResourceRef::new("share", share.name.as_str());
            steps.push(PlanStep {
                action: "update".into(),
                target: target.clone(),
                description: format!("Replace the description of share `{}`.", share.name),
            });
            affected.push(target);
        }
        Ok(Plan {
            steps,
            affected,
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: fingerprint(
                Self::SPEC.id,
                &json!(share),
                &json!({"description": input.description.as_deref()}),
            )?,
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: UpdateDescription,
    ) -> Result<ShareV2, NasError> {
        let share = current_share(txn, &input.name)?;
        if share.description.as_deref() == input.description.as_deref() {
            return Ok(share.clone());
        }
        let uid = share.uid;
        let description = match input.description {
            Description::Text(text) => Some(text),
            Description::Clear => None,
        };
        txn.update_share(uid, description)
    }
}

#[derive(Serialize, JsonSchema)]
struct DeletedShare {
    uid: Uid,
    name: ShareName,
}

struct DeleteShare;

impl WriteCapability for DeleteShare {
    type Input = ShareByName;
    type Output = DeletedShare;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.delete",
        summary: "Delete a share and its permissions",
        description: "Removes the share and its explicit permission entries. The mock backend removes simulated metadata only.",
        risk: Risk::Destructive,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Preview deletion of the media share and its permissions",
            args: r#"{"name":"media","dry_run":true}"#,
            note: "Inspect the plan before approving it.",
        }],
        positional: &["name"],
        tags: &["share"],
    };

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &ShareByName) -> Result<Plan, NasError> {
        let share = current_share(view, &input.name)?;
        let mut acl: Vec<_> = view.share_acl(share.uid)?.iter().collect();
        acl.sort_unstable_by_key(|entry| {
            let (kind, uid) = principal_id(entry.principal);
            (uid, kind)
        });

        let target = ResourceRef::new("share", share.name.as_str());
        let mut steps = Vec::with_capacity(acl.len() + 1);
        let mut affected = Vec::with_capacity(acl.len() + 1);
        steps.push(PlanStep {
            action: "delete".into(),
            target: target.clone(),
            description: format!("Delete share `{}`.", share.name),
        });
        affected.push(target);
        for entry in &acl {
            let (kind, uid) = principal_id(entry.principal);
            let target = ResourceRef::new("permission", format!("{}/{kind}/{uid}", share.name));
            steps.push(PlanStep {
                action: "remove".into(),
                target: target.clone(),
                description: format!(
                    "Remove the permission entry for {kind} UID {uid} on share `{}`.",
                    share.name
                ),
            });
            affected.push(target);
        }
        Ok(Plan {
            steps,
            affected,
            data_loss: DataLoss::Certain,
            reversible: false,
            fingerprint: fingerprint(Self::SPEC.id, &json!(share), &json!(acl))?,
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: ShareByName,
    ) -> Result<DeletedShare, NasError> {
        let share = current_share(txn, &input.name)?;
        let deleted = DeletedShare {
            uid: share.uid,
            name: share.name.clone(),
        };
        txn.delete_share(deleted.uid)?;
        Ok(deleted)
    }
}

fn require_v2(view: &dyn View) -> Result<(), NasError> {
    if view.schema_version() == 1 {
        return Err(v1_migration_required());
    }
    Ok(())
}

fn current_shares(view: &dyn View) -> Result<&[ShareV2], NasError> {
    require_v2(view)?;
    view.shares_v2()
}

fn current_share<'a>(view: &'a dyn View, name: &ShareName) -> Result<&'a ShareV2, NasError> {
    current_shares(view)?
        .iter()
        .find(|share| matches_name(&share.name, name))
        .ok_or_else(|| missing_share(name))
}

fn matches_name(stored: &ShareName, input: &ShareName) -> bool {
    names_equal(stored.as_str(), input.as_str())
}

fn missing_share(name: &ShareName) -> NasError {
    NasError::not_found(format!("Share `{name}` does not exist."))
}

fn principal_id(principal: Principal) -> (&'static str, Uid) {
    match principal {
        Principal::User(uid) => ("user", uid),
        Principal::Group(uid) => ("group", uid),
    }
}

fn fingerprint(capability: &str, target: &Value, dependents: &Value) -> Result<String, NasError> {
    canon::fingerprint(capability, target, dependents)
        .map_err(|error| NasError::internal(format!("Cannot fingerprint `{capability}`: {error}")))
}
