use std::collections::HashMap;

use nasone_core::backend::{Txn, View, v1_migration_required};
use nasone_core::canon;
use nasone_core::domain::{
    AclAccess, AclEntry, Group, Name, PermissionAccess, Principal, ShareV2, Uid, User, names_equal,
};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, ReadCapability, Registry, RegistryError, Risk, Stability,
    WriteCapability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

pub(crate) fn register(registry: &mut Registry) -> Result<(), RegistryError> {
    registry.register_read(GetPermissions)?;
    registry.register_write(SetPermission)?;
    registry.register_read(GetEffectivePermission)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum PrincipalKind {
    User,
    Group,
}

impl PrincipalKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Group => "group",
        }
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShareInput {
    name: Name,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SetPermissionInput {
    name: Name,
    principal_kind: PrincipalKind,
    principal: Name,
    /// Explicit access to store, or `none` to remove the entry.
    access: PermissionAccess,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct EffectivePermissionInput {
    name: Name,
    user: Name,
}

#[derive(Serialize, JsonSchema)]
struct NamedEntry {
    principal_kind: PrincipalKind,
    principal: Name,
    principal_uid: Uid,
    access: AclAccess,
}

impl NamedEntry {
    fn new(entry: &AclEntry, name: &Name) -> Self {
        let (principal_uid, principal_kind) = principal_key(entry.principal);
        Self {
            principal_kind,
            principal: name.clone(),
            principal_uid,
            access: entry.access,
        }
    }
}

#[derive(Serialize, JsonSchema)]
struct Permissions {
    name: Name,
    share_uid: Uid,
    permissions: Vec<NamedEntry>,
}

#[derive(Serialize, JsonSchema)]
struct SetPermissionResult {
    name: Name,
    share_uid: Uid,
    principal_kind: PrincipalKind,
    principal: Name,
    principal_uid: Uid,
    access: PermissionAccess,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum EffectiveAccess {
    Rw,
    Ro,
    None,
}

#[derive(Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum EffectiveReason {
    MatchingDeny,
    MatchingRw,
    MatchingRo,
    NoMatchingEntry,
}

#[derive(Serialize, JsonSchema)]
struct EffectivePermission {
    name: Name,
    share_uid: Uid,
    user: Name,
    user_uid: Uid,
    access: EffectiveAccess,
    reason: EffectiveReason,
    /// Explicit entries for the user and their groups, ordered by principal UID.
    basis: Vec<NamedEntry>,
}

struct GetPermissions;
struct SetPermission;
struct GetEffectivePermission;

const POSITIONAL: &[&str] = &["name"];
const TAGS: &[&str] = &["share", "permission"];
const READ_ERRORS: &[ErrorCode] = &[
    ErrorCode::NotFound,
    ErrorCode::StateVersion,
    ErrorCode::StateCorrupt,
];

impl ReadCapability for GetPermissions {
    type Input = ShareInput;
    type Output = Permissions;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.permission.get",
        summary: "List explicit share permissions",
        description: "Lists the explicit user and group permissions on a share.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: READ_ERRORS,
        examples: &[Example {
            title: "Inspect the media share permissions",
            args: r#"{"name":"media"}"#,
            note: "Requires an existing share.",
        }],
        positional: POSITIONAL,
        tags: TAGS,
    };

    fn read(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: ShareInput,
    ) -> Result<Permissions, NasError> {
        let share = find_share(view, &input.name)?;
        let entries = view.share_acl(share.uid)?;
        let names: HashMap<_, _> = view
            .users()?
            .iter()
            .map(|user| (Principal::User(user.uid), &user.name))
            .chain(
                view.groups()?
                    .iter()
                    .map(|group| (Principal::Group(group.uid), &group.name)),
            )
            .collect();
        let mut permissions = entries
            .iter()
            .map(|entry| {
                let name = names
                    .get(&entry.principal)
                    .ok_or_else(missing_acl_principal)?;
                Ok(NamedEntry::new(entry, name))
            })
            .collect::<Result<Vec<_>, NasError>>()?;
        permissions.sort_unstable_by_key(|entry| (entry.principal_uid, entry.principal_kind));
        Ok(Permissions {
            name: share.name.clone(),
            share_uid: share.uid,
            permissions,
        })
    }
}

impl WriteCapability for SetPermission {
    type Input = SetPermissionInput;
    type Output = SetPermissionResult;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.permission.set",
        summary: "Set or remove a share permission",
        description: "Sets one explicit user or group permission. Use none to remove it. Removing a deny can grant access.",
        risk: Risk::Admin,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Preview granting the users group read access to media",
            args: r#"{"name":"media","principal_kind":"group","principal":"users","access":"ro","dry_run":true}"#,
            note: "Requires an existing share and group.",
        }],
        positional: POSITIONAL,
        tags: TAGS,
    };

    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &SetPermissionInput,
    ) -> Result<Plan, NasError> {
        let share = find_share(view, &input.name)?;
        let principal = find_principal(view, input)?;
        let acl = view.share_acl(share.uid)?;
        let current = current_access(acl, principal.id);
        let mut others: Vec<_> = acl
            .iter()
            .filter(|entry| entry.principal != principal.id)
            .collect();
        others.sort_unstable_by_key(|entry| principal_key(entry.principal));
        let members = principal.members.map(|members| {
            let mut members = members.to_vec();
            members.sort_unstable();
            members
        });
        // The invoker binds the request separately via input_mac. This binds only state.
        let fingerprint = canon::fingerprint(
            Self::SPEC.id,
            &json!({"share_uid": share.uid, "principal": principal.id, "current_access": current}),
            &json!({"permissions": others, "members": members}),
        )
        .map_err(|error| {
            NasError::internal(format!("Cannot fingerprint share permissions: {error}"))
        })?;

        let desired = input.access.stored_access();
        let mut steps = Vec::new();
        let mut affected = Vec::new();
        if current != desired {
            let kind = input.principal_kind.as_str();
            let name = principal.name;
            let share = &share.name;
            let target = ResourceRef::new("permission", format!("{share}/{kind}/{name}"));
            let previous = current.map_or("none", access_name);
            let (action, mut description) = match desired {
                Some(access) => (
                    "set",
                    format!(
                        "Set {kind} {name} on {share} from {previous} to {}.",
                        access_name(access)
                    ),
                ),
                None => (
                    "remove",
                    format!("Remove the {previous} permission for {kind} {name} on {share}."),
                ),
            };
            if current == Some(AclAccess::Deny) {
                description.push_str(" Removing this deny entry can grant access.");
            }
            steps.push(PlanStep {
                action: action.into(),
                target: target.clone(),
                description,
            });
            affected.push(target);
        }
        Ok(Plan {
            steps,
            affected,
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint,
        })
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: SetPermissionInput,
    ) -> Result<SetPermissionResult, NasError> {
        let share = find_share(txn, &input.name)?;
        let principal = find_principal(txn, &input)?;
        let out = SetPermissionResult {
            name: share.name.clone(),
            share_uid: share.uid,
            principal_kind: input.principal_kind,
            principal: principal.name.clone(),
            principal_uid: principal_key(principal.id).0,
            access: input.access,
        };
        let principal = principal.id;
        let desired = input.access.stored_access();
        if current_access(txn.share_acl(out.share_uid)?, principal) != desired {
            txn.set_share_permission(out.share_uid, principal, desired)?;
        }
        Ok(out)
    }
}

impl ReadCapability for GetEffectivePermission {
    type Input = EffectivePermissionInput;
    type Output = EffectivePermission;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "share.permission.effective",
        summary: "Explain a user's effective share access",
        description: "Reports access and the matching user and group entries. Any matching deny takes precedence, followed by rw and ro.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: READ_ERRORS,
        examples: &[Example {
            title: "Explain the admin user's access to media",
            args: r#"{"name":"media","user":"admin"}"#,
            note: "Requires an existing share and user.",
        }],
        positional: POSITIONAL,
        tags: TAGS,
    };

    fn read(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: EffectivePermissionInput,
    ) -> Result<EffectivePermission, NasError> {
        let share = find_share(view, &input.name)?;
        let user = find_user(view, &input.user)?;
        let entries = view.share_acl(share.uid)?;
        let groups: HashMap<_, _> = view
            .groups()?
            .iter()
            .map(|group| (group.uid, group))
            .collect();
        let mut basis = Vec::new();
        for entry in entries {
            let name = match entry.principal {
                Principal::User(uid) if uid == user.uid => &user.name,
                Principal::User(_) => continue,
                Principal::Group(uid) => {
                    let group = groups.get(&uid).ok_or_else(missing_acl_principal)?;
                    if !group.members.contains(&user.uid) {
                        continue;
                    }
                    &group.name
                }
            };
            basis.push(NamedEntry::new(entry, name));
        }
        basis.sort_unstable_by_key(|entry| (entry.principal_uid, entry.principal_kind));
        let strongest = basis
            .iter()
            .map(|entry| entry.access)
            .max_by_key(|access| match access {
                AclAccess::Deny => 3,
                AclAccess::Rw => 2,
                AclAccess::Ro => 1,
            });
        let (access, reason) = match strongest {
            Some(AclAccess::Deny) => (EffectiveAccess::None, EffectiveReason::MatchingDeny),
            Some(AclAccess::Rw) => (EffectiveAccess::Rw, EffectiveReason::MatchingRw),
            Some(AclAccess::Ro) => (EffectiveAccess::Ro, EffectiveReason::MatchingRo),
            None => (EffectiveAccess::None, EffectiveReason::NoMatchingEntry),
        };
        Ok(EffectivePermission {
            name: share.name.clone(),
            share_uid: share.uid,
            user: user.name.clone(),
            user_uid: user.uid,
            access,
            reason,
            basis,
        })
    }
}

fn find_share<'a>(view: &'a dyn View, name: &Name) -> Result<&'a ShareV2, NasError> {
    if view.schema_version() == 1 {
        return Err(v1_migration_required());
    }
    view.shares_v2()?
        .iter()
        .find(|share| names_equal(share.name.as_str(), name.as_str()))
        .ok_or_else(|| NasError::not_found(format!("Share `{name}` does not exist.")))
}

fn find_user<'a>(view: &'a dyn View, name: &Name) -> Result<&'a User, NasError> {
    view.users()?
        .iter()
        .find(|user| names_equal(user.name.as_str(), name.as_str()))
        .ok_or_else(|| NasError::not_found(format!("User `{name}` does not exist.")))
}

fn find_group<'a>(view: &'a dyn View, name: &Name) -> Result<&'a Group, NasError> {
    view.groups()?
        .iter()
        .find(|group| names_equal(group.name.as_str(), name.as_str()))
        .ok_or_else(|| NasError::not_found(format!("Group `{name}` does not exist.")))
}

struct ResolvedPrincipal<'a> {
    id: Principal,
    name: &'a Name,
    members: Option<&'a [Uid]>,
}

fn find_principal<'a>(
    view: &'a dyn View,
    input: &SetPermissionInput,
) -> Result<ResolvedPrincipal<'a>, NasError> {
    match input.principal_kind {
        PrincipalKind::User => {
            let user = find_user(view, &input.principal)?;
            Ok(ResolvedPrincipal {
                id: Principal::User(user.uid),
                name: &user.name,
                members: None,
            })
        }
        PrincipalKind::Group => {
            let group = find_group(view, &input.principal)?;
            Ok(ResolvedPrincipal {
                id: Principal::Group(group.uid),
                name: &group.name,
                members: Some(&group.members),
            })
        }
    }
}

fn principal_key(principal: Principal) -> (Uid, PrincipalKind) {
    match principal {
        Principal::User(uid) => (uid, PrincipalKind::User),
        Principal::Group(uid) => (uid, PrincipalKind::Group),
    }
}

fn current_access(acl: &[AclEntry], principal: Principal) -> Option<AclAccess> {
    acl.iter()
        .find(|entry| entry.principal == principal)
        .map(|entry| entry.access)
}

fn access_name(access: AclAccess) -> &'static str {
    match access {
        AclAccess::Rw => "rw",
        AclAccess::Ro => "ro",
        AclAccess::Deny => "deny",
    }
}

fn missing_acl_principal() -> NasError {
    NasError::state_corrupt("A share permission refers to a missing principal.")
}
