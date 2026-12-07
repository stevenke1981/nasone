use std::collections::BTreeMap;

use nasone_core::backend::{Txn, View};
use nasone_core::canon;
use nasone_core::domain::{AclAccess, Group, Name, Principal, Uid, User, names_equal};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::{ErrorCode, NasError};
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ReadCapability, Registry, RegistryError, Risk, Stability,
    WriteCapability,
};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};

pub(crate) fn register(registry: &mut Registry) -> Result<(), RegistryError> {
    registry.register_read(ListUsers)?;
    registry.register_read(GetUser)?;
    registry.register_write(CreateUser)?;
    registry.register_write(DeleteUser)?;
    registry.register_write(SetPassword)?;
    registry.register_read(ListGroups)?;
    registry.register_read(GetGroup)?;
    registry.register_write(CreateGroup)?;
    registry.register_write(DeleteGroup)?;
    registry.register_write(ChangeMembership::<true>)?;
    registry.register_write(ChangeMembership::<false>)
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct Named {
    name: Name,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CreateAccount {
    name: Name,
    description: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct PasswordInput {
    name: Name,
    #[serde(rename = "password", deserialize_with = "validate_password")]
    #[schemars(rename = "password", with = "String", extend("x-nasone-secret" = true))]
    _password: (),
}

fn validate_password<'de, D: Deserializer<'de>>(deserializer: D) -> Result<(), D::Error> {
    let password = <&str>::deserialize(deserializer)?;
    if password.is_empty() || password.len() > 256 || password.contains(['\r', '\n', '\0']) {
        return Err(de::Error::custom("invalid password input"));
    }
    Ok(())
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct MembershipInput {
    group: Name,
    user: Name,
}

#[derive(Serialize, JsonSchema)]
struct UserList {
    users: Vec<User>,
}

#[derive(Serialize, JsonSchema)]
struct GroupList {
    groups: Vec<Group>,
}

#[derive(Serialize, JsonSchema)]
struct Deleted {
    uid: Uid,
    name: Name,
}

#[derive(Serialize, JsonSchema)]
struct Membership {
    group_uid: Uid,
    user_uid: Uid,
    present: bool,
}

const USER_TAGS: &[&str] = &["user"];
const GROUP_TAGS: &[&str] = &["group"];
const NAME_POSITIONAL: &[&str] = &["name"];

struct ListUsers;
struct GetUser;
struct CreateUser;
struct DeleteUser;
struct SetPassword;
struct ListGroups;
struct GetGroup;
struct CreateGroup;
struct DeleteGroup;
struct ChangeMembership<const ADD: bool>;

impl ReadCapability for ListUsers {
    type Input = NoInput;
    type Output = UserList;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "user.list",
        summary: "List users",
        description: "Lists user metadata in UID order.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::StateVersion],
        examples: &[Example {
            title: "List users",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: USER_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<UserList, NasError> {
        let mut users = view.users()?.to_vec();
        users.sort_unstable_by_key(|user| user.uid);
        Ok(UserList { users })
    }
}

impl ReadCapability for GetUser {
    type Input = Named;
    type Output = User;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "user.get",
        summary: "Show a user",
        description: "Looks up a user by name and returns account metadata.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Show the seeded admin",
            args: r#"{"name":"admin"}"#,
            note: "Requires the home-4bay seed.",
        }],
        positional: NAME_POSITIONAL,
        tags: USER_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, input: Named) -> Result<User, NasError> {
        Ok(find_user(view, &input.name)?.clone())
    }
}

impl WriteCapability for CreateUser {
    type Input = CreateAccount;
    type Output = User;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "user.create",
        summary: "Create a user",
        description: "Creates a user with no password metadata, group memberships, or permissions.",
        risk: Risk::Write,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[ErrorCode::AlreadyExists, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Create a user",
            args: r#"{"name":"alice"}"#,
            note: "",
        }],
        positional: NAME_POSITIONAL,
        tags: USER_TAGS,
    };

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &CreateAccount) -> Result<Plan, NasError> {
        if view
            .users()?
            .iter()
            .any(|user| same_name(&user.name, &input.name))
        {
            return Err(already_exists("User", &input.name));
        }
        create_plan(Self::SPEC.id, "user", input)
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: CreateAccount,
    ) -> Result<User, NasError> {
        txn.create_user(input.name, input.description)
    }
}

impl WriteCapability for DeleteUser {
    type Input = Named;
    type Output = Deleted;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "user.delete",
        summary: "Delete a user",
        description: "Removes the user, its group memberships, and share permissions that name it.",
        risk: Risk::Destructive,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::NotFound,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
        ],
        examples: &[Example {
            title: "Preview deletion of a user",
            args: r#"{"name":"alice","dry_run":true}"#,
            note: "Requires an existing non-built-in user.",
        }],
        positional: NAME_POSITIONAL,
        tags: USER_TAGS,
    };

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &Named) -> Result<Plan, NasError> {
        let user = find_user(view, &input.name)?;
        if view.principal_is_builtin(Principal::User(user.uid)) {
            return Err(NasError::precondition(format!(
                "The built-in user {} cannot be deleted.",
                user.name,
            )));
        }
        let mut groups: Vec<_> = view
            .groups()?
            .iter()
            .filter(|group| group.members.contains(&user.uid))
            .collect();
        groups.sort_unstable_by_key(|group| group.uid);
        let permissions = principal_permissions(view, Principal::User(user.uid))?;
        let removals = groups
            .iter()
            .map(|group| remove_membership(&group.name, &user.name))
            .chain(
                permissions
                    .iter()
                    .map(|permission| remove_permission(permission, "user", &user.name)),
            );
        let fingerprint = fingerprint(
            Self::SPEC.id,
            &json!(user),
            &json!({
                "groups": groups.iter().map(|group| group.uid).collect::<Vec<_>>(),
                "permissions": permissions,
            }),
        )?;
        Ok(make_plan(
            step(
                "delete",
                "user",
                user.name.as_str(),
                format!("Delete user {}.", user.name),
            ),
            removals,
            DataLoss::Certain,
            false,
            fingerprint,
        ))
    }

    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, input: Named) -> Result<Deleted, NasError> {
        let user = find_user(txn, &input.name)?;
        let deleted = Deleted {
            uid: user.uid,
            name: user.name.clone(),
        };
        txn.delete_user(deleted.uid)?;
        Ok(deleted)
    }
}

impl WriteCapability for SetPassword {
    type Input = PasswordInput;
    type Output = User;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "user.password.set",
        summary: "Set simulated password metadata",
        description: "Records that the simulated password was set and when it changed.",
        risk: Risk::Admin,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Preview a password metadata change",
            args: r#"{"name":"alice","dry_run":true}"#,
            note: "Supply the password through the CLI's secret input.",
        }],
        positional: NAME_POSITIONAL,
        tags: USER_TAGS,
    };

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &PasswordInput) -> Result<Plan, NasError> {
        let user = find_user(view, &input.name)?;
        let fingerprint = fingerprint(
            Self::SPEC.id,
            &json!({"uid": user.uid, "password_set": user.password_set, "password_changed_at": user.password_changed_at}),
            &Value::Null,
        )?;
        Ok(make_plan(
            step(
                "set_password_metadata",
                "user",
                user.name.as_str(),
                format!("Mark the simulated password as set for {}.", user.name),
            ),
            [],
            DataLoss::None,
            false,
            fingerprint,
        ))
    }

    fn apply(
        &self,
        cx: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: PasswordInput,
    ) -> Result<User, NasError> {
        let uid = find_user(txn, &input.name)?.uid;
        txn.set_user_password_metadata(uid, cx.clock.now_unix_ms() / 1000)
    }
}

impl ReadCapability for ListGroups {
    type Input = NoInput;
    type Output = GroupList;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "group.list",
        summary: "List groups",
        description: "Lists group metadata and membership in UID order.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::StateVersion],
        examples: &[Example {
            title: "List groups",
            args: "{}",
            note: "",
        }],
        positional: &[],
        tags: GROUP_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<GroupList, NasError> {
        let mut groups: Vec<_> = view.groups()?.iter().map(ordered_group).collect();
        groups.sort_unstable_by_key(|group| group.uid);
        Ok(GroupList { groups })
    }
}

impl ReadCapability for GetGroup {
    type Input = Named;
    type Output = Group;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "group.get",
        summary: "Show a group",
        description: "Looks up a group by name and returns its metadata and members.",
        risk: Risk::Read,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Show the seeded users group",
            args: r#"{"name":"users"}"#,
            note: "Requires the home-4bay seed.",
        }],
        positional: NAME_POSITIONAL,
        tags: GROUP_TAGS,
    };

    fn read(&self, _: &Ctx<'_>, view: &dyn View, input: Named) -> Result<Group, NasError> {
        Ok(ordered_group(find_group(view, &input.name)?))
    }
}

impl WriteCapability for CreateGroup {
    type Input = CreateAccount;
    type Output = Group;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "group.create",
        summary: "Create a group",
        description: "Creates an empty group with no share permissions.",
        risk: Risk::Write,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[ErrorCode::AlreadyExists, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Create a group",
            args: r#"{"name":"editors"}"#,
            note: "",
        }],
        positional: NAME_POSITIONAL,
        tags: GROUP_TAGS,
    };

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &CreateAccount) -> Result<Plan, NasError> {
        if view
            .groups()?
            .iter()
            .any(|group| same_name(&group.name, &input.name))
        {
            return Err(already_exists("Group", &input.name));
        }
        create_plan(Self::SPEC.id, "group", input)
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: CreateAccount,
    ) -> Result<Group, NasError> {
        txn.create_group(input.name, input.description)
    }
}

impl WriteCapability for DeleteGroup {
    type Input = Named;
    type Output = Deleted;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: "group.delete",
        summary: "Delete a group",
        description: "Removes the group and its share permissions. Removing a deny entry can grant access.",
        risk: Risk::Admin,
        idempotent: false,
        stability: Stability::Beta,
        errors: &[
            ErrorCode::NotFound,
            ErrorCode::Precondition,
            ErrorCode::StateVersion,
        ],
        examples: &[Example {
            title: "Preview deletion of a group",
            args: r#"{"name":"editors","dry_run":true}"#,
            note: "Requires an existing non-built-in group.",
        }],
        positional: NAME_POSITIONAL,
        tags: GROUP_TAGS,
    };

    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &Named) -> Result<Plan, NasError> {
        let group = find_group(view, &input.name)?;
        if view.principal_is_builtin(Principal::Group(group.uid)) {
            return Err(NasError::precondition(format!(
                "The built-in group {} cannot be deleted.",
                group.name,
            )));
        }
        let permissions = principal_permissions(view, Principal::Group(group.uid))?;
        let members = ordered_members(group);
        let names: BTreeMap<_, _> = view
            .users()?
            .iter()
            .map(|user| (user.uid, &user.name))
            .collect();
        let memberships = members
            .iter()
            .map(|uid| {
                let name = names.get(uid).ok_or_else(|| {
                    NasError::state_corrupt("A group member refers to a missing user.")
                })?;
                Ok(remove_membership(&group.name, name))
            })
            .collect::<Result<Vec<_>, NasError>>()?;
        let removals = memberships.into_iter().chain(
            permissions
                .iter()
                .map(|permission| remove_permission(permission, "group", &group.name)),
        );
        let fingerprint = fingerprint(
            Self::SPEC.id,
            &json!({"uid": group.uid, "name": group.name, "description": group.description}),
            &json!({"members": members, "permissions": permissions}),
        )?;
        Ok(make_plan(
            step(
                "delete",
                "group",
                group.name.as_str(),
                format!(
                    "Delete group {} and its memberships and permissions. Removing a deny entry can grant access to former members.",
                    group.name,
                ),
            ),
            removals,
            DataLoss::Certain,
            false,
            fingerprint,
        ))
    }

    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, input: Named) -> Result<Deleted, NasError> {
        let group = find_group(txn, &input.name)?;
        let deleted = Deleted {
            uid: group.uid,
            name: group.name.clone(),
        };
        txn.delete_group(deleted.uid)?;
        Ok(deleted)
    }
}

impl<const ADD: bool> WriteCapability for ChangeMembership<ADD> {
    type Input = MembershipInput;
    type Output = Membership;

    const SPEC: CapabilitySpec = CapabilitySpec {
        id: if ADD {
            "group.member.add"
        } else {
            "group.member.remove"
        },
        summary: if ADD {
            "Add a group member"
        } else {
            "Remove a group member"
        },
        description: if ADD {
            "Ensures the user is a member of the group. This can change the user's access."
        } else {
            "Ensures the user is absent from the group. Leaving a group with a deny entry can grant access."
        },
        risk: Risk::Admin,
        idempotent: true,
        stability: Stability::Beta,
        errors: &[ErrorCode::NotFound, ErrorCode::StateVersion],
        examples: &[Example {
            title: "Preview a group membership change",
            args: r#"{"group":"editors","user":"alice","dry_run":true}"#,
            note: "Requires an existing user and group.",
        }],
        positional: &["group", "user"],
        tags: GROUP_TAGS,
    };

    fn plan(
        &self,
        _: &Ctx<'_>,
        view: &dyn View,
        input: &MembershipInput,
    ) -> Result<Plan, NasError> {
        let group = find_group(view, &input.group)?;
        let user = find_user(view, &input.user)?;
        let permissions = principal_permissions(view, Principal::Group(group.uid))?;
        // Bind the named user's UID even when they are not yet a member.
        let fingerprint = fingerprint(
            Self::SPEC.id,
            &json!({"group_uid": group.uid, "user_uid": user.uid, "members": ordered_members(group)}),
            &json!({"permissions": permissions}),
        )?;
        if group.members.contains(&user.uid) == ADD {
            return Ok(Plan {
                steps: Vec::new(),
                affected: Vec::new(),
                data_loss: DataLoss::None,
                reversible: true,
                fingerprint,
            });
        }
        let membership_id = format!("{}/{}", group.name, user.name);
        let (action, description) = if ADD {
            (
                "add_member",
                format!(
                    "Add {} to {}. This can change their access.",
                    user.name, group.name
                ),
            )
        } else {
            (
                "remove_member",
                format!(
                    "Remove {} from {}. Leaving a group with a deny entry can grant access.",
                    user.name, group.name
                ),
            )
        };
        Ok(make_plan(
            step(action, "membership", &membership_id, description),
            [],
            DataLoss::None,
            true,
            fingerprint,
        ))
    }

    fn apply(
        &self,
        _: &Ctx<'_>,
        txn: &mut dyn Txn,
        input: MembershipInput,
    ) -> Result<Membership, NasError> {
        let group_uid = find_group(txn, &input.group)?.uid;
        let user_uid = find_user(txn, &input.user)?.uid;
        txn.set_group_member(group_uid, user_uid, ADD)?;
        Ok(Membership {
            group_uid,
            user_uid,
            present: ADD,
        })
    }
}

fn same_name(first: &Name, second: &Name) -> bool {
    names_equal(first.as_str(), second.as_str())
}

fn find_user<'a>(view: &'a dyn View, name: &Name) -> Result<&'a User, NasError> {
    view.users()?
        .iter()
        .find(|user| same_name(&user.name, name))
        .ok_or_else(|| NasError::not_found(format!("User {name} does not exist.")))
}

fn find_group<'a>(view: &'a dyn View, name: &Name) -> Result<&'a Group, NasError> {
    view.groups()?
        .iter()
        .find(|group| same_name(&group.name, name))
        .ok_or_else(|| NasError::not_found(format!("Group {name} does not exist.")))
}

fn already_exists(kind: &str, name: &Name) -> NasError {
    NasError::already_exists(format!("{kind} {name} already exists."))
}

fn ordered_members(group: &Group) -> Vec<Uid> {
    let mut members = group.members.clone();
    members.sort_unstable();
    members
}

fn ordered_group(group: &Group) -> Group {
    let mut group = group.clone();
    group.members.sort_unstable();
    group
}

#[derive(Serialize)]
struct Permission<'a> {
    share_uid: Uid,
    #[serde(skip)]
    share_name: &'a Name,
    access: AclAccess,
}

fn principal_permissions(
    view: &dyn View,
    principal: Principal,
) -> Result<Vec<Permission<'_>>, NasError> {
    let mut permissions = Vec::new();
    for share in view.shares_v2()? {
        if let Some(entry) = view
            .share_acl(share.uid)?
            .iter()
            .find(|entry| entry.principal == principal)
        {
            permissions.push(Permission {
                share_uid: share.uid,
                share_name: &share.name,
                access: entry.access,
            });
        }
    }
    permissions.sort_unstable_by_key(|permission| permission.share_uid);
    Ok(permissions)
}

fn remove_membership(group: &Name, user: &Name) -> PlanStep {
    step(
        "remove",
        "membership",
        &format!("{group}/{user}"),
        format!("Remove {user} from {group}."),
    )
}

fn remove_permission(
    permission: &Permission<'_>,
    principal_kind: &str,
    principal: &Name,
) -> PlanStep {
    let share = permission.share_name;
    let mut description =
        format!("Remove the permission for {principal_kind} {principal} on {share}.");
    if principal_kind == "group" && permission.access == AclAccess::Deny {
        description.push_str(" Removing this deny entry can grant access.");
    }
    step(
        "remove",
        "permission",
        &format!("{share}/{principal_kind}/{principal}"),
        description,
    )
}

fn step(action: &str, kind: &str, id: &str, description: String) -> PlanStep {
    PlanStep {
        action: action.into(),
        target: ResourceRef::new(kind, id),
        description,
    }
}

fn make_plan(
    primary: PlanStep,
    removals: impl IntoIterator<Item = PlanStep>,
    data_loss: DataLoss,
    reversible: bool,
    fingerprint: String,
) -> Plan {
    let steps: Vec<_> = std::iter::once(primary).chain(removals).collect();
    let affected = steps.iter().map(|step| step.target.clone()).collect();
    Plan {
        steps,
        affected,
        data_loss,
        reversible,
        fingerprint,
    }
}

fn create_plan(cap: &str, kind: &str, input: &CreateAccount) -> Result<Plan, NasError> {
    let fingerprint = fingerprint(
        cap,
        &json!({"name": input.name, "description": input.description}),
        &Value::Null,
    )?;
    Ok(make_plan(
        step(
            "create",
            kind,
            input.name.as_str(),
            format!("Create {kind} {}.", input.name),
        ),
        [],
        DataLoss::None,
        true,
        fingerprint,
    ))
}

fn fingerprint(cap: &str, target: &Value, dependents: &Value) -> Result<String, NasError> {
    canon::fingerprint(cap, target, dependents)
        .map_err(|error| NasError::internal(format!("Cannot fingerprint account state: {error}")))
}
