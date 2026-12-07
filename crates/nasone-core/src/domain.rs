use std::error::Error;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};

mod job;
mod storage;

pub use job::{
    Job, JobApproval, JobObservation, JobPhase, JobRepair, job_due_at, job_eta_secs, job_is_due,
};
pub use storage::{
    Disk, DiskHealth, DiskStatus, MAX_STORAGE_BYTES, Pool, PoolStatus, Raid, RaidError,
    SmartAttributes, SmartTest, SmartTestKind, SmartTestResult, Volume, VolumeFs, VolumeStatus,
};

/// Maximum byte length for profile and resource names.
pub const NAME_MAX_LEN: usize = 32;
const NAME_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$";
const RESERVED_DEVICE_NAME_PATTERN: &str =
    "^([Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|([Cc][Oo][Mm]|[Ll][Pp][Tt])[1-9])$";

/// Revision of a committed backend state. An initialized state starts at zero.
pub type Revision = u64;

/// Identity allocated by the backend and never reused within a profile.
pub type Uid = u64;

/// A resource or profile name that follows the portable name rules.
///
/// Equality compares the stored spelling. Use [`Self::comparison_key`] for
/// case-insensitive uniqueness. Windows device names are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(inline, extend("not" = {"pattern": RESERVED_DEVICE_NAME_PATTERN}))]
pub struct Name(#[schemars(regex(pattern = NAME_PATTERN))] String);

/// The name type used by first-batch share consumers.
pub type ShareName = Name;

impl Name {
    pub fn new(name: impl Into<String>) -> Result<Self, NameRejection> {
        let name = name.into();
        check_name(&name)?;
        Ok(Self(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn comparison_key(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

impl fmt::Display for Name {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for Name {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::new(name).map_err(de::Error::custom)
    }
}

/// The first failed name check, with a stable reason for validation errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameRejection {
    Empty,
    Traversal,
    Unc,
    DriveLetter,
    Absolute,
    Separator,
    TooLong,
    InvalidStart,
    InvalidChar,
    DeviceName,
}

/// Compatibility name for the domain validation error.
pub type NameError = NameRejection;

impl NameRejection {
    /// The stable value of `details.reason` in a policy validation error.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Traversal => "traversal",
            Self::Unc => "unc_path",
            Self::DriveLetter => "drive_letter",
            Self::Absolute => "absolute_path",
            Self::Separator => "separator",
            Self::TooLong => "too_long",
            Self::InvalidStart => "invalid_start",
            Self::InvalidChar => "invalid_char",
            Self::DeviceName => "reserved_device_name",
        }
    }
}

impl fmt::Display for NameRejection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DeviceName => formatter.write_str("Name is a reserved Windows device name."),
            _ => formatter.write_str(
                "Name must be 1 to 32 ASCII letters, digits, hyphens, or underscores and start with a letter or digit.",
            ),
        }
    }
}

impl Error for NameRejection {}

/// Validates a portable resource or profile name in policy error precedence order.
pub fn check_name(name: &str) -> Result<(), NameRejection> {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return Err(NameRejection::Empty);
    };
    let within_length = bytes.len() <= NAME_MAX_LEN;
    let valid_start = first.is_ascii_alphanumeric();
    if within_length
        && valid_start
        && rest
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return if is_reserved_device_name(bytes) {
            Err(NameRejection::DeviceName)
        } else {
            Ok(())
        };
    }

    // Only invalid formats need the more specific policy diagnostics.
    if name.contains("..") {
        return Err(NameRejection::Traversal);
    }
    if name.starts_with("\\\\") || name.starts_with("//") {
        return Err(NameRejection::Unc);
    }
    if first.is_ascii_alphabetic() && rest.first() == Some(&b':') {
        return Err(NameRejection::DriveLetter);
    }
    if matches!(first, b'/' | b'\\') {
        return Err(NameRejection::Absolute);
    }
    if name.contains(['/', '\\']) {
        return Err(NameRejection::Separator);
    }
    if !within_length {
        return Err(NameRejection::TooLong);
    }
    if !valid_start {
        return Err(NameRejection::InvalidStart);
    }
    Err(NameRejection::InvalidChar)
}

/// The first-batch entry point for portable name validation.
pub use check_name as validate_name;

/// Returns the validated ASCII lowercase key of a profile or resource name.
pub fn name_key(name: &str) -> Result<String, NameRejection> {
    check_name(name)?;
    Ok(name.to_ascii_lowercase())
}

/// Compares names for ASCII case-insensitive uniqueness.
pub fn names_equal(first: &str, second: &str) -> bool {
    first.eq_ignore_ascii_case(second)
}

fn is_reserved_device_name(name: &[u8]) -> bool {
    match name {
        [_, _, _] => [b"CON", b"PRN", b"AUX", b"NUL"]
            .iter()
            .any(|reserved| name.eq_ignore_ascii_case(*reserved)),
        [prefix @ .., b'1'..=b'9'] if prefix.len() == 3 => {
            prefix.eq_ignore_ascii_case(b"COM") || prefix.eq_ignore_ascii_case(b"LPT")
        }
        _ => false,
    }
}

/// First-batch share metadata and the input for creating a share.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Share {
    #[schemars(description = concat!(
        "A share name that follows the portable name rules.\n\n",
        "Equality compares the stored spelling. Use [`Self::comparison_key`] for\n",
        "case-insensitive uniqueness. Windows device names are rejected."
    ))]
    pub name: ShareName,
    pub volume: String,
    pub description: Option<String>,
}

/// The share creation input carries only caller-controlled fields.
pub type ShareInput = Share;

/// Share metadata returned by a v2 profile.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ShareV2 {
    pub uid: Uid,
    pub name: Name,
    pub volume: String,
    pub description: Option<String>,
}

/// User metadata. A simulated password change records time and status only.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct User {
    pub uid: Uid,
    pub name: Name,
    pub description: Option<String>,
    pub password_set: bool,
    /// Unix seconds of the last successful password change.
    pub password_changed_at: Option<u64>,
}

/// Group metadata and the identities of its members.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub uid: Uid,
    pub name: Name,
    pub description: Option<String>,
    pub members: Vec<Uid>,
}

/// A share permission refers to a user or group by UID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Deserialize, Serialize, JsonSchema)]
#[serde(
    tag = "kind",
    content = "uid",
    rename_all = "lowercase",
    deny_unknown_fields
)]
pub enum Principal {
    User(Uid),
    Group(Uid),
}

/// Access that can be saved in a share ACL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AclAccess {
    Rw,
    Ro,
    Deny,
}

/// Access in a share permission update. `None` removes the ACL entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum PermissionAccess {
    Rw,
    Ro,
    Deny,
    None,
}

impl PermissionAccess {
    #[must_use]
    pub const fn stored_access(self) -> Option<AclAccess> {
        match self {
            Self::Rw => Some(AclAccess::Rw),
            Self::Ro => Some(AclAccess::Ro),
            Self::Deny => Some(AclAccess::Deny),
            Self::None => None,
        }
    }
}

/// One principal's explicit access on a share.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AclEntry {
    pub principal: Principal,
    pub access: AclAccess,
}

/// Result of a read-only state probe.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StateProbe {
    Missing,
    Healthy { revision: Revision },
    Corrupt { reason: String },
    NewerVersion { found: u32, supported: u32 },
    Unsupported { reason: String },
}

/// Data returned by `system.info`, including when state cannot be loaded.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
pub struct SystemInfo {
    pub version: String,
    pub platform: String,
    pub backend: String,
    pub simulated: bool,
    pub state: StateProbe,
}

#[cfg(test)]
mod tests {
    use schemars::schema_for;
    use serde_json::{json, to_value};

    use super::*;

    #[test]
    fn accepts_ascii_names_within_length_limits() {
        let maximum_length_name = "a".repeat(32);
        for name in ["A", "a-9_B", "com0", "LPT10", "Prn_1", &maximum_length_name] {
            assert_eq!(ShareName::new(name).unwrap().as_str(), name);
        }
    }

    #[test]
    fn rejects_names_with_the_original_policy_reasons_in_precedence_order() {
        use NameRejection::*;

        let too_long = "a".repeat(33);
        let long_invalid_start = format!("-{too_long}");
        let long_separator = format!("{too_long}/x");
        for (name, reason, detail) in [
            ("", Empty, "empty"),
            ("..", Traversal, "traversal"),
            ("../Share", Traversal, "traversal"),
            ("//server/../Share", Traversal, "traversal"),
            (r"\\server\Share", Unc, "unc_path"),
            ("//server/Share", Unc, "unc_path"),
            ("C:Share", DriveLetter, "drive_letter"),
            (r"C:\Share", DriveLetter, "drive_letter"),
            ("/Share", Absolute, "absolute_path"),
            (r"\Share", Absolute, "absolute_path"),
            ("first/second", Separator, "separator"),
            (r"first\second", Separator, "separator"),
            (&long_separator, Separator, "separator"),
            (&too_long, TooLong, "too_long"),
            (&long_invalid_start, TooLong, "too_long"),
            ("-A", InvalidStart, "invalid_start"),
            ("_A", InvalidStart, "invalid_start"),
            ("-!", InvalidStart, "invalid_start"),
            ("é", InvalidStart, "invalid_start"),
            ("Aé", InvalidChar, "invalid_char"),
            ("a b", InvalidChar, "invalid_char"),
            ("a.b", InvalidChar, "invalid_char"),
            ("a\n", InvalidChar, "invalid_char"),
            ("Nul", DeviceName, "reserved_device_name"),
        ] {
            assert_eq!(check_name(name), Err(reason), "{name:?}");
            assert_eq!(Name::new(name), Err(reason), "{name:?}");
            assert_eq!(name_key(name), Err(reason), "{name:?}");
            assert_eq!(reason.as_str(), detail, "{name:?}");
        }
    }

    #[test]
    fn rejects_reserved_devices_case_insensitively() {
        fn assert_reserved(name: &str) {
            assert_eq!(
                ShareName::new(name),
                Err(NameRejection::DeviceName),
                "{name:?}"
            );
            assert!(
                serde_json::from_value::<ShareName>(json!(name)).is_err(),
                "{name:?}"
            );
        }

        for name in ["cOn", "PrN", "aUX", "nuL"] {
            assert_reserved(name);
        }
        for prefix in ["CoM", "lPt"] {
            for number in 1..=9 {
                let name = format!("{prefix}{number}");
                assert_reserved(&name);
            }
        }
    }

    #[test]
    fn comparison_keys_fold_ascii_case_and_keep_display_spelling() {
        let first = ShareName::new("Team-Files_2").unwrap();
        let second = ShareName::new("TEAM-FILES_2").unwrap();
        assert_eq!(first.comparison_key(), second.comparison_key());
        assert_eq!(first.comparison_key(), name_key("TeAm-Files_2").unwrap());
        assert_eq!(first.comparison_key(), "team-files_2");
        assert_eq!(first.to_string(), "Team-Files_2");
        assert_eq!(second.as_str(), "TEAM-FILES_2");
        assert!(names_equal(first.as_str(), second.as_str()));
        assert_eq!(name_key(r"A\B"), Err(NameRejection::Separator));
    }

    #[test]
    fn share_wire_data_preserves_spelling_and_checks_names() {
        let share: Share =
            serde_json::from_value(json!({"name": "Team-Files", "volume": "volume1"})).unwrap();
        assert_eq!(
            to_value(share).unwrap(),
            json!({"name": "Team-Files", "volume": "volume1", "description": null})
        );

        for name in ["NUL", "team/files"] {
            let value = json!({"name": name, "volume": "volume1"});
            assert!(serde_json::from_value::<Share>(value).is_err(), "{name:?}");
        }
    }

    #[test]
    fn share_schema_uses_a_flat_string_and_excludes_device_names() {
        let schema = to_value(schema_for!(Share)).unwrap();
        let name = &schema["properties"]["name"];
        assert_eq!(name["type"], "string");
        assert_eq!(name["pattern"], NAME_PATTERN);
        assert_eq!(
            name["not"],
            json!({"pattern": RESERVED_DEVICE_NAME_PATTERN})
        );
        assert_eq!(schema["additionalProperties"], false);
    }

    #[test]
    fn share_creation_and_v2_output_have_distinct_uid_contracts() {
        let mut wire = json!({"name": "Team-Files", "volume": "volume1", "description": null});
        let input: ShareInput = serde_json::from_value(wire.clone()).unwrap();
        assert!(serde_json::from_value::<ShareV2>(wire.clone()).is_err());

        wire["uid"] = json!(u64::MAX);
        let output: ShareV2 = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(output.uid, u64::MAX);
        assert_eq!(output.name, input.name);
        assert_eq!(to_value(output).unwrap(), wire);
        assert!(serde_json::from_value::<ShareInput>(wire).is_err());

        let output_schema = to_value(schema_for!(ShareV2)).unwrap();
        assert_eq!(output_schema["properties"]["uid"]["type"], "integer");
        assert!(
            output_schema["required"]
                .as_array()
                .unwrap()
                .contains(&json!("uid"))
        );
        assert!(to_value(schema_for!(ShareInput)).unwrap()["properties"]["uid"].is_null());
    }

    #[test]
    fn users_groups_and_acl_entries_keep_uid_references_and_validate_names() {
        let user_wire = json!({"uid": 9, "name": "Admin", "description": null,
            "password_set": true, "password_changed_at": 1785000000_u64});
        let group_wire = json!({"uid": 10, "name": "Staff", "description": null, "members": [9]});
        let user: User = serde_json::from_value(user_wire.clone()).unwrap();
        let group: Group = serde_json::from_value(group_wire.clone()).unwrap();
        assert_eq!(group.members, [user.uid]);
        assert_eq!(to_value(&user).unwrap(), user_wire);
        assert_eq!(to_value(&group).unwrap(), group_wire);

        let mut invalid_user = user_wire;
        invalid_user["name"] = json!("COM1");
        assert!(serde_json::from_value::<User>(invalid_user).is_err());
        let mut invalid_group = group_wire;
        invalid_group["members"] = json!(["Admin"]);
        assert!(serde_json::from_value::<Group>(invalid_group).is_err());

        for (principal, wire) in [
            (Principal::User(user.uid), json!({"kind": "user", "uid": 9})),
            (
                Principal::Group(group.uid),
                json!({"kind": "group", "uid": 10}),
            ),
        ] {
            let entry = AclEntry {
                principal,
                access: AclAccess::Deny,
            };
            let wire = json!({"principal": wire, "access": "deny"});
            assert_eq!(to_value(&entry).unwrap(), wire);
            assert_eq!(serde_json::from_value::<AclEntry>(wire).unwrap(), entry);
        }

        assert!(serde_json::from_value::<AclAccess>(json!("none")).is_err());
        let remove = serde_json::from_value::<PermissionAccess>(json!("none")).unwrap();
        assert_eq!(remove.stored_access(), None);
        assert_eq!(PermissionAccess::Ro.stored_access(), Some(AclAccess::Ro));
    }

    #[test]
    fn probe_wire_status_distinguishes_each_state() {
        for (probe, wire) in [
            (StateProbe::Missing, json!({"status": "missing"})),
            (
                StateProbe::Healthy { revision: 3 },
                json!({"status": "healthy", "revision": 3}),
            ),
            (
                StateProbe::Corrupt {
                    reason: "invalid state".into(),
                },
                json!({"status": "corrupt", "reason": "invalid state"}),
            ),
            (
                StateProbe::NewerVersion {
                    found: 2,
                    supported: 1,
                },
                json!({"status": "newer_version", "found": 2, "supported": 1}),
            ),
            (
                StateProbe::Unsupported {
                    reason: "unavailable".into(),
                },
                json!({"status": "unsupported", "reason": "unavailable"}),
            ),
        ] {
            assert_eq!(to_value(&probe).unwrap(), wire);
            assert_eq!(serde_json::from_value::<StateProbe>(wire).unwrap(), probe);
        }
    }

    #[test]
    fn system_info_wire_data_includes_simulation_and_probe_status() {
        let info = SystemInfo {
            version: "0.1.0".into(),
            platform: "windows".into(),
            backend: "mock".into(),
            simulated: true,
            state: StateProbe::Missing,
        };
        assert_eq!(
            to_value(info).unwrap(),
            json!({
                "version": "0.1.0",
                "platform": "windows",
                "backend": "mock",
                "simulated": true,
                "state": {"status": "missing"}
            })
        );
    }
}
