use std::error::Error;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};

const MAX_NAME_LEN: usize = 32;
const NAME_PATTERN: &str = "^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$";
const RESERVED_DEVICE_NAME_PATTERN: &str =
    "^([Cc][Oo][Nn]|[Pp][Rr][Nn]|[Aa][Uu][Xx]|[Nn][Uu][Ll]|([Cc][Oo][Mm]|[Ll][Pp][Tt])[1-9])$";

/// Revision of a committed backend state. An initialized state starts at zero.
pub type Revision = u64;

/// A share name that follows the portable name rules.
///
/// Equality compares the stored spelling. Use [`Self::comparison_key`] for
/// case-insensitive uniqueness. Windows device names are rejected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(inline, extend("not" = {"pattern": RESERVED_DEVICE_NAME_PATTERN}))]
pub struct ShareName(#[schemars(regex(pattern = NAME_PATTERN))] String);

impl ShareName {
    pub fn new(name: impl Into<String>) -> Result<Self, NameError> {
        let name = name.into();
        validate_name(&name)?;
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

impl fmt::Display for ShareName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ShareName {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::new(name).map_err(de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NameError {
    InvalidFormat,
    ReservedDeviceName,
}

impl fmt::Display for NameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidFormat => formatter.write_str(
                "Name must be 1 to 32 ASCII letters, digits, hyphens, or underscores and start with a letter or digit.",
            ),
            Self::ReservedDeviceName => formatter.write_str("Name is a reserved Windows device name."),
        }
    }
}

impl Error for NameError {}

/// Validates the shared naming rules for profiles and shares.
pub fn validate_name(name: &str) -> Result<(), NameError> {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return Err(NameError::InvalidFormat);
    };
    if bytes.len() > MAX_NAME_LEN
        || !first.is_ascii_alphanumeric()
        || !rest
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
    {
        return Err(NameError::InvalidFormat);
    }

    if is_reserved_device_name(bytes) {
        return Err(NameError::ReservedDeviceName);
    }
    Ok(())
}

/// Returns the validated ASCII lowercase key of a profile or share name.
pub fn name_key(name: &str) -> Result<String, NameError> {
    validate_name(name)?;
    Ok(name.to_ascii_lowercase())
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

/// Metadata for a share on a logical volume.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Share {
    pub name: ShareName,
    pub volume: String,
    pub description: Option<String>,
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

    fn assert_invalid_format(name: &str) {
        assert_eq!(
            validate_name(name),
            Err(NameError::InvalidFormat),
            "{name:?}"
        );
        assert_eq!(
            ShareName::new(name),
            Err(NameError::InvalidFormat),
            "{name:?}"
        );
    }

    #[test]
    fn accepts_ascii_names_within_length_limits() {
        let maximum_length_name = "a".repeat(32);
        for name in ["A", "a-9_B", "com0", "LPT10", "Prn_1", &maximum_length_name] {
            assert_eq!(ShareName::new(name).unwrap().as_str(), name);
        }
    }

    #[test]
    fn rejects_names_outside_the_ascii_format() {
        for name in ["", "-A", "_A", "é", "Aé", "a b", "a.b", "a\n"] {
            assert_invalid_format(name);
        }
        assert_invalid_format(&"a".repeat(33));
    }

    #[test]
    fn rejects_traversal() {
        assert_invalid_format("..");
        assert_invalid_format("../Share");
    }

    #[test]
    fn rejects_absolute_paths() {
        assert_invalid_format("/Share");
        assert_invalid_format(r"\Share");
    }

    #[test]
    fn rejects_drive_qualified_paths() {
        assert_invalid_format("C:Share");
        assert_invalid_format(r"C:\Share");
    }

    #[test]
    fn rejects_unc_paths() {
        assert_invalid_format(r"\\server\Share");
    }

    #[test]
    fn rejects_path_separators() {
        assert_invalid_format("first/second");
        assert_invalid_format(r"first\second");
    }

    #[test]
    fn rejects_reserved_devices_case_insensitively() {
        fn assert_reserved(name: &str) {
            assert_eq!(
                ShareName::new(name),
                Err(NameError::ReservedDeviceName),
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
        assert_eq!(name_key(r"A\B"), Err(NameError::InvalidFormat));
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
