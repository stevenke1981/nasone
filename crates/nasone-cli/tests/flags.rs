//! L-01: registry → clap tree and field-flag mapping.

mod support;

use nasone_cli::input::{from_args, read_input, used_field_args};
use nasone_cli::json::{Json, parse};
use nasone_cli::tree::{build_command, capability_command};
use nasone_core::error::ErrorCode;
use nasone_core::registry::{
    CapabilityDescriptor, CapabilityKind, CapabilitySpec, Example, RegisteredCapability, Registry,
    Risk, Stability,
};

const RICH_SCHEMA: &str = r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "name": {"type": "string", "description": "Target name"},
    "volume_name": {"type": "string"},
    "force": {"type": ["boolean", "null"]},
    "tags": {"type": "array", "items": {"type": "string"}},
    "mode": {"enum": ["fast", "safe"]},
    "count": {"type": "integer"},
    "ratio": {"type": "number"}
  },
  "required": ["name"]
}"#;

const RICH_EXAMPLES: &[Example] = &[Example {
    title: "minimal",
    args: r#"{"name":"x"}"#,
    note: "",
}];

fn accept(_: &Json) -> Result<(), String> {
    Ok(())
}

/// A descriptor-only capability with every field kind (checked, not
/// registered: descriptor-only entries are not listed by the registry).
fn rich() -> RegisteredCapability {
    let d = CapabilityDescriptor {
        spec: CapabilitySpec {
            id: "rich.thing_do",
            summary: "rich",
            description: "rich test capability",
            risk: Risk::Read,
            idempotent: true,
            stability: Stability::Experimental,
            errors: &[],
            examples: RICH_EXAMPLES,
            positional: &["name"],
            tags: &[],
        },
        kind: CapabilityKind::Read,
        input_schema: parse(RICH_SCHEMA).expect("schema"),
        output_schema: parse(r#"{"type":"object"}"#).expect("schema"),
        validator: accept,
    };
    Registry::new()
        .check(&d)
        .expect("rich passes registration checks")
}

fn parse_rich(args: &[&str]) -> Result<Json, String> {
    let cap = rich();
    let mut argv = vec!["thing-do"];
    argv.extend_from_slice(args);
    let m = capability_command("thing-do", &cap)
        .try_get_matches_from(argv)
        .map_err(|e| format!("clap:{:?}", e.kind()))?;
    from_args(&cap, &m).map_err(|e| {
        format!(
            "{}:{}",
            e.code,
            e.details["reason"].as_str().unwrap_or_default()
        )
    })
}

#[test]
fn all_field_kinds_map_to_flags() {
    let got = parse_rich(&[
        "n1",
        "--volume-name",
        "v",
        "--force",
        "--tags",
        "a",
        "--tags",
        "b",
        "--mode",
        "fast",
        "--count",
        "-3",
        "--ratio",
        "1.5",
    ])
    .expect("parses");
    assert_eq!(
        got,
        parse(
            r#"{"name":"n1","volume_name":"v","force":true,"tags":["a","b"],"mode":"fast","count":-3,"ratio":1.5}"#
        )
        .unwrap()
    );
}

#[test]
fn booleans_are_tri_state() {
    assert_eq!(parse_rich(&["--no-force"]).unwrap()["force"], false);
    assert_eq!(parse_rich(&["--force"]).unwrap()["force"], true);
    let none = parse_rich(&[]).unwrap();
    assert_eq!(none, parse("{}").unwrap(), "unset fields are absent");
    assert_eq!(
        parse_rich(&["--force", "--no-force"]).unwrap_err(),
        "E_VALIDATION:repeated_flag"
    );
    assert_eq!(
        parse_rich(&["--force", "--force"]).unwrap_err(),
        "E_VALIDATION:repeated_flag"
    );
}

#[test]
fn positional_and_flag_forms_are_equivalent_but_exclusive() {
    assert_eq!(parse_rich(&["n1"]).unwrap()["name"], "n1");
    assert_eq!(parse_rich(&["--name", "n1"]).unwrap()["name"], "n1");
    assert_eq!(
        parse_rich(&["n1", "--name", "n2"]).unwrap_err(),
        "E_VALIDATION:repeated_flag"
    );
    assert_eq!(
        parse_rich(&["--count", "1", "--count", "2"]).unwrap_err(),
        "E_VALIDATION:repeated_flag"
    );
}

#[test]
fn enums_list_possible_values_and_reject_others() {
    assert_eq!(
        parse_rich(&["--mode", "bad"]).unwrap_err(),
        "clap:InvalidValue"
    );
    let help = capability_command("thing-do", &rich())
        .render_long_help()
        .to_string();
    for needle in [
        "--volume-name",
        "--force",
        "--no-force",
        "--tags",
        "repeatable",
        "fast",
        "safe",
        "Target name",
    ] {
        assert!(help.contains(needle), "help lacks {needle}:\n{help}");
    }
}

#[test]
fn ill_typed_numbers_stay_strings_for_core_validation() {
    assert_eq!(parse_rich(&["--count", "abc"]).unwrap()["count"], "abc");
    assert_eq!(parse_rich(&["--count", "1.5"]).unwrap()["count"], 1.5);
}

#[test]
fn used_field_args_reports_spellings() {
    let cap = rich();
    let m = capability_command("thing-do", &cap)
        .try_get_matches_from(["thing-do", "n", "--no-force", "--volume-name", "v"])
        .unwrap();
    assert_eq!(
        used_field_args(&cap, &m),
        vec!["--no-force", "<name>", "--volume-name"]
    );
}

#[test]
fn read_input_sources() {
    let mut empty: &[u8] = b"";
    assert_eq!(
        read_input(r#"{"a":1}"#, &mut empty).unwrap(),
        parse(r#"{"a":1}"#).unwrap()
    );
    let mut stdin: &[u8] = br#"{"b":true}"#;
    assert_eq!(read_input("-", &mut stdin).unwrap()["b"], true);
    let e = read_input("{nope", &mut empty).unwrap_err();
    assert_eq!(e.code, ErrorCode::Validation);
    assert_eq!(e.details["reason"], "invalid_json");
    let e = read_input("@does/not/exist.json", &mut empty).unwrap_err();
    assert_eq!(e.code, ErrorCode::Validation);
    assert_eq!(e.details["reason"], "unreadable");
}

#[test]
fn tree_from_registry() {
    let cmd = build_command(&support::test_registry());
    let mut top: Vec<&str> = cmd.get_subcommands().map(|c| c.get_name()).collect();
    top.sort_unstable();
    assert_eq!(
        top,
        [
            "approve", "audit", "doctor", "help", "init", "job", "key", "migrate", "share",
            "system", "version"
        ]
    );
    let share = cmd.find_subcommand("share").expect("share");
    let mut leaves: Vec<&str> = share.get_subcommands().map(|c| c.get_name()).collect();
    leaves.sort_unstable();
    assert_eq!(leaves, ["create", "list"]);
    let create = share.find_subcommand("create").expect("create");
    let longs: Vec<&str> = create
        .get_arguments()
        .filter_map(|a| a.get_long())
        .collect();
    assert!(longs.contains(&"name") && longs.contains(&"volume") && longs.contains(&"description"));
    assert!(create.get_positionals().any(|a| a.get_id() == "pos:name"));
    assert!(
        cmd.find_subcommand("system")
            .and_then(|s| s.find_subcommand("info"))
            .is_some()
    );
}

#[test]
fn empty_registry_still_has_builtins() {
    let cmd = build_command(&Registry::new());
    let mut top: Vec<&str> = cmd.get_subcommands().map(|c| c.get_name()).collect();
    top.sort_unstable();
    assert_eq!(
        top,
        [
            "approve", "audit", "doctor", "help", "init", "job", "key", "migrate", "version"
        ]
    );
    let audit = cmd.find_subcommand("audit").expect("audit");
    let mut leaves: Vec<&str> = audit.get_subcommands().map(|c| c.get_name()).collect();
    leaves.sort_unstable();
    assert_eq!(leaves, ["reanchor", "repair"]);
}
