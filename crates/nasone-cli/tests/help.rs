//! L-02: `nas help` in every form, JSON and human (ADR-001 §4, G6).

mod support;

use support::Harness;

fn human(h: &mut Harness) {
    h.tty = true;
}

#[test]
fn overview_json_is_the_full_catalog() {
    let h = Harness::new("help-ov");
    let o = h.run(&["help"]);
    assert_eq!(o.code, 0);
    let v = o.json();
    assert_eq!(v["capability"], "cli.help");
    assert_eq!(v["ok"], true);
    let d = &v["data"];
    assert_eq!(d["view"], "overview");
    assert_eq!(d["backend"]["kind"], "test");
    let caps = d["capabilities"].as_array().expect("capabilities");
    let ids: Vec<&str> = caps.iter().map(|c| c["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["share.create", "share.list", "system.info"]);
    let c = &caps[0];
    for key in [
        "cli",
        "mcp_tool",
        "summary",
        "risk",
        "idempotent",
        "stability",
        "errors",
        "examples",
        "availability",
    ] {
        assert!(c.get(key).is_some(), "capability lacks {key}");
    }
    assert_eq!(c["cli"], "nas share create");
    assert_eq!(c["availability"]["test"], true);
    assert!(d["global_flags"].as_array().unwrap().len() >= 8);
    let errs = d["errors"].as_array().unwrap();
    assert!(errs.iter().any(|e| e["code"] == "E_NOT_FOUND"
        && e["exit_code"] == 3
        && e["retryable"] == false
        && e["description"].is_string()));
    assert_eq!(d["getting_started"].as_array().unwrap().len(), 3);
    assert_eq!(
        h.run(&["--help", "--json"]).json()["data"]["view"],
        "overview"
    );
}

#[test]
fn overview_human_groups_commands_and_gets_started() {
    let mut h = Harness::new("help-ov-h");
    human(&mut h);
    for args in [&["help"][..], &["--help"]] {
        let o = h.run(args);
        assert_eq!(o.code, 0);
        assert!(o.stderr.is_empty(), "{}", o.stderr);
        for needle in [
            "Commands:",
            "  share\n",
            "create",
            "Global flags:",
            "--dry-run",
            "Getting started:",
            "1. nas init --seed home-4bay",
            "2. nas doctor",
            "3. nas help <capability>",
        ] {
            assert!(o.stdout.contains(needle), "lacks {needle:?}:\n{}", o.stdout);
        }
    }
}

#[test]
fn capability_detail_by_id_and_cli_path() {
    let h = Harness::new("help-cap");
    let by_id = h.run(&["help", "share.create"]).json();
    let by_path = h.run(&["help", "share", "create"]).json();
    let by_flag = h.run(&["share", "create", "--help"]).json();
    for v in [&by_id, &by_path, &by_flag] {
        assert_eq!(v["ok"], true);
        assert_eq!(v["data"]["view"], "capability");
        let c = &v["data"]["capability"];
        assert_eq!(c["id"], "share.create");
        assert_eq!(c["risk"], "write");
        assert!(c["summary"].is_string() && c["description"].is_string());
        assert_eq!(c["usage"], "nas share create <NAME> [FLAGS]");
        let flags = c["flags"].as_array().unwrap();
        let volume = flags.iter().find(|f| f["name"] == "volume").unwrap();
        assert_eq!(volume["flags"][0], "--volume");
        assert_eq!(volume["required"], true);
        assert_eq!(c["availability"]["test"], true);
        assert!(!c["examples"].as_array().unwrap().is_empty());
        assert!(
            c["examples"][0]["cli"]
                .as_str()
                .unwrap()
                .starts_with("nas share create")
        );
        for e in c["errors"].as_array().unwrap() {
            assert!(e["code"].is_string() && e["exit_code"].is_number());
        }
    }
    assert_eq!(by_id["data"], by_path["data"]);
    assert_eq!(by_id["data"], by_flag["data"]);
}

#[test]
fn capability_detail_human() {
    let mut h = Harness::new("help-cap-h");
    human(&mut h);
    for args in [
        &["help", "share.create"][..],
        &["help", "share", "create"],
        &["share", "create", "--help"],
        &["share", "create", "-h"],
    ] {
        let o = h.run(args);
        assert_eq!(o.code, 0, "{args:?}");
        for needle in [
            "share.create - ",
            "Risk: write",
            "Usage: nas share create <NAME> [FLAGS]",
            "--volume <string>",
            "required",
            "Examples:",
            "nas share create --input",
            "nas help schema share.create",
        ] {
            assert!(
                o.stdout.contains(needle),
                "{args:?} lacks {needle:?}:\n{}",
                o.stdout
            );
        }
    }
}

#[test]
fn group_help_lists_members() {
    let mut h = Harness::new("help-group");
    let v = h.run(&["help", "share"]).json();
    assert_eq!(v["data"]["view"], "group");
    assert_eq!(v["data"]["capabilities"].as_array().unwrap().len(), 2);
    assert_eq!(h.run(&["share", "--help"]).json()["data"], v["data"]);
    human(&mut h);
    let o = h.run(&["share", "--help"]);
    assert!(o.stdout.contains("nas share create"), "{}", o.stdout);
    assert!(o.stdout.contains("nas share list"), "{}", o.stdout);
}

#[test]
fn unknown_topic_is_not_found() {
    let mut h = Harness::new("help-nf");
    for args in [
        &["help", "share.creat"][..],
        &["help", "nope"],
        &["help", "share", "nope"],
        &["help", "schema", "nope.x"],
    ] {
        let o = h.run(args);
        assert_eq!(
            (o.code, o.code_str().as_str()),
            (3, "E_NOT_FOUND"),
            "{args:?}"
        );
        assert_eq!(o.json()["capability"], "cli.help");
    }
    let v = h.run(&["help", "share.creat"]).json();
    assert_eq!(v["error"]["details"]["suggestion"], "share.create");
    human(&mut h);
    let o = h.run(&["help", "nope"]);
    assert_eq!(o.code, 3);
    assert!(o.stdout.is_empty());
    assert!(o.stderr.contains("error[E_NOT_FOUND]"), "{}", o.stderr);
}

#[test]
fn schema_page() {
    let mut h = Harness::new("help-schema");
    let v = h.run(&["help", "schema", "share.create"]).json();
    let d = &v["data"];
    assert_eq!(d["view"], "schema");
    assert_eq!(d["capability"], "share.create");
    assert_eq!(d["input_schema"]["type"], "object");
    assert!(d["input_schema"]["properties"]["volume"].is_object());
    assert!(d["output_schema"]["properties"]["data"].is_object());
    assert!(!d["examples"].as_array().unwrap().is_empty());
    assert_eq!(
        h.run(&["help", "schema", "share", "create"]).json()["data"],
        *d
    );
    assert_eq!(h.run(&["help", "schema"]).code_str(), "E_USAGE");
    human(&mut h);
    let o = h.run(&["help", "schema", "share.create"]);
    assert_eq!(o.code, 0);
    for needle in ["Input schema:", "Output schema:", "\"volume\"", "Examples:"] {
        assert!(o.stdout.contains(needle), "lacks {needle:?}:\n{}", o.stdout);
    }
}

#[test]
fn errors_page() {
    let mut h = Harness::new("help-errors");
    let v = h.run(&["help", "errors"]).json();
    let all = v["data"]["errors"].as_array().unwrap();
    assert_eq!(all.len(), 20);
    let one = h.run(&["help", "errors", "E_BUSY"]).json();
    let rows = one["data"]["errors"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["code"], "E_BUSY");
    assert_eq!(rows[0]["retryable"], true);
    assert_eq!(
        h.run(&["help", "errors", "busy"]).json()["data"],
        one["data"]
    );
    let o = h.run(&["help", "errors", "E_NOPE"]);
    assert_eq!((o.code, o.code_str().as_str()), (3, "E_NOT_FOUND"));
    human(&mut h);
    let o = h.run(&["help", "errors"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("E_STATE_CORRUPT"), "{}", o.stdout);
    let o = h.run(&["help", "errors", "E_BUSY"]);
    assert!(o.stdout.contains("retryable  true"), "{}", o.stdout);
}

#[test]
fn builtin_topics() {
    let mut h = Harness::new("help-builtin");
    let v = h.run(&["help", "init"]).json();
    assert_eq!(v["data"]["view"], "builtin");
    assert_eq!(v["data"]["cli"], "nas init");
    human(&mut h);
    assert_eq!(h.run(&["init", "--help"]).code, 0);
    assert!(h.run(&["help", "version"]).stdout.contains("version"));
}

#[test]
fn help_never_touches_the_filesystem_or_needs_a_registry() {
    let mut h = Harness::new("help-g6");
    std::fs::create_dir_all(&h.state_dir).unwrap();
    std::fs::write(h.state_dir.join("config.toml"), "not [toml").unwrap();
    std::fs::create_dir_all(h.state_dir.join("profiles").join("default")).unwrap();
    std::fs::write(
        h.state_dir
            .join("profiles")
            .join("default")
            .join("state.txt"),
        "garbage",
    )
    .unwrap();
    let before = h.snapshot();
    for tty in [false, true] {
        h.tty = tty;
        for args in [
            &["help"][..],
            &["--help"],
            &["help", "share.create"],
            &["share", "create", "--help"],
            &["help", "schema", "share.create"],
            &["help", "errors"],
        ] {
            assert_eq!(h.run(args).code, 0, "{args:?}");
            assert_eq!(h.snapshot(), before, "{args:?}");
        }
    }
    h.registry_error = Some(nasone_core::error::NasError::internal("registry broke"));
    h.tty = false;
    let o = h.run(&["help"]);
    assert_eq!(o.code, 0);
    assert!(
        o.json()["data"]["capabilities"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}
