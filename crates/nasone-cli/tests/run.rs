//! L-01: the `nas` runner end to end, in-process, against the test backend.

mod support;

use nasone_core::error::NasError;
use support::Harness;

fn init(h: &Harness) {
    let o = h.run(&["init", "--seed", "home-4bay"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
}

#[test]
fn version_is_one_envelope() {
    let h = Harness::new("version");
    for args in [&["version"][..], &["--version"], &["--json", "version"]] {
        let o = h.run(args);
        assert_eq!(o.code, 0);
        let v = o.json();
        assert_eq!(v["ok"], true);
        assert_eq!(v["capability"], "cli.version");
        assert_eq!(v["api_version"], "nasone/v2-draft");
        assert!(v["data"]["version"].is_string());
        assert_eq!(v["error"], nasone_cli::Json::Null);
        assert_eq!(v["plan"], nasone_cli::Json::Null);
        assert!(o.stderr.is_empty(), "{}", o.stderr);
    }
}

#[test]
fn unknown_flag_is_e_usage_envelope() {
    let h = Harness::new("usage");
    for args in [
        &["--bogus"][..],
        &["share", "--bogus"],
        &["nope"],
        &["share", "nope"],
        &["share"],
        &["share", "create", "--volume"],
        &["share", "list", "extra"],
        &["init", "--seed", "empty", "--bogus"],
    ] {
        let o = h.run(args);
        assert_eq!(o.code, 2, "{args:?}");
        let v = o.json();
        assert_eq!(v["ok"], false);
        assert_eq!(o.code_str(), "E_USAGE", "{args:?}");
        assert!(o.stderr.is_empty(), "clap must not print: {}", o.stderr);
    }
}

#[test]
fn unknown_field_flag_on_a_capability_is_validation() {
    let h = Harness::new("unknown-field");
    for (args, flag, cap) in [
        (
            &["share", "create", "m", "--volum", "x"][..],
            "--volum",
            "share.create",
        ),
        (&["share", "list", "--bogus"], "--bogus", "share.list"),
        (
            &[
                "--profile",
                "default",
                "--state-dir",
                "share",
                "share",
                "create",
                "--volum=x",
            ],
            "--volum",
            "share.create",
        ),
        (
            &["share", "create", "--json", "--force"],
            "--force",
            "share.create",
        ),
    ] {
        let o = h.run(args);
        assert_eq!(
            (o.code, o.code_str().as_str()),
            (2, "E_VALIDATION"),
            "{args:?}"
        );
        let v = o.json();
        assert_eq!(v["capability"], cap, "{args:?}");
        assert_eq!(v["error"]["details"]["reason"], "unknown_field");
        assert_eq!(v["error"]["details"]["field"], flag);
        assert!(v["error"]["message"].as_str().unwrap().contains(flag));
        assert!(o.stderr.is_empty());
    }
    let o = h.run(&["share", "create", "m", "--volum", "x"]);
    let v = o.json();
    assert_eq!(v["error"]["details"]["suggestion"], "--volume");
    assert!(
        v["error"]["details"]["allowed"]
            .as_array()
            .unwrap()
            .contains(&nasone_cli::Json::from("--volume"))
    );
    assert!(!h.state_dir.exists());
}

#[test]
fn human_mode_usage_error_goes_to_stderr() {
    let mut h = Harness::new("human");
    h.tty = true;
    let o = h.run(&["--bogus"]);
    assert_eq!(o.code, 2);
    assert!(o.stdout.is_empty());
    assert!(o.stderr.contains("--bogus"), "{}", o.stderr);
    // --json still forces JSON on a terminal
    let o = h.run(&["--bogus", "--json"]);
    assert_eq!(o.code_str(), "E_USAGE");
}

#[test]
fn json_is_default_only_without_tty() {
    let mut h = Harness::new("tty");
    let o = h.run(&["version"]);
    o.json();
    h.tty = true;
    let o = h.run(&["version"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("version"));
    assert!(
        nasone_cli::json::parse(o.stdout.trim()).is_err(),
        "human output"
    );
}

#[test]
fn init_twice_is_already_exists() {
    let h = Harness::new("init");
    let o = h.run(&["init", "--seed", "empty"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = o.json();
    assert_eq!(v["capability"], "cli.init");
    assert_eq!(v["data"]["seed"], "empty");
    assert_eq!(v["data"]["revision"], 0);
    assert_eq!(v["meta"]["revision"], 0);
    let before = h.snapshot();
    let o = h.run(&["init", "--seed", "home-4bay"]);
    assert_eq!(o.code, 4);
    assert_eq!(o.code_str(), "E_ALREADY_EXISTS");
    assert_eq!(h.snapshot(), before, "state untouched");
}

#[test]
fn init_rejects_bad_seed_input_and_dry_run() {
    let h = Harness::new("init-bad");
    let o = h.run(&["init", "--seed", "nope"]);
    assert_eq!((o.code, o.code_str().as_str()), (2, "E_VALIDATION"));
    let o = h.run(&["init"]);
    assert_eq!((o.code, o.code_str().as_str()), (2, "E_USAGE"));
    let o = h.run(&["init", "--seed", "empty", "--dry-run"]);
    assert_eq!((o.code, o.code_str().as_str()), (2, "E_VALIDATION"));
    let o = h.run(&["init", "--seed", "empty", "--input", "{}"]);
    assert_eq!((o.code, o.code_str().as_str()), (2, "E_USAGE"));
    assert!(!h.state_dir.exists());
}

#[test]
fn capability_round_trip() {
    let h = Harness::new("roundtrip");
    init(&h);
    let o = h.run(&["share", "create", "media", "--volume", "volume1"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    let v = o.json();
    assert_eq!(v["capability"], "share.create");
    assert_eq!(v["data"]["name"], "media");
    assert_eq!(v["meta"]["revision"], 1);
    assert_eq!(v["meta"]["backend"], "test");
    let o = h.run(&["share", "list"]);
    let v = o.json();
    let names: Vec<&str> = v["data"]
        .as_array()
        .expect("array")
        .iter()
        .filter_map(|s| s["name"].as_str())
        .collect();
    assert_eq!(names, ["homes", "media"]);
    let o = h.run(&["system", "info"]);
    assert_eq!(o.json()["data"]["state"]["status"], "healthy");
}

#[test]
fn input_sources_are_equivalent() {
    let mut h = Harness::new("input");
    init(&h);
    let file = h.root().join("in.json");
    std::fs::write(&file, r#"{"name":"fromfile","volume":"volume1"}"#).unwrap();
    let at = format!("@{}", file.display());
    let o = h.run(&["share", "create", "--input", &at]);
    assert_eq!(o.json()["data"]["name"], "fromfile");
    let o = h.run(&[
        "share",
        "create",
        "--input",
        r#"{"name":"inline","volume":"volume2","description":"d"}"#,
    ]);
    assert_eq!(o.json()["data"]["description"], "d");
    h.stdin = br#"{"name":"piped","volume":"volume1"}"#.to_vec();
    let o = h.run(&["share", "create", "--input", "-"]);
    assert_eq!(o.json()["data"]["name"], "piped");
    // dry_run inside --input is a transport field
    let o = h.run(&[
        "share",
        "create",
        "--input",
        r#"{"name":"planned","volume":"volume1","dry_run":true}"#,
    ]);
    let v = o.json();
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["plan"]["steps"][0]["target"]["id"], "planned");
}

#[test]
fn exit_codes_follow_the_envelope() {
    let h = Harness::new("exit");
    // 8: not initialized
    let o = h.run(&["share", "list"]);
    assert_eq!((o.code, o.code_str().as_str()), (8, "E_NOT_INITIALIZED"));
    init(&h);
    let cases: &[(&[&str], i32, &str)] = &[
        (
            &["share", "create", "x", "--volume", "nope"],
            3,
            "E_NOT_FOUND",
        ),
        (
            &["share", "create", "homes", "--volume", "volume1"],
            4,
            "E_ALREADY_EXISTS",
        ),
        (&["share", "create", "x"], 2, "E_VALIDATION"),
        (
            &["share", "create", "bad/name", "--volume", "volume1"],
            2,
            "E_VALIDATION",
        ),
        (
            &[
                "share",
                "create",
                "--input",
                r#"{"name":"x","volume":"volume1","bogus":1}"#,
            ],
            2,
            "E_VALIDATION",
        ),
        (
            &[
                "share",
                "create",
                "--input",
                r#"{"name":"x","volume":"volume1","confirm_token":"t"}"#,
            ],
            2,
            "E_VALIDATION",
        ),
        (&["share", "create", "--input", "[1]"], 2, "E_VALIDATION"),
        (&["share", "list", "--dry-run"], 2, "E_VALIDATION"),
        (
            &["share", "list", "--input", r#"{"dry_run":false}"#],
            2,
            "E_VALIDATION",
        ),
        (&["--profile", "ghost", "share", "list"], 2, "E_CONFIG"),
    ];
    for (args, code, err) in cases {
        let o = h.run(args);
        assert_eq!(
            (o.code, o.code_str().as_str()),
            (*code, *err),
            "{args:?}: {}",
            o.stdout
        );
        assert_eq!(o.json()["ok"], false);
    }
}

#[test]
fn input_with_flags_is_validation_and_creates_nothing() {
    let h = Harness::new("input-flags");
    let before = h.snapshot();
    for args in [
        &["share", "create", "x", "--input", "{}"][..],
        &["share", "create", "--volume", "v", "--input", "{}"],
        &["share", "create", "--input", "{}", "--description", "d"],
    ] {
        let o = h.run(args);
        assert_eq!((o.code, o.code_str().as_str()), (2, "E_VALIDATION"));
        let v = o.json();
        assert_eq!(v["error"]["details"]["reason"], "input_with_flags");
        assert_eq!(v["capability"], "share.create");
    }
    assert_eq!(h.snapshot(), before);
}

#[test]
fn failing_dry_run_and_help_commands_create_no_files() {
    let h = Harness::new("nofiles");
    let empty = h.snapshot();
    for args in [
        &["share", "create", "m", "--volume", "volume1"][..],
        &["share", "create", "m", "--volume", "volume1", "--dry-run"],
        &["share", "list"],
        &["system", "info"],
        &["help"],
        &["--help"],
        &["share", "create", "--help"],
        &["doctor"],
        &["version"],
        &["--bogus"],
        &["share", "create", "--input", "{}"],
    ] {
        let o = h.run(args);
        o.json();
        assert_eq!(h.snapshot(), empty, "{args:?} created files");
    }
    assert!(!h.state_dir.exists());

    init(&h);
    let after_init = h.snapshot();
    for args in [
        &["share", "create", "m", "--volume", "volume1", "--dry-run"][..],
        &["share", "create", "homes", "--volume", "volume1"],
        &["share", "create", "m", "--volume", "nope"],
        &["share", "list"],
        &["help", "share"],
        &["doctor"],
    ] {
        h.run(args).json();
        assert_eq!(h.snapshot(), after_init, "{args:?} changed files");
    }
    let o = h.run(&["share", "create", "m", "--volume", "volume1", "--dry-run"]);
    let v = o.json();
    assert_eq!(v["ok"], true);
    assert_eq!(v["dry_run"], true);
    assert_eq!(v["data"], nasone_cli::Json::Null);
    assert_eq!(v["plan"]["affected"][0]["id"], "m");
}

#[test]
fn help_and_doctor_survive_broken_config_and_state() {
    let h = Harness::new("g6");
    std::fs::create_dir_all(&h.state_dir).unwrap();
    std::fs::write(h.state_dir.join("config.toml"), "this is [not toml").unwrap();
    let before = h.snapshot();
    for args in [
        &["help"][..],
        &["help", "--json"],
        &["help", "share.create"],
    ] {
        let o = h.run(args);
        assert_eq!(o.json()["capability"], "cli.help");
        assert_eq!(o.code, 0, "{args:?}");
    }
    // the test composition registers no `doctor.run`
    for args in [&["doctor"][..], &["doctor", "--json"]] {
        let o = h.run(args);
        assert_eq!(o.json()["capability"], "cli.doctor");
        assert_eq!((o.code, o.code_str().as_str()), (8, "E_UNSUPPORTED"));
    }
    // reads fall back to the read-only profile, writes are E_CONFIG
    let o = h.run(&["share", "create", "m", "--volume", "volume1"]);
    assert_eq!((o.code, o.code_str().as_str()), (2, "E_CONFIG"));
    assert!(o.stderr.contains("read-only"), "{}", o.stderr);
    let o = h.run(&["init", "--seed", "empty"]);
    assert_eq!((o.code, o.code_str().as_str()), (2, "E_CONFIG"));
    assert_eq!(h.snapshot(), before);
}

#[test]
fn profile_and_state_dir_flags_and_env() {
    let mut h = Harness::new("profile");
    // --state-dir wins over NASONE_STATE_DIR
    let other = h.root().join("other");
    let o = h.run(&[
        "--state-dir",
        &other.display().to_string(),
        "init",
        "--seed",
        "empty",
    ]);
    assert_eq!(o.code, 0);
    assert!(other.join("profiles").join("default").exists());
    assert!(!h.state_dir.exists());
    // NASONE_PROFILE is honoured (and an undefined profile is E_CONFIG)
    h.env.push(("NASONE_PROFILE".into(), "ghost".into()));
    let o = h.run(&["share", "list"]);
    assert_eq!(o.code_str(), "E_CONFIG");
    assert_eq!(o.json()["meta"]["profile"], "ghost");
    // config-defined profile
    std::fs::create_dir_all(&h.state_dir).unwrap();
    std::fs::write(
        h.state_dir.join("config.toml"),
        "[profiles.ghost]\nmax_risk = \"read\"\n",
    )
    .unwrap();
    let o = h.run(&["init", "--seed", "empty"]);
    assert_eq!((o.code, o.code_str().as_str()), (5, "E_PERMISSION_DENIED"));
    let o = h.run(&["--profile", "default", "init", "--seed", "empty"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    assert_eq!(o.json()["meta"]["profile"], "default");
}

#[test]
fn registry_failure_keeps_builtins_working() {
    let mut h = Harness::new("regerr");
    h.registry_error = Some(NasError::internal("registry broke"));
    assert_eq!(h.run(&["version"]).code, 0);
    assert_eq!(h.run(&["doctor"]).code_str(), "E_INTERNAL");
    let o = h.run(&["share", "list"]);
    assert_eq!((o.code, o.code_str().as_str()), (1, "E_INTERNAL"));
}

#[test]
fn human_rendering_of_data_and_errors() {
    let mut h = Harness::new("render");
    init(&h);
    h.tty = true;
    let o = h.run(&["share", "list"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("NAME"), "{}", o.stdout);
    assert!(o.stdout.contains("homes"), "{}", o.stdout);
    let o = h.run(&["share", "create", "homes", "--volume", "volume1"]);
    assert_eq!(o.code, 4);
    assert!(o.stdout.is_empty());
    assert!(o.stderr.contains("error[E_ALREADY_EXISTS]"), "{}", o.stderr);
    let o = h.run(&["share", "create", "x", "--volume", "volume1", "--dry-run"]);
    assert!(o.stdout.contains("dry-run"), "{}", o.stdout);
    let o = h.run(&["--help"]);
    assert_eq!(o.code, 0);
    assert!(o.stdout.contains("share"), "{}", o.stdout);
}
