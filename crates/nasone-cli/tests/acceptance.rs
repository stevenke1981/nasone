//! X-01: cross-process acceptance tests for ADR-001 gates G1-G9 and G11
//! (G10 lives with the skill examples). Every test spawns the real `nas` and
//! `nas-mcp` binaries against its own fresh temp root, initialised with
//! `nas init --seed home-4bay --state-dir <tmp>`.
//!
//! G5 (MCP protocol) is covered in depth by
//! `crates/nasone-mcp/tests/stdio_g5.rs`; `g5_smoke_through_acceptance_harness`
//! below only proves the same binary works through this harness.
//!
//! G11 audit-append failure: the mock backend has no fault-injection switch,
//! so the test induces a REAL append failure instead by making
//! `audit.jsonl` a directory (the backend rejects non-regular files).

mod acc;

use acc::*;
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// G1: CLI init -> CLI create -> exit -> MCP sees it
// ---------------------------------------------------------------------------

#[test]
fn g1_cli_write_is_visible_through_mcp() {
    let root = Root::new("g1");
    root.init();
    let r = nas_create(&root.state(), "media");
    assert_eq!(r.code, 0, "{}", r.env);

    let mut p = root.mcp(&[]);
    let list = mcp_call(&mut p, "nas_share_list", json!({}));
    assert_eq!(list["ok"], json!(true), "{list}");
    assert_eq!(shares_of(&list), ["media"], "{list}");
    assert_eq!(list["meta"]["revision"], json!(1));
    mcp_finish(p);
}

// ---------------------------------------------------------------------------
// G2: same name through both entries; envelope equality
// ---------------------------------------------------------------------------

#[test]
fn g2_duplicate_cli_then_mcp_and_reverse_have_equal_errors() {
    // Root A: CLI first, MCP second.
    let a = Root::new("g2a");
    a.init();
    let first_cli = nas_create(&a.state(), "media");
    assert_eq!(first_cli.code, 0, "{}", first_cli.env);
    let mut pa = a.mcp(&[]);
    let second_mcp = mcp_create(&mut pa, "media");
    assert_eq!(second_mcp["error"]["code"], json!("E_ALREADY_EXISTS"));
    assert_eq!(second_mcp["ok"], json!(false));
    mcp_finish(pa);

    // Root B: MCP first, CLI second.
    let b = Root::new("g2b");
    b.init();
    let mut pb = b.mcp(&[]);
    let first_mcp = mcp_create(&mut pb, "media");
    assert_eq!(first_mcp["ok"], json!(true), "{first_mcp}");
    mcp_finish(pb);
    let second_cli = nas_create(&b.state(), "MEDIA"); // case-insensitive duplicate
    assert_eq!(
        (second_cli.code, second_cli.err_code()),
        (4, "E_ALREADY_EXISTS")
    );

    // The duplicate input differs only in case, so compare like with like.
    let again_cli = nas_create(&a.state(), "media");
    assert_eq!(again_cli.err_code(), "E_ALREADY_EXISTS");
    assert_shape(&second_mcp);
    assert_shape(&again_cli.env);
    assert_eq!(
        normalize(&second_mcp),
        normalize(&again_cli.env),
        "duplicate error must be equal across entries"
    );
    assert_eq!(second_cli.env["error"]["code"], second_mcp["error"]["code"]);
    assert_eq!(
        second_cli.env["error"]["retryable"],
        second_mcp["error"]["retryable"]
    );

    // Exactly one share and one commit in each root; the duplicate is not
    // a commit (the log is `chain_start` + that commit).
    for r in [&a, &b] {
        let l = nas(&r.state(), &["share", "list"]);
        assert_eq!(shares_of(&l.env), ["media"]);
        assert_eq!(r.commit_lines().len(), 1);
        assert_eq!(r.audit_lines().len(), 2);
    }
}

#[test]
fn g2_successful_envelopes_are_equal_across_entries() {
    // Two identical roots; same operations through different entries.
    let a = Root::new("g2c");
    let b = Root::new("g2d");
    a.init();
    b.init();

    let cli_create = nas_create(&a.state(), "media");
    let mut pb = b.mcp(&[]);
    let mcp_create_env = mcp_create(&mut pb, "media");
    assert_eq!(cli_create.code, 0, "{}", cli_create.env);
    assert_eq!(
        normalize(&cli_create.env),
        normalize(&mcp_create_env),
        "share.create success"
    );

    // Same root: list and info through both entries.
    let cli_list = nas(&a.state(), &["share", "list"]);
    let cli_info = nas(&a.state(), &["system", "info"]);
    mcp_finish(pb);
    let mut pa = a.mcp(&[]);
    let mcp_list = mcp_call(&mut pa, "nas_share_list", json!({}));
    let mcp_info = mcp_call(&mut pa, "nas_system_info", json!({}));
    mcp_finish(pa);
    assert_eq!(normalize(&cli_list.env), normalize(&mcp_list), "share.list");
    assert_eq!(
        normalize(&cli_info.env),
        normalize(&mcp_info),
        "system.info"
    );

    // Dry-run envelope too.
    let cli_dry = nas(
        &a.state(),
        &[
            "share",
            "create",
            "other",
            "--volume",
            "volume1",
            "--dry-run",
        ],
    );
    let mut pa = a.mcp(&[]);
    let mcp_dry = mcp_call(
        &mut pa,
        "nas_share_create",
        json!({"name": "other", "volume": "volume1", "dry_run": true}),
    );
    mcp_finish(pa);
    assert_eq!(cli_dry.code, 0, "{}", cli_dry.env);
    assert_eq!(normalize(&cli_dry.env), normalize(&mcp_dry), "dry-run");
}

// ---------------------------------------------------------------------------
// G3: two processes, different names, concurrently
// ---------------------------------------------------------------------------

#[test]
fn g3_concurrent_different_names_both_kept() {
    let root = Root::new("g3");
    root.init();
    let pairs = 8;
    for i in 0..pairs {
        let (x, y) = (format!("a{i}"), format!("b{i}"));
        let before = nas(&root.state(), &["share", "list"]).env["meta"]["revision"]
            .as_u64()
            .expect("revision");
        // Sync point: the test holds the real state.lock, so both children
        // are queued on it before either can commit.
        let held = root.hold_state_lock();
        let mut kids = [
            nas_create_spawn(&root.state(), &x),
            nas_create_spawn(&root.state(), &y),
        ];
        held.release_after_children_queue(&mut kids, std::time::Duration::from_millis(300));
        let [cx, cy] = kids;
        let (rx, ry) = (nas_wait(cx), nas_wait(cy));
        assert_eq!(rx.code, 0, "pair {i}: {}", rx.env);
        assert_eq!(ry.code, 0, "pair {i}: {}", ry.env);
        let after = nas(&root.state(), &["share", "list"]);
        assert_eq!(
            after.env["meta"]["revision"].as_u64(),
            Some(before + 2),
            "pair {i}"
        );
        let names = shares_of(&after.env);
        assert!(
            names.contains(&x) && names.contains(&y),
            "pair {i}: {names:?}"
        );
    }
    let l = nas(&root.state(), &["share", "list"]);
    assert_eq!(shares_of(&l.env).len(), pairs * 2);
    assert_eq!(l.env["meta"]["revision"], json!(pairs * 2));

    let audit = root.commit_lines();
    assert_eq!(audit.len(), pairs * 2, "one audit line per commit");
    assert_eq!(
        root.audit_lines().len(),
        pairs * 2 + 1,
        "only chain_start besides"
    );
    let mut revs: Vec<u64> = audit
        .iter()
        .map(|a| a["revision"].as_u64().expect("revision"))
        .collect();
    revs.sort_unstable();
    assert_eq!(revs, (1..=(pairs as u64) * 2).collect::<Vec<_>>());
}

// ---------------------------------------------------------------------------
// G4: N processes, same name: exactly one wins
// ---------------------------------------------------------------------------

#[test]
fn g4_concurrent_same_name_exactly_one_wins() {
    let root = Root::new("g4");
    root.init();
    let procs = 6;
    let rounds = 3;
    for round in 0..rounds {
        let name = format!("dup{round}");
        // Sync point: the real state.lock is held until all are queued.
        let held = root.hold_state_lock();
        let mut children: Vec<_> = (0..procs)
            .map(|_| nas_create_spawn(&root.state(), &name))
            .collect();
        held.release_after_children_queue(&mut children, std::time::Duration::from_millis(300));
        let runs: Vec<Run> = children.into_iter().map(nas_wait).collect();
        let ok = runs.iter().filter(|r| r.code == 0).count();
        assert_eq!(ok, 1, "round {round}: exactly one success");
        for r in runs.iter().filter(|r| r.code != 0) {
            // E_BUSY means the 1 s lock timeout expired on a loaded machine;
            // the operation was not executed and is not retried here.
            assert!(
                matches!(r.err_code(), "E_ALREADY_EXISTS" | "E_BUSY"),
                "round {round}: unexpected {}",
                r.env
            );
        }
        let l = nas(&root.state(), &["share", "list"]);
        let names = shares_of(&l.env);
        assert_eq!(names.iter().filter(|n| **n == name).count(), 1, "{names:?}");
        assert_eq!(l.env["meta"]["revision"], json!(round + 1));
    }
    assert_eq!(
        root.commit_lines().len(),
        rounds,
        "one audit line per winner"
    );
    assert_eq!(
        root.audit_lines().len(),
        rounds + 1,
        "only chain_start besides"
    );
}

// ---------------------------------------------------------------------------
// G5: covered in nasone-mcp/tests/stdio_g5.rs; smoke here
// ---------------------------------------------------------------------------

#[test]
fn g5_smoke_through_acceptance_harness() {
    let root = Root::new("g5");
    root.init();
    let mut p = root.mcp(&[]);
    let mut names = tool_names(&mut p);
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "nas_audit_verify",
            "nas_doctor_run",
            "nas_group_create",
            "nas_group_get",
            "nas_group_list",
            "nas_share_create",
            "nas_share_get",
            "nas_share_list",
            "nas_share_permission_effective",
            "nas_share_permission_get",
            "nas_share_update",
            "nas_system_info",
            "nas_user_create",
            "nas_user_get",
            "nas_user_list"
        ]
    );
    let info = mcp_call(&mut p, "nas_system_info", json!({}));
    assert_eq!(info["data"]["state"]["status"], json!("healthy"), "{info}");
    mcp_finish(p);
}

// ---------------------------------------------------------------------------
// G6: help / doctor run and stay read-only on broken roots
// ---------------------------------------------------------------------------

fn check_help_and_doctor(root: &Root, doctor_exit: i32) {
    let before = root.snapshot();
    let state = root.state();

    let h = nas(&state, &["help", "--json"]);
    assert_eq!(h.code, 0, "{}", h.env);
    assert_shape(&h.env);
    assert_eq!(h.env["ok"], json!(true));

    let d = nas(&state, &["doctor", "--json"]);
    assert_shape(&d.env);
    assert_eq!(d.env["capability"], json!("doctor.run"), "{}", d.env);
    assert_eq!(d.code, doctor_exit, "doctor exit: {}", d.env);
    assert!(d.env["data"]["checks"].is_array(), "{}", d.env);

    assert_eq!(root.snapshot(), before, "help/doctor must not touch files");
}

fn doctor_check<'a>(env: &'a Value, id: &str) -> &'a Value {
    env["data"]["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id}: {env}"))
}

#[test]
fn g6_uninitialised_root() {
    let root = Root::new("g6a");
    check_help_and_doctor(&root, 20); // warn only: not initialised, simulated
    assert!(!root.state().exists(), "nothing created");
    let d = nas(&root.state(), &["doctor", "--json"]);
    assert_eq!(doctor_check(&d.env, "state.dir")["status"], json!("warn"));
}

#[test]
fn g6_corrupt_config_toml() {
    let root = Root::new("g6b");
    std::fs::create_dir_all(root.state()).unwrap();
    std::fs::write(root.state().join("config.toml"), "[[[ not toml").unwrap();
    check_help_and_doctor(&root, 21); // config.parse fails
    let d = nas(&root.state(), &["doctor", "--json"]);
    assert_eq!(
        doctor_check(&d.env, "config.parse")["status"],
        json!("fail")
    );
}

#[test]
fn g6_corrupt_state_json() {
    let root = Root::new("g6c");
    root.init();
    std::fs::write(root.state_json(), "this is not json").unwrap();
    check_help_and_doctor(&root, 21);
    let d = nas(&root.state(), &["doctor", "--json"]);
    assert_eq!(doctor_check(&d.env, "state.file")["status"], json!("fail"));
}

// ---------------------------------------------------------------------------
// G7: abnormal input -> E_VALIDATION, no files changed
// ---------------------------------------------------------------------------

const BAD_NAMES: &[&str] = &["CON", "con", "../x", "a:b", "a/b", "a\\b", "", "-x", "COM1"];

#[test]
fn g7_cli_validation_errors_change_nothing() {
    let root = Root::with_shares("g7", 1);
    let before = root.snapshot();
    let s = root.state();

    for name in BAD_NAMES {
        let r = nas(&s, &["share", "create", name, "--volume", "volume1"]);
        assert_eq!(
            (r.code, r.err_code()),
            (2, "E_VALIDATION"),
            "name {name:?}: {}",
            r.env
        );
        assert_eq!(r.env["ok"], json!(false));
    }
    let r = nas(
        &s,
        &[
            "share", "create", "x", "--volume", "volume1", "--bogus", "1",
        ],
    );
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    let r = nas(
        &s,
        &["share", "create", "x", "--volume", "v", "--volume", "w"],
    );
    assert_eq!(r.err_code(), "E_VALIDATION", "repeated flag: {}", r.env);
    let r = nas(
        &s,
        &[
            "share",
            "create",
            "--input",
            r#"{"name":"x","volume":"volume1","bogus":1}"#,
        ],
    );
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    let r = nas(
        &s,
        &[
            "share",
            "create",
            "--input",
            r#"{"name":"CON","volume":"volume1"}"#,
        ],
    );
    assert_eq!(r.err_code(), "E_VALIDATION", "{}", r.env);
    let r = nas(
        &s,
        &[
            "share",
            "create",
            "x",
            "--input",
            r#"{"name":"x","volume":"volume1"}"#,
        ],
    );
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    let r = nas(
        &s,
        &[
            "share",
            "create",
            "--volume",
            "volume1",
            "--input",
            r#"{"name":"x"}"#,
        ],
    );
    assert_eq!(r.err_code(), "E_VALIDATION", "{}", r.env);

    assert_eq!(root.snapshot(), before, "validation errors change nothing");
}

#[test]
fn g7_cli_validation_on_uninitialised_root_creates_nothing() {
    let root = Root::new("g7u");
    let before = root.snapshot();
    let r = nas(
        &root.state(),
        &["share", "create", "CON", "--volume", "volume1"],
    );
    assert_eq!(r.err_code(), "E_VALIDATION", "{}", r.env);
    let r = nas(
        &root.state(),
        &["share", "create", "x", "--input", r#"{"name":"x"}"#],
    );
    assert_eq!(r.err_code(), "E_VALIDATION", "{}", r.env);
    assert!(!root.state().exists());
    assert_eq!(root.snapshot(), before);
}

#[test]
fn g7_mcp_validation_errors_change_nothing() {
    let root = Root::with_shares("g7m", 1);
    let before = root.snapshot();
    let mut p = root.mcp(&[]);

    for name in BAD_NAMES {
        let e = mcp_call(
            &mut p,
            "nas_share_create",
            json!({"name": name, "volume": "volume1"}),
        );
        assert_eq!(
            e["error"]["code"],
            json!("E_VALIDATION"),
            "name {name:?}: {e}"
        );
        assert_eq!(e["ok"], json!(false));
    }
    let e = mcp_call(
        &mut p,
        "nas_share_create",
        json!({"name": "x", "volume": "volume1", "bogus": 1}),
    );
    assert_eq!(e["error"]["code"], json!("E_VALIDATION"), "{e}");
    let e = mcp_call(&mut p, "nas_share_create", json!({"volume": "volume1"}));
    assert_eq!(
        e["error"]["code"],
        json!("E_VALIDATION"),
        "missing name: {e}"
    );
    mcp_finish(p);

    assert_eq!(root.snapshot(), before, "validation errors change nothing");
}

#[test]
fn g7_validation_errors_equal_across_entries() {
    let root = Root::with_shares("g7e", 0);
    let cli = nas(
        &root.state(),
        &["share", "create", "CON", "--volume", "volume1"],
    );
    let mut p = root.mcp(&[]);
    let mcp = mcp_create(&mut p, "CON");
    mcp_finish(p);
    assert_eq!(normalize(&cli.env), normalize(&mcp));
}

// ---------------------------------------------------------------------------
// G8: corrupt / newer state: right errors, bytes unchanged
// ---------------------------------------------------------------------------

fn g8_run(tag: &str, bytes: &[u8], expect_code: &str, expect_exit: i32) {
    let root = Root::new(tag);
    root.init();
    std::fs::write(root.state_json(), bytes).unwrap();
    let before = root.snapshot();
    let s = root.state();

    let r = nas(&s, &["share", "list"]);
    assert_eq!(
        (r.code, r.err_code()),
        (expect_exit, expect_code),
        "{}",
        r.env
    );
    let r = nas_create(&s, "x");
    assert_eq!(
        (r.code, r.err_code()),
        (expect_exit, expect_code),
        "{}",
        r.env
    );
    let r = nas(
        &s,
        &["share", "create", "x", "--volume", "volume1", "--dry-run"],
    );
    assert_eq!(r.err_code(), expect_code, "dry-run: {}", r.env);
    let d = nas(&s, &["doctor", "--json"]);
    assert_eq!(d.code, 21, "{}", d.env);
    assert_eq!(doctor_check(&d.env, "state.file")["status"], json!("fail"));
    assert_eq!(root.snapshot(), before, "CLI changed bytes");

    let mut p = root.mcp(&[]);
    let e = mcp_call(&mut p, "nas_share_list", json!({}));
    assert_eq!(e["error"]["code"], json!(expect_code), "{e}");
    let e = mcp_create(&mut p, "x");
    assert_eq!(e["error"]["code"], json!(expect_code), "{e}");
    let e = mcp_call(&mut p, "nas_doctor_run", json!({}));
    assert_eq!(
        doctor_check(&e, "state.file")["status"],
        json!("fail"),
        "{e}"
    );
    mcp_finish(p);
    assert_eq!(root.snapshot(), before, "MCP changed bytes");
}

#[test]
fn g8_corrupt_state_json() {
    g8_run(
        "g8c",
        b"{ \"schema_version\": 1, \"rev",
        "E_STATE_CORRUPT",
        8,
    );
    g8_run("g8z", b"", "E_STATE_CORRUPT", 8);
    g8_run(
        "g8u",
        br#"{"schema_version":1,"revision":0,"volumes":["volume1"],"shares":[],"extra":1}"#,
        "E_STATE_CORRUPT",
        8,
    );
}

#[test]
fn g8_newer_schema_version() {
    g8_run(
        "g8n",
        br#"{"schema_version":3,"revision":0,"volumes":[],"shares":[],"future":true}"#,
        "E_STATE_VERSION",
        8,
    );
}

// ---------------------------------------------------------------------------
// G9: --max-risk read
// ---------------------------------------------------------------------------

#[test]
fn g9_max_risk_read_hides_and_denies_writes() {
    let root = Root::with_shares("g9", 1);
    let before = root.snapshot();
    let mut p = root.mcp(&["--max-risk", "read"]);

    let names = tool_names(&mut p);
    assert!(!names.contains(&"nas_share_create".to_owned()), "{names:?}");
    assert!(names.contains(&"nas_share_list".to_owned()), "{names:?}");

    let e = mcp_create(&mut p, "sneaky");
    assert_eq!(e["ok"], json!(false), "{e}");
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    let e = mcp_call(
        &mut p,
        "nas_share_create",
        json!({"name": "sneaky", "volume": "volume1", "dry_run": true}),
    );
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");

    let l = mcp_call(&mut p, "nas_share_list", json!({}));
    assert_eq!(shares_of(&l), ["s1"]);
    mcp_finish(p);
    assert_eq!(root.snapshot(), before, "denied calls changed state");
}

// ---------------------------------------------------------------------------
// G11: audit gaps and audit-append failure
// ---------------------------------------------------------------------------

fn audit_evidence(env: &Value) -> Value {
    let c = doctor_check(env, "audit.gap");
    assert_eq!(c["status"], json!("warn"), "{c}");
    c["evidence"].clone()
}

#[test]
fn g11_truncated_last_audit_line() {
    let root = Root::with_shares("g11t", 3);
    let bytes = std::fs::read(root.audit()).unwrap();
    // Drop the trailing newline and half of the last line.
    let last_start = bytes[..bytes.len() - 1]
        .iter()
        .rposition(|b| *b == b'\n')
        .unwrap()
        + 1;
    let cut = last_start + (bytes.len() - last_start) / 2;
    std::fs::write(root.audit(), &bytes[..cut]).unwrap();
    let before = root.snapshot();

    let d = nas(&root.state(), &["doctor", "--json"]);
    assert_eq!(d.code, 20, "warn only: {}", d.env);
    let ev = audit_evidence(&d.env);
    assert_eq!(ev["state_revision"], json!(3));
    assert_eq!(ev["truncated_tail"], json!(true), "{ev}");
    assert_eq!(
        ev["missing_revisions"],
        json!([{"from": 3, "to": 3}]),
        "{ev}"
    );
    assert_eq!(ev["last_audit_revision"], json!(2), "{ev}");
    assert_eq!(root.snapshot(), before, "doctor is read-only");

    // Same finding through MCP.
    let mut p = root.mcp(&[]);
    let m = mcp_call(&mut p, "nas_doctor_run", json!({}));
    mcp_finish(p);
    assert_eq!(
        audit_evidence(&m)["missing_revisions"],
        ev["missing_revisions"]
    );
}

#[test]
fn g11_deleted_middle_audit_line() {
    let root = Root::with_shares("g11d", 4);
    let text = std::fs::read_to_string(root.audit()).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .filter(|l| !l.contains("\"revision\":2,") && !l.contains("\"revision\":2}"))
        .collect();
    assert_eq!(kept.len(), 4, "chain_start and commits 1, 3, 4");
    std::fs::write(root.audit(), kept.join("\n") + "\n").unwrap();

    // On a v2 chain a deleted line also breaks the hash chain: doctor fails
    // (`audit.chain`) and still reports the revision gap (`audit.gap`).
    let d = nas(&root.state(), &["doctor", "--json"]);
    assert_eq!(d.code, 21, "{}", d.env);
    let chain = doctor_check(&d.env, "audit.chain");
    assert_eq!(chain["status"], json!("fail"), "{chain}");
    let codes: Vec<&str> = chain["evidence"]["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .filter_map(|f| f["code"].as_str())
        .collect();
    assert!(codes.contains(&"prev_mismatch"), "{chain}");
    let ev = audit_evidence(&d.env);
    assert_eq!(ev["state_revision"], json!(4));
    assert_eq!(
        ev["missing_revisions"],
        json!([{"from": 2, "to": 2}]),
        "{ev}"
    );
    assert_eq!(ev["truncated_tail"], json!(false), "{ev}");

    // Two separate gaps are reported as two ranges.
    let text = std::fs::read_to_string(root.audit()).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .filter(|l| !l.contains("\"revision\":4,"))
        .collect();
    std::fs::write(root.audit(), kept.join("\n") + "\n").unwrap();
    let d = nas(&root.state(), &["doctor", "--json"]);
    let ev = audit_evidence(&d.env);
    assert_eq!(
        ev["missing_revisions"],
        json!([{"from": 2, "to": 2}, {"from": 4, "to": 4}]),
        "{ev}"
    );
}

fn assert_partial(env: &Value, revision: u64) {
    assert_eq!(env["ok"], json!(false), "{env}");
    let e = &env["error"];
    assert_eq!(e["code"], json!("E_PARTIAL"), "{env}");
    assert_eq!(e["retryable"], json!(false), "{env}");
    assert_eq!(e["details"]["committed"], json!(true), "{env}");
    assert_eq!(e["details"]["revision"], json!(revision), "{env}");
    assert!(e["details"]["request_id"].is_string(), "{env}");
}

#[test]
fn g11_audit_append_failure_is_e_partial_via_cli() {
    // The append fails after the state replacement (ADR-002 §9 / K16: the
    // mock's `audit_append` fault point, not a hand-made broken file).
    let root = Root::with_shares("g11pc", 1);

    let r = nas_env(
        &root.state(),
        &create_args_ref("half"),
        &[(FAULT, "audit_append")],
    );
    assert_eq!(r.code, 10, "{}", r.env);
    assert_partial(&r.env, 2);
    assert_eq!(r.env["data"], Value::Null);

    // The share really exists and the revision advanced.
    let l = nas(&root.state(), &["share", "list"]);
    assert_eq!(shares_of(&l.env), ["s1", "half"]);
    assert_eq!(l.env["meta"]["revision"], json!(2));

    // Retrying is a plain duplicate, not a second commit.
    let again = nas_create(&root.state(), "half");
    assert_eq!(again.err_code(), "E_ALREADY_EXISTS");

    // doctor can still run.
    let d = nas(&root.state(), &["doctor", "--json"]);
    assert!(d.code == 20 || d.code == 21, "{}", d.env);
}

#[test]
fn g11_audit_append_failure_is_e_partial_via_mcp() {
    let root = Root::with_shares("g11pm", 1);

    let mut p = spawn_mcp_env(&root.state(), &[], &[(FAULT, "audit_append")]);
    let e = mcp_create(&mut p, "half");
    assert_partial(&e, 2);
    let l = mcp_call(&mut p, "nas_share_list", json!({}));
    mcp_finish(p);
    assert_eq!(shares_of(&l), ["s1", "half"]);
}

// ---------------------------------------------------------------------------
// Fault injection (ADR-002 §9): NASONE_MOCK_FAULT=<point>[:once], read by the
// mock (C2-02) and only passed to the child process under test.
// ---------------------------------------------------------------------------

const FAULT: &str = "NASONE_MOCK_FAULT";

fn has_warning(env: &Value, code: &str) -> bool {
    env["warnings"]
        .as_array()
        .is_some_and(|w| w.iter().any(|x| x["code"] == json!(code)))
}

#[test]
fn fault_audit_append_is_e_partial_via_cli() {
    let root = Root::with_shares("fpc", 1);
    let r = nas_env(
        &root.state(),
        &create_args_ref("half"),
        &[(FAULT, "audit_append")],
    );
    assert_eq!(r.code, 10, "{}", r.env);
    assert_partial(&r.env, 2);
    assert!(has_warning(&r.env, "W_FAULT_INJECTION_ACTIVE"), "{}", r.env);
    // Without the variable the share exists and the revision advanced.
    let l = nas(&root.state(), &["share", "list"]);
    assert_eq!(shares_of(&l.env), ["s1", "half"]);
    assert!(!has_warning(&l.env, "W_FAULT_INJECTION_ACTIVE"));
}

#[test]
fn fault_audit_append_is_e_partial_via_mcp() {
    let root = Root::with_shares("fpm", 1);
    let mut p = spawn_mcp_env(&root.state(), &[], &[(FAULT, "audit_append")]);
    let e = mcp_create(&mut p, "half");
    assert_partial(&e, 2);
    assert!(has_warning(&e, "W_FAULT_INJECTION_ACTIVE"), "{e}");
    mcp_finish(p);
}

#[test]
fn fault_once_fires_only_for_the_first_matching_point() {
    let root = Root::with_shares("fonce", 0);
    let mut p = spawn_mcp_env(&root.state(), &[], &[(FAULT, "audit_append:once")]);
    assert_partial(&mcp_create(&mut p, "a"), 1);
    let second = mcp_create(&mut p, "b");
    assert_eq!(second["ok"], json!(true), "{second}");
    mcp_finish(p);
}

#[test]
fn fault_state_persist_leaves_state_bytes_unchanged() {
    let root = Root::with_shares("fsp", 1);
    let before = std::fs::read(root.state_json()).expect("state");
    let r = nas_env(
        &root.state(),
        &create_args_ref("x"),
        &[(FAULT, "state_persist")],
    );
    assert_ne!(r.code, 0, "{}", r.env);
    assert_ne!(r.err_code(), "E_PARTIAL", "{}", r.env);
    assert_eq!(std::fs::read(root.state_json()).expect("state"), before);
}

#[test]
fn fault_lock_busy_reports_e_busy() {
    let root = Root::with_shares("flb", 1);
    let r = nas_env(
        &root.state(),
        &create_args_ref("x"),
        &[(FAULT, "lock_busy")],
    );
    assert_eq!(r.err_code(), "E_BUSY", "{}", r.env);
}

#[test]
fn fault_unknown_point_is_e_validation() {
    let root = Root::with_shares("funk", 0);
    let r = nas_env(
        &root.state(),
        &["share", "list"],
        &[(FAULT, "no_such_point")],
    );
    assert_eq!(r.err_code(), "E_VALIDATION", "{}", r.env);
}

fn create_args_ref(name: &str) -> Vec<&str> {
    // Leaked on purpose: tiny, test-only, keeps the helper signature simple.
    let owned: Vec<&'static str> = create_args(name)
        .into_iter()
        .map(|s| &*Box::leak(s.into_boxed_str()))
        .collect();
    owned
}

#[test]
fn fault_warning_is_on_every_envelope_via_both_entries() {
    let root = Root::with_shares("fwarn", 1);
    let env = [(FAULT, "state_persist")];
    // A read that triggers no fault still carries the warning.
    let r = nas_env(&root.state(), &["share", "list"], &env);
    assert_eq!(r.code, 0, "{}", r.env);
    assert!(has_warning(&r.env, "W_FAULT_INJECTION_ACTIVE"), "{}", r.env);
    let mut p = spawn_mcp_env(&root.state(), &[], &env);
    let l = mcp_call(&mut p, "nas_share_list", json!({}));
    assert!(has_warning(&l, "W_FAULT_INJECTION_ACTIVE"), "{l}");
    mcp_finish(p);
    // A usage error never reaches the backend: no warning.
    let u = nas_env(&root.state(), &["no-such-command"], &env);
    assert!(
        !has_warning(&u.env, "W_FAULT_INJECTION_ACTIVE"),
        "{}",
        u.env
    );
}
