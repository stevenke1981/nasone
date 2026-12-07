//! X2-01b, ADR-002 section 10 gate H23: "every example of the three skills;
//! the high-risk examples run on an independent mock root with the test
//! approver" -> "matches the documentation".
//!
//! How it works. [`Doc`] reads `skills/<name>/SKILL.md`, extracts every
//! command line of its ```sh fences (`nas ...`, `nas-mcp ...`, `export ...`;
//! trailing `# comments` dropped) and every ```json / ```toml fence. A
//! scenario function per skill runs those lines, in the documented order,
//! against the real `nas` / `nas-mcp` (state dir injected, `<token>` replaced
//! by a real token) and asserts what the skill says happens. `take` fails if
//! the skill has no such line, and [`Doc::assert_complete`] fails if the skill
//! has an example (command line or config fence) the scenario never ran, so a
//! new or changed example breaks the gate until it is covered.
//!
//! The third skill, `nasone-users-permissions` (L2-08, being written in
//! parallel), is PENDING: see `users_permissions` and the ignored test. Adding
//! it is the one table line marked below plus the scenario body.

mod acc;

use std::path::{Path, PathBuf};

use acc::high::*;
use acc::ident::*;
use acc::{McpProc, Root, Run};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// The skills under test
// ---------------------------------------------------------------------------

type Scenario = fn(&mut Doc);

/// (skill directory, scenario). ADD A SKILL HERE.
const SKILLS: &[(&str, Scenario)] = &[
    ("nasone-basics", basics),
    ("nasone-shares", shares),
    // PENDING (L2-08): `skills/nasone-users-permissions/SKILL.md` is being
    // written in the l208b worktree. When it lands, fill `users_permissions`
    // below and delete the `#[ignore]` on its test; this line stays.
    ("nasone-users-permissions", users_permissions),
];

const PENDING_SKILL: &str = "nasone-users-permissions";

fn skills_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("skills")
}

// ---------------------------------------------------------------------------
// Reading a skill
// ---------------------------------------------------------------------------

struct Fence {
    lang: String,
    body: String,
    used: bool,
}

struct Doc {
    skill: &'static str,
    fences: Vec<Fence>,
    /// (command line, taken)
    lines: Vec<(String, bool)>,
}

/// One example command, ready to run.
#[derive(Clone)]
struct Line {
    argv: Vec<String>,
}

fn strip_comment(line: &str) -> &str {
    let (mut single, mut double) = (false, false);
    let mut prev_space = true;
    for (i, c) in line.char_indices() {
        match c {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            '#' if !single && !double && prev_space => return line[..i].trim_end(),
            _ => {}
        }
        prev_space = c.is_whitespace();
    }
    line.trim_end()
}

/// Shell-like split: single and double quotes group, nothing else is special.
fn split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut has = false;
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                has = true;
            }
            (None, c) if c.is_whitespace() => {
                if has || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    assert!(quote.is_none(), "unbalanced quote in {line:?}");
    if has || !cur.is_empty() {
        out.push(cur);
    }
    out
}

impl Doc {
    fn load(skill: &'static str) -> Doc {
        let path = skills_dir().join(skill).join("SKILL.md");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let mut fences = Vec::new();
        let mut lines = Vec::new();
        let mut cur: Option<(String, String)> = None;
        for l in text.lines() {
            let t = l.trim_start();
            if let Some(rest) = t.strip_prefix("```") {
                match cur.take() {
                    None => cur = Some((rest.trim().to_owned(), String::new())),
                    Some((lang, body)) => {
                        if lang == "sh" {
                            for c in body.lines() {
                                let c = strip_comment(c.trim());
                                if c.starts_with("nas ")
                                    || c.starts_with("nas-mcp ")
                                    || c.starts_with("export ")
                                {
                                    lines.push((c.to_owned(), false));
                                }
                            }
                        } else {
                            fences.push(Fence {
                                lang,
                                body,
                                used: false,
                            });
                        }
                    }
                }
            } else if let Some((_, body)) = cur.as_mut() {
                body.push_str(l);
                body.push('\n');
            }
        }
        assert!(cur.is_none(), "{skill}: unterminated code fence");
        Doc {
            skill,
            fences,
            lines,
        }
    }

    /// The documented command line `line`, marked as run.
    fn take(&mut self, line: &str) -> Line {
        let skill = self.skill;
        let slot = self
            .lines
            .iter_mut()
            .find(|(l, taken)| l == line && !*taken)
            .unwrap_or_else(|| panic!("{skill}: no (unused) example line {line:?}"));
        slot.1 = true;
        Line { argv: split(line) }
    }

    /// The `lang` fence whose body contains `needle`, marked as used.
    fn fence(&mut self, lang: &str, needle: &str) -> String {
        let skill = self.skill;
        let f = self
            .fences
            .iter_mut()
            .find(|f| f.lang == lang && !f.used && f.body.contains(needle))
            .unwrap_or_else(|| panic!("{skill}: no unused ```{lang} fence with {needle:?}"));
        f.used = true;
        f.body.clone()
    }

    /// A documented JSON output example (`...` marks the omitted rest).
    fn json_example(&mut self, needle: &str) -> Value {
        let body = self.fence("json", needle);
        let cleaned = body.trim().replace(",...}", "}");
        serde_json::from_str(&cleaned)
            .unwrap_or_else(|e| panic!("{}: example not JSON ({e}): {cleaned}", self.skill))
    }

    fn assert_complete(&self) {
        let missed: Vec<_> = self
            .lines
            .iter()
            .filter(|(_, t)| !t)
            .map(|(l, _)| l.as_str())
            .collect();
        assert!(
            missed.is_empty(),
            "{}: example commands the scenario never ran: {missed:#?}",
            self.skill
        );
        let missed: Vec<_> = self
            .fences
            .iter()
            .filter(|f| !f.used && matches!(f.lang.as_str(), "json" | "toml"))
            .map(|f| f.body.as_str())
            .collect();
        assert!(
            missed.is_empty(),
            "{}: config/output examples the scenario never checked: {missed:#?}",
            self.skill
        );
    }
}

impl Line {
    fn run(&self, state: &Path) -> Run {
        self.run_with(state, None)
    }

    /// With `<token>` replaced by `tok`.
    fn with_token(&self, state: &Path, tok: &str) -> Run {
        self.run_with(state, Some(tok))
    }

    fn run_with(&self, state: &Path, tok: Option<&str>) -> Run {
        assert_eq!(self.argv[0], "nas", "{:?}", self.argv);
        let args: Vec<String> = self.argv[1..]
            .iter()
            .map(|a| match tok {
                Some(t) if a == "<token>" => t.to_owned(),
                _ => a.clone(),
            })
            .collect();
        assert!(
            !args.iter().any(|a| a.contains('<')),
            "unreplaced placeholder in {args:?}"
        );
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        nas_io(state, &args, &[], None)
    }

    /// `nas-mcp ...` with the documented args, the state dir swapped in.
    fn spawn_mcp(&self, state: &Path) -> McpProc {
        assert_eq!(self.argv[0], "nas-mcp", "{:?}", self.argv);
        spawn_documented_mcp(&swap_state(&self.argv[1..], state))
    }
}

fn swap_state(args: &[String], state: &Path) -> Vec<String> {
    args.iter()
        .map(|a| {
            if a == "./nas-state" {
                state.display().to_string()
            } else {
                a.clone()
            }
        })
        .collect()
}

fn spawn_documented_mcp(args: &[String]) -> McpProc {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut p = McpProc::spawn(acc::mcp_exe().to_str().expect("utf-8"), &args);
    p.initialize();
    p
}

/// Plain `nas` with a state dir (for the claims that sit in prose, not in a
/// fence).
fn sh(state: &Path, args: &[&str]) -> Run {
    nas_io(state, args, &[], None)
}

/// `want` is a subset of `got`: every key of every object in `want` is in
/// `got` with a subset value; arrays and scalars must be equal.
fn subset(want: &Value, got: &Value) -> bool {
    match (want, got) {
        (Value::Object(w), Value::Object(g)) => w
            .iter()
            .all(|(k, v)| g.get(k).is_some_and(|x| subset(v, x))),
        _ => want == got,
    }
}

fn assert_example(want: &Value, run: &Run, what: &str) {
    assert!(
        subset(want, &run.env),
        "{what}: the documented example\n{want}\nis not matched by the real answer\n{}",
        run.env
    );
}

fn revision(r: &Run) -> u64 {
    r.env["meta"]["revision"].as_u64().expect("meta.revision")
}

fn tool_list(p: &mut McpProc) -> Vec<Value> {
    p.request("tools/list", json!({}))["result"]["tools"]
        .as_array()
        .expect("tools")
        .clone()
}

fn names_of(tools: &[Value]) -> Vec<String> {
    let mut v: Vec<String> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("name").to_owned())
        .collect();
    v.sort();
    v
}

fn has_destructive(tools: &[Value]) -> bool {
    tools
        .iter()
        .any(|t| t["annotations"]["destructiveHint"] == json!(true))
}

fn run_check(skill: &'static str, scenario: Scenario) {
    let mut doc = Doc::load(skill);
    scenario(&mut doc);
    doc.assert_complete();
}

// ---------------------------------------------------------------------------
// nasone-basics
// ---------------------------------------------------------------------------

fn basics(doc: &mut Doc) {
    let root = Root::new("h23basics");
    let st = root.state();

    // Setup: `export NASONE_STATE_DIR=...` is what `--state-dir` does.
    doc.take("export NASONE_STATE_DIR=./nas-state");
    let env_only = |args: &[&str]| -> Run {
        let out = std::process::Command::new(acc::nas_exe())
            .args(args)
            .env("NASONE_STATE_DIR", &st)
            .env_remove("NASONE_PROFILE")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("spawn nas");
        run_of(out)
    };
    // "Until then, read commands return E_NOT_INITIALIZED (exit 8), except
    // `nas system info`".
    let r = env_only(&["share", "list", "--json"]);
    assert_eq!(
        (r.code, r.err_code()),
        (8, "E_NOT_INITIALIZED"),
        "{}",
        r.env
    );
    assert_eq!(env_only(&["system", "info", "--json"]).code, 0);

    // The walkthrough.
    let r = doc.take("nas init --seed home-4bay --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["seed"], json!("home-4bay"), "{}", r.env);
    assert_eq!(r.env["api_version"], json!("nasone/v2-draft"));
    assert_eq!(root.schema(), 2, "a profile made by `nas init` is v2");
    // The env route reads the same profile.
    assert_eq!(env_only(&["share", "list", "--json"]).code, 0);
    let r = doc.take("nas system info --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["meta"]["simulated"], json!(true), "{}", r.env);
    let r = doc.take("nas share list --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    let rev0 = revision(&r);
    let r = doc
        .take("nas share create media --volume volume1 --dry-run --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["dry_run"], json!(true));
    assert!(r.env["plan"].is_object(), "{}", r.env);
    assert_eq!(r.env["data"], Value::Null, "{}", r.env);
    assert_eq!(root.share_names(), Vec::<String>::new(), "a preview wrote");
    let r = doc
        .take(r#"nas share create media --volume volume1 --description "Family photos" --json"#)
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["name"], json!("media"));
    assert_eq!(r.env["data"]["description"], json!("Family photos"));
    assert_eq!(revision(&r), rev0 + 1, "revision goes up by one");
    let r = doc.take("nas share list --json").run(&st);
    assert_eq!(acc::shares_of(&r.env), ["media"]);
    // `nas doctor` always exits 20 on the mock; fail is 0.
    let r = doc.take("nas doctor --json").run(&st);
    assert_eq!(r.code, 20, "{}", r.env);
    assert_eq!(r.env["data"]["summary"]["fail"], json!(0), "{}", r.env);
    let r = doc
        .take("nas doctor run --check state.file --json")
        .run(&st);
    assert!(matches!(r.code, 0 | 20), "{}", r.env);
    assert_eq!(r.env["data"]["summary"]["fail"], json!(0), "{}", r.env);
    // "repeating the create gives E_ALREADY_EXISTS (exit 4); a missing
    // volume gives E_NOT_FOUND (exit 3)".
    let r = sh(&st, &["share", "create", "media", "--volume", "volume1"]);
    assert_eq!((r.code, r.err_code()), (4, "E_ALREADY_EXISTS"), "{}", r.env);
    let r = sh(&st, &["share", "create", "x", "--volume", "volume9"]);
    assert_eq!((r.code, r.err_code()), (3, "E_NOT_FOUND"), "{}", r.env);
    // Input as one JSON object (and not mixed with field flags).
    let r = doc
        .take(r#"nas share create --input '{"name":"docs","volume":"volume1"}' --json"#)
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    let r = sh(&st, &["share", "create", "y", "--input", "{}"]);
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    // Golden rule 1: the discovery commands.
    for args in [
        &["help", "--json"][..],
        &["help", "share.create", "--json"],
        &["help", "agent", "--json"],
    ] {
        assert_eq!(sh(&st, args).code, 0, "{args:?}");
    }
    // The default profile (no config.toml): write yes, destructive no.
    assert!(!st.join("config.toml").exists());
    let r = sh(&st, &["share", "delete", "media", "--dry-run"]);
    assert_eq!(
        (r.code, r.err_code()),
        (5, "E_PERMISSION_DENIED"),
        "{}",
        r.env
    );
    assert_eq!(r.env["error"]["details"]["rule"], json!("profile.max_risk"));
    drop(root);

    basics_destructive(doc);
    basics_migrate(doc);
    basics_mcp(doc);
}

/// "Destructive and admin work: plan, approve, redeem" on a separate mock root.
fn basics_destructive(doc: &mut Doc) {
    let root = Root::v2("h23basics-hr", &["media"]);
    let st = root.state();
    let dry = doc.take("nas share delete media --dry-run --json");
    let redeem = doc.take("nas share delete media --confirm-token <token> --json");
    let verify = doc.take("nas audit verify --json");

    // No token at all.
    sh(&st, &["share", "delete", "media"])
        .assert_refused("E_CONFIRMATION_REQUIRED", "token_missing");
    // 1. Issue.
    let r = dry.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    let plan = &r.env["plan"];
    let c = plan["confirmation"].as_object().expect("confirmation");
    for k in ["token", "expires_at", "approve_command"] {
        assert!(c.contains_key(k), "plan.confirmation lacks {k}: {plan}");
    }
    assert_eq!(plan["data_loss"], json!("certain"), "{plan}");
    assert_eq!(
        plan["affected"],
        json!([{"id": "media", "kind": "share"}]),
        "{plan}"
    );
    let tok = r.token();
    assert_eq!(
        c["approve_command"],
        json!(format!("nas approve {tok}")),
        "approve_command is `nas approve <token>`"
    );
    // What is NOT approval: `nas approve` without a terminal, --yes,
    // NASONE_YES, piped answers, `approval` / `actor` in the input.
    sh(&st, &["approve", &tok]).assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    let base = ["share", "delete", "media", "--confirm-token", &tok];
    let mut with_yes = base.to_vec();
    with_yes.push("--yes");
    nas_io(&st, &with_yes, &[], None).assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    nas_io(&st, &base, &[("NASONE_YES", "1")], None)
        .assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    nas_io(&st, &base, &[], Some(b"media\nyes\n"))
        .assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    for field in ["approval", "actor"] {
        let input = json!({"name": "media", field: "human", "confirm_token": tok});
        let r = nas_io(
            &st,
            &["share", "delete", "--input", "-"],
            &[],
            Some(input.to_string().as_bytes()),
        );
        assert_eq!(
            (r.code, r.err_code()),
            (2, "E_VALIDATION"),
            "{field}: {}",
            r.env
        );
    }
    assert!(root.share_names().contains(&"media".to_owned()));
    // 2/3. Not approved yet: pending. A person approves (the test approver,
    // on this independent mock root); redeem.
    redeem
        .with_token(&st, &tok)
        .assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    approve_ok(&st, &tok);
    let r = redeem.with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(root.share_names(), Vec::<String>::new());
    // "A token is single-use".
    redeem
        .with_token(&st, &tok)
        .assert_refused("E_PLAN_INVALID", "replayed");

    // The table rows reachable without waiting: policy_changed.
    share_create(&st, "media");
    let t = dry.run(&st).token();
    root.config(&format!("{ADMIN}deny = [\"share.update\"]\n"));
    approve_ok(&st, &t);
    redeem
        .with_token(&st, &t)
        .assert_refused("E_PLAN_STALE", "policy_changed");
    root.config(ADMIN);

    // `nas audit verify`: `complete`, tail valid, exit 0.
    let v = verify.run(&st);
    assert_eq!(v.code, 0, "{}", v.env);
    assert_eq!(v.env["data"]["status"], json!("complete"), "{}", v.env);
    assert_eq!(v.env["data"]["tail"], json!("valid"), "{}", v.env);
    // "Every committed write, every approval and every refused request is
    // appended": the kinds are in the chain.
    let kinds = root.kinds();
    for k in ["chain_start", "commit", "approval", "refusal"] {
        assert!(kinds.contains(&k.to_owned()), "{k} missing: {kinds:?}");
    }
}

/// "State v2 and `nas migrate`".
fn basics_migrate(doc: &mut Doc) {
    let root = Root::new("h23basics-mig");
    root.init();
    let st = root.state();
    let want = doc.json_example(r#""capability":"cli.migrate""#);
    let m = doc.take("nas migrate --json");
    let r = m.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_example(&want, &r, "nas migrate");
    // "Running it again on a healthy v2 profile succeeds and changes nothing."
    let before = root.snapshot();
    let again = m.run(&st);
    assert_example(&want, &again, "nas migrate (again)");
    assert!(root.snapshot() == before, "migrate on v2 wrote");

    // "On a v1 profile: reads still work; every write and every v2-only
    // query returns E_STATE_VERSION (exit 8), details.direction = older".
    let v1 = Root::from_fixture("h23basics-v1", "media");
    let r = sh(&v1.state(), &["share", "list"]);
    assert_eq!(r.code, 0, "{}", r.env);
    let r = sh(
        &v1.state(),
        &["share", "create", "z", "--volume", "volume1"],
    );
    assert_eq!((r.code, r.err_code()), (8, "E_STATE_VERSION"), "{}", r.env);
    assert_eq!(r.env["error"]["details"]["direction"], json!("older"));
    let r = sh(&v1.state(), &["user", "list"]);
    assert_eq!((r.code, r.err_code()), (8, "E_STATE_VERSION"), "{}", r.env);
}

/// "Use from an MCP client".
fn basics_mcp(doc: &mut Doc) {
    let root = Root::v2("h23basics-mcp", &["media"]);
    let st = root.state();
    let read = doc.take("nas-mcp --state-dir ./nas-state --max-risk read");
    let write = doc.take("nas-mcp --state-dir ./nas-state --max-risk write");
    let destructive = doc.take("nas-mcp --state-dir ./nas-state --max-risk destructive");

    let mut p = read.spawn_mcp(&st);
    let tools = tool_list(&mut p);
    assert!(!tools.is_empty());
    assert!(
        tools
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == json!(true)),
        "read-only tools only: {:?}",
        names_of(&tools)
    );
    acc::mcp_finish(p);

    let mut p = write.spawn_mcp(&st);
    let w = tool_list(&mut p);
    let wn = names_of(&w);
    for t in ["nas_share_create", "nas_share_update"] {
        assert!(wn.contains(&t.to_owned()), "{t}: {wn:?}");
    }
    assert!(!has_destructive(&w), "write lists a high-risk tool: {wn:?}");
    acc::mcp_finish(p);
    // "(default)": no --max-risk is the same set.
    let mut p = spawn_documented_mcp(&["--state-dir".into(), st.display().to_string()]);
    assert_eq!(names_of(&tool_list(&mut p)), wn, "the default is `write`");
    acc::mcp_finish(p);

    let mut p = destructive.spawn_mcp(&st);
    let d = tool_list(&mut p);
    let delete = d
        .iter()
        .find(|t| t["name"] == json!("nas_share_delete"))
        .expect("nas_share_delete is listed under destructive");
    assert!(delete["inputSchema"]["properties"]["confirm_token"].is_object());
    assert!(delete["inputSchema"]["properties"]["dry_run"].is_object());
    // "Calling one anyway returns E_PERMISSION_DENIED" above the ceiling.
    assert!(!names_of(&d).contains(&"nas_group_delete".to_owned()));
    let e = acc::mcp_call(
        &mut p,
        "nas_group_delete",
        json!({"name": "x", "dry_run": true}),
    );
    assert_eq!(e["error"]["code"], json!("E_PERMISSION_DENIED"), "{e}");
    acc::mcp_finish(p);

    // The client configs name `nas-mcp` with the arguments the server takes.
    let json_cfg: Value =
        serde_json::from_str(&doc.fence("json", "mcpServers")).expect("Claude Code config");
    let srv = &json_cfg["mcpServers"]["nasone"];
    assert_eq!(srv["command"], json!("nas-mcp"));
    let json_args: Vec<String> = serde_json::from_value(srv["args"].clone()).expect("args");
    let toml = doc.fence("toml", "[mcp_servers.nasone]");
    assert!(toml.contains(r#"command = "nas-mcp""#), "{toml}");
    let args_line = toml
        .lines()
        .find_map(|l| l.strip_prefix("args = "))
        .expect("args line");
    let toml_args: Vec<String> = serde_json::from_str(args_line).expect("toml args");
    assert_eq!(json_args, toml_args, "the two configs agree");
    let mut p = spawn_documented_mcp(&swap_state(&json_args, &st));
    assert!(
        tool_list(&mut p)
            .iter()
            .all(|t| t["annotations"]["readOnlyHint"] == json!(true)),
        "the documented config is the read-only server"
    );
    acc::mcp_finish(p);
}

// ---------------------------------------------------------------------------
// nasone-shares
// ---------------------------------------------------------------------------

fn shares(doc: &mut Doc) {
    // Risk rules: the default profile refuses share.delete before any token.
    let root = Root::new("h23shares");
    root.init();
    let st = root.state();
    let denied_json = doc.json_example(r#""E_PERMISSION_DENIED""#);
    let r = doc.take("nas share delete media --dry-run --json").run(&st);
    assert_eq!(r.code, 5, "{}", r.env);
    assert_example(&denied_json, &r, "default profile refuses share.delete");

    // Create.
    let rev0 = root.revision();
    let create_dry =
        r#"nas share create media --volume volume1 --description "Family photos" --dry-run --json"#;
    let r = doc.take(create_dry).run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["dry_run"], json!(true));
    assert_eq!(r.env["plan"]["data_loss"], json!("none"), "{}", r.env);
    assert_eq!(r.env["plan"]["confirmation"], Value::Null, "{}", r.env);
    assert_eq!(root.revision(), rev0, "a dry-run wrote");
    let create = r#"nas share create media --volume volume1 --description "Family photos" --json"#;
    let r = doc.take(create).run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(
        r.env["data"],
        json!({"name": "media", "volume": "volume1", "description": "Family photos", "uid": 4}),
        "{}",
        r.env
    );
    assert_eq!(revision(&r), rev0 + 1);
    let r = doc.take("nas share get media --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["share"]["uid"], json!(4));
    assert_eq!(
        r.env["data"]["permissions"],
        json!({"deny": 0, "ro": 0, "rw": 0}),
        "share.get returns the permission summary"
    );
    // The error table.
    for (line, exit, code) in [
        (
            "nas share create media --volume volume1 --json",
            4,
            "E_ALREADY_EXISTS",
        ),
        (
            "nas share create media2 --volume volume9 --dry-run --json",
            3,
            "E_NOT_FOUND",
        ),
        (
            "nas share create CON --volume volume1 --dry-run --json",
            2,
            "E_VALIDATION",
        ),
    ] {
        let r = doc.take(line).run(&st);
        assert_eq!((r.code, r.err_code()), (exit, code), "{line}: {}", r.env);
    }
    // "names compare case-insensitively".
    let r = sh(&st, &["share", "create", "MEDIA", "--volume", "volume1"]);
    assert_eq!(r.err_code(), "E_ALREADY_EXISTS", "{}", r.env);

    // Update and idempotency.
    let update = r#"nas share update media --description "Family photos and videos" --json"#;
    let first = doc.take(update).run(&st);
    assert_eq!(first.code, 0, "{}", first.env);
    let again = doc.take(update).run(&st);
    assert_eq!(again.code, 0, "{}", again.env);
    assert_eq!(revision(&first), rev0 + 2, "the first update commits");
    assert_eq!(
        revision(&again),
        revision(&first),
        "the same value again writes nothing"
    );
    let r = doc
        .take(r#"nas share update --input '{"name":"media","description":null}' --json"#)
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    let g = sh(&st, &["share", "get", "media"]);
    assert_eq!(
        g.env["data"]["share"]["description"],
        Value::Null,
        "{}",
        g.env
    );
    // `description` is required (missing_field); --input cannot mix with flags.
    let r = sh(&st, &["share", "update", "media"]);
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    assert_eq!(r.env["error"]["details"]["reason"], json!("missing_field"));
    let r = sh(
        &st,
        &[
            "share",
            "update",
            "media",
            "--description",
            "x",
            "--input",
            r#"{"name":"media"}"#,
        ],
    );
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    assert_eq!(
        r.env["error"]["details"]["reason"],
        json!("input_with_flags")
    );

    // Get and list.
    let r = doc.take("nas share list --json").run(&st);
    assert_eq!(acc::shares_of(&r.env), ["media"]);
    let r = doc.take("nas share get media --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    let r = doc.take("nas share get nosuch --json").run(&st);
    assert_eq!((r.code, r.err_code()), (3, "E_NOT_FOUND"), "{}", r.env);
    drop(root);

    shares_delete(doc);
    shares_stale(doc);
    shares_mcp(doc);
}

/// "Delete: plan, approve, redeem" on a separate mock root, with the policy
/// file the skill shows.
fn shares_delete(doc: &mut Doc) {
    let root = Root::new("h23shares-del");
    root.init();
    let st = root.state();
    // The user's policy file, exactly as printed (minus its comment line).
    let toml = doc.fence("toml", "max_risk = \"destructive\"");
    let policy: String = toml
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    root.config(&policy);
    share_create(&st, "media");
    let rev = root.revision();

    let dry = doc.take("nas share delete media --dry-run --json");
    let redeem = doc.take("nas share delete media --confirm-token <token> --json");
    // Step 4 shows the same command again.
    let redeem_again = doc.take("nas share delete media --confirm-token <token> --json");
    let get = doc.take("nas share get media --json");
    let verify = doc.take("nas audit verify --json");
    let ok_json = doc.json_example(r#""data":{"name":"media","uid":4}"#);

    let r = dry.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["plan"]["data_loss"], json!("certain"), "{}", r.env);
    assert_eq!(r.env["plan"]["reversible"], json!(false), "{}", r.env);
    let tok = r.token();
    // Step 2: redeem before approval.
    let r = redeem.with_token(&st, &tok);
    assert_eq!(
        (r.code, r.err_code()),
        (6, "E_CONFIRMATION_REQUIRED"),
        "{}",
        r.env
    );
    assert_eq!(r.reason(), "approval_pending");
    // Step 3: "at their own terminal ... `nas approve <token>`" (the test
    // approver); `nas approve` without a terminal answers
    // E_CONFIRMATION_REQUIRED.
    let a = sh(&st, &["approve", &tok]);
    assert_eq!(
        (a.code, a.err_code()),
        (6, "E_CONFIRMATION_REQUIRED"),
        "{}",
        a.env
    );
    approve_ok(&st, &tok);
    // Step 4.
    let r = redeem_again.with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_example(&ok_json, &r, "share delete redeem");
    assert_eq!(
        revision(&r),
        rev + 2,
        "approval + delete: the revision goes up by two"
    );
    // Step 5: replay.
    let r = redeem.with_token(&st, &tok);
    assert_eq!((r.code, r.err_code()), (6, "E_PLAN_INVALID"), "{}", r.env);
    assert_eq!(r.reason(), "replayed");
    let r = get.run(&st);
    assert_eq!((r.code, r.err_code()), (3, "E_NOT_FOUND"), "{}", r.env);
    let r = verify.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["tail"], json!("valid"), "{}", r.env);
    let kinds = root.kinds();
    assert!(kinds.contains(&"approval".to_owned()) && kinds.contains(&"commit".to_owned()));

    // "It removes the share's permission entries with the share." (Granting
    // an entry is admin work: the user widens the policy for this part.)
    root.config(ADMIN);
    share_create(&st, "media");
    user_create(&st, "alice");
    perm_set(&st, "media", "user", "alice", "rw");
    let d = dry.run(&st);
    let t = d.token();
    let removes = payload_of(&t)["summary"]["removes"].clone();
    assert_eq!(removes.as_array().map(Vec::len), Some(1), "{removes}");
    approve_ok(&st, &t);
    assert_eq!(redeem.with_token(&st, &t).code, 0);
    let r = sh(&st, &["share", "permission", "get", "media"]);
    assert_eq!(r.code, 3, "{}", r.env);
}

/// "Stale and invalid plans", with the skill's own real example.
fn shares_stale(doc: &mut Doc) {
    let root = Root::v2("h23shares-stale", &["media"]);
    let st = root.state();
    let want = doc.json_example(r#""E_PLAN_STALE""#);
    let tok = cmd(&["share", "delete", "media"]).issue(&st);
    let u = sh(
        &st,
        &[
            "share",
            "update",
            "media",
            "--description",
            "changed after plan",
        ],
    );
    assert_eq!(u.code, 0, "{}", u.env);
    approve_ok(&st, &tok);
    let r = sh(&st, &["share", "delete", "media", "--confirm-token", &tok]);
    assert_eq!(r.code, 6, "{}", r.env);
    assert_example(&want, &r, "state_changed example");
    // `input`: "the arguments differ from the dry-run, for example another
    // share name".
    share_create(&st, "other");
    let t = cmd(&["share", "delete", "other"]).ready(&st);
    let r = sh(&st, &["share", "delete", "media", "--confirm-token", &t]);
    r.assert_refused("E_PLAN_INVALID", "input");
}

/// The MCP section of nasone-shares.
fn shares_mcp(doc: &mut Doc) {
    let root = Root::v2("h23shares-mcp", &["media"]);
    let st = root.state();
    let line = doc.take("nas-mcp --state-dir ./nas-state --max-risk destructive");
    let mut p = line.spawn_mcp(&st);
    assert!(names_of(&tool_list(&mut p)).contains(&"nas_share_delete".to_owned()));
    // 1. dry-run; 2. person approves; 3. confirm_token: pending before, ok after.
    let tok = mcp_issue(&mut p, "media");
    let e = mcp_redeem(&mut p, "media", &tok);
    assert_refused(&e, "E_CONFIRMATION_REQUIRED", "approval_pending");
    approve_ok(&st, &tok);
    let e = mcp_redeem(&mut p, "media", &tok);
    assert_eq!(e["ok"], json!(true), "{e}");
    assert_eq!(root.share_names(), Vec::<String>::new());
    acc::mcp_finish(p);
    // Default ceiling: the tool is not listed.
    let mut p = spawn_documented_mcp(&["--state-dir".into(), st.display().to_string()]);
    assert!(!names_of(&tool_list(&mut p)).contains(&"nas_share_delete".to_owned()));
    acc::mcp_finish(p);
}

// ---------------------------------------------------------------------------
// nasone-users-permissions: PENDING (L2-08, being written in l208b)
// ---------------------------------------------------------------------------

/// PENDING. Replace this body with the scenario for
/// `skills/nasone-users-permissions/SKILL.md` once it exists: `doc.take(..)`
/// each example line, run it, assert what the skill says (see `shares_delete`
/// above for the pattern, and `acc::ident` for user / group / permission
/// helpers; H19 in `h_access.rs` already exercises every capability the skill
/// covers).
fn users_permissions(_doc: &mut Doc) {
    panic!(
        "PENDING: nasone-users-permissions has no scenario yet; write it with the skill (L2-08)"
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn h23_nasone_basics_every_example_matches_the_product() {
    run_check("nasone-basics", basics);
}

#[test]
fn h23_nasone_shares_every_example_matches_the_product() {
    run_check("nasone-shares", shares);
}

#[test]
#[ignore = "pending: skills/nasone-users-permissions/SKILL.md (L2-08, written in parallel in the l208b worktree) does not exist on this branch; write `users_permissions` and remove this ignore"]
fn h23_nasone_users_permissions_every_example_matches_the_product() {
    let (name, scenario) = SKILLS
        .iter()
        .find(|(n, _)| *n == PENDING_SKILL)
        .expect("listed in SKILLS");
    run_check(name, *scenario);
}

#[test]
fn h23_every_skill_on_disk_is_in_the_table_and_the_table_has_no_phantoms() {
    let on_disk: Vec<String> = std::fs::read_dir(skills_dir())
        .expect("skills dir")
        .flatten()
        .filter(|e| e.path().join("SKILL.md").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    for d in &on_disk {
        assert!(
            SKILLS.iter().any(|(n, _)| n == d),
            "skills/{d} has no H23 scenario in SKILLS"
        );
    }
    for (n, _) in SKILLS {
        assert!(
            *n == PENDING_SKILL || on_disk.iter().any(|d| d == n),
            "SKILLS lists {n}, which is not on disk"
        );
    }
}

/// ADR-002 section 1: "must appear verbatim in `nas help agent`, in the
/// high-risk help and in the three skills".
#[test]
fn h23_the_section_1_limits_appear_verbatim_in_every_skill_and_in_nas_help() {
    let adr = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("docs")
            .join("design")
            .join("ADR-002-batch2.md"),
    )
    .expect("ADR-002");
    let section: Vec<String> = adr
        .lines()
        .skip_while(|l| !l.starts_with("## 1. "))
        .skip(1)
        .take_while(|l| !l.starts_with("## 2. "))
        .map(|l| l.trim_end().to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    assert!(section.len() >= 7, "{section:?}");
    for (skill, _) in SKILLS {
        let path = skills_dir().join(skill).join("SKILL.md");
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue; // the pending skill: checked once it exists
        };
        let text = text.replace("\r\n", "\n");
        for l in &section {
            assert!(
                text.contains(l.as_str()),
                "{skill} does not carry the ADR section 1 line verbatim: {l}"
            );
        }
    }
    let root = Root::new("h23lim");
    root.init();
    let r = sh(&root.state(), &["help", "agent", "--json"]);
    let limits = r.env["data"]["limits"]
        .as_str()
        .expect("limits")
        .replace("**", "");
    for l in section.iter().filter(|l| l.starts_with("- ")) {
        let bare = l.trim_start_matches("- ").replace("**", "");
        assert!(limits.contains(&bare), "`nas help agent` lacks: {bare}");
    }
}
