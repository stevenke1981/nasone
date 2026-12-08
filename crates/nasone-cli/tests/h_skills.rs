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
//! Adding a skill is one line in [`SKILLS`] plus its scenario function.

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
    ("nasone-users-permissions", users_permissions),
    ("nasone-storage", storage),
];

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
    /// The whole SKILL.md, for claims that sit in prose or tables.
    text: String,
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
            text: text.replace("\r\n", "\n"),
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

    /// A line that ends in `< <file>`: the redirection is dropped and
    /// `stdin` is what the file would hold.
    fn run_stdin(&self, state: &Path, tok: Option<&str>, stdin: &[u8]) -> Run {
        let n = self.argv.len();
        assert!(
            n > 2 && self.argv[n - 2] == "<",
            "no `< file` redirection in {:?}",
            self.argv
        );
        Line {
            argv: self.argv[..n - 2].to_vec(),
        }
        .exec(state, tok, Some(stdin))
    }

    fn run_with(&self, state: &Path, tok: Option<&str>) -> Run {
        self.exec(state, tok, None)
    }

    fn exec(&self, state: &Path, tok: Option<&str>, stdin: Option<&[u8]>) -> Run {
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
        nas_io(state, &args, &[], stdin)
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
    assert_eq!(
        root.schema(),
        CURRENT_SCHEMA,
        "a profile made by `nas init` is v3"
    );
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
    basics_jobs(doc);
}

/// "Destructive and admin work: plan, approve, redeem" on a separate mock root.
fn basics_destructive(doc: &mut Doc) {
    let root = Root::current("h23basics-hr", &["media"]);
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

/// "Jobs: start, observe, settle, cancel": the four Job examples. A SMART
/// test (not shown in this skill) supplies job 10 on the default seed.
fn basics_jobs(doc: &mut Doc) {
    let root = Root::new("h23basics-jobs");
    root.init();
    let st = root.state();
    let start = nas_io(
        &st,
        &[
            "storage", "smart", "test", "disk1", "--kind", "short", "--json",
        ],
        JOB_1S,
        None,
    );
    assert_eq!(start.code, 0, "{}", start.env);
    assert_eq!(start.env["data"]["job"]["id"], json!(10), "{}", start.env);

    let list = doc.take("nas job list --json").run(&st);
    assert_eq!(list.env["data"]["jobs"][0]["id"], json!(10), "{}", list.env);
    let all = doc.take("nas job list --state all --json").run(&st);
    assert_eq!(all.env["data"]["jobs"][0]["id"], json!(10), "{}", all.env);
    let get = doc.take("nas job get 10 --json").run(&st);
    assert_eq!(
        get.env["data"]["job"]["phase"],
        json!("running"),
        "{}",
        get.env
    );
    let wait = doc.take("nas job wait 10 --timeout 60 --json").run(&st);
    assert_eq!(wait.code, 0, "{}", wait.env);
    assert_eq!(
        wait.env["data"]["job"]["phase"],
        json!("succeeded"),
        "{}",
        wait.env
    );
}

/// "State versions and `nas migrate`".
fn basics_migrate(doc: &mut Doc) {
    let root = Root::new("h23basics-mig");
    root.init();
    let st = root.state();
    let want = doc.json_example(r#""capability":"cli.migrate""#);
    let m = doc.take("nas migrate --json");
    let r = m.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_example(&want, &r, "nas migrate");
    // "Running it again on a healthy v3 profile succeeds and changes nothing."
    let before = root.snapshot();
    let again = m.run(&st);
    assert_example(&want, &again, "nas migrate (again)");
    assert!(root.snapshot() == before, "migrate on v3 wrote");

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
    let root = Root::current("h23basics-mcp", &["media"]);
    let st = root.state();
    let read = doc.take("nas-mcp --state-dir ./nas-state --max-risk read");
    let write = doc.take("nas-mcp --state-dir ./nas-state --max-risk write");
    let destructive = doc.take("nas-mcp --state-dir ./nas-state --max-risk destructive");
    let admin = doc.take("nas-mcp --state-dir ./nas-state --max-risk admin");

    // The per-ceiling table: counts and the tools each ceiling adds.
    let mut lower: Vec<String> = Vec::new();
    for (line, ceiling, count, adds) in [
        (
            &read,
            "read",
            20,
            &[
                "system.info",
                "share.list",
                "share.get",
                "user.list",
                "user.get",
                "group.list",
                "group.get",
                "share.permission.get",
                "share.permission.effective",
                "audit.verify",
                "doctor.run",
                // ADR-003 §8, M3-1: the storage queries and the Job queries.
                "storage.disk.list",
                "storage.disk.get",
                "storage.smart.get",
                "storage.pool.list",
                "storage.pool.get",
                "storage.volume.list",
                "storage.volume.get",
                "job.list",
                "job.get",
            ][..],
        ),
        (
            &write,
            "write",
            28,
            &[
                "share.create",
                "share.update",
                "user.create",
                "group.create",
                // ADR-003 §8, M3-1.
                "storage.smart.test",
                // ADR-003 §8, M3-2.
                "storage.volume.create",
                "job.settle",
                "job.cancel",
            ],
        ),
        (
            &destructive,
            "destructive",
            34,
            &[
                "share.delete",
                "user.delete",
                // ADR-003 §8, M3-2.
                "storage.pool.create",
                "storage.pool.delete",
                "storage.pool.repair",
                "storage.volume.delete",
            ],
        ),
        (
            &admin,
            "admin",
            38,
            &[
                "group.delete",
                "group.member.add",
                "group.member.remove",
                "share.permission.set",
            ],
        ),
    ] {
        let mut p = line.spawn_mcp(&st);
        let names = names_of(&tool_list(&mut p));
        acc::mcp_finish(p);
        assert_eq!(names.len(), count, "{ceiling}: {names:?}");
        let mut want: Vec<String> = lower
            .iter()
            .cloned()
            .chain(adds.iter().map(|c| format!("nas_{}", c.replace('.', "_"))))
            .collect();
        want.sort();
        assert_eq!(names, want, "{ceiling}");
        assert!(
            !names.contains(&"nas_user_password_set".to_owned()),
            "{ceiling}: a secret capability is listed"
        );
        let row = format!(
            "| `{ceiling}` | {count} | {} |",
            adds.iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        assert!(doc.text.contains(&row), "the skill lacks the row {row}");
        lower = names;
    }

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
    // uid 10: the v3 `home-4bay` seed gives uids 4..=9 to its disks, pool and
    // volume (ADR-003 §4.4; §8 allows the seed content as a difference).
    assert_eq!(
        r.env["data"],
        json!({"name": "media", "volume": "volume1", "description": "Family photos", "uid": 10}),
        "{}",
        r.env
    );
    assert_eq!(revision(&r), rev0 + 1);
    let r = doc.take("nas share get media --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["share"]["uid"], json!(10));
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
    let ok_json = doc.json_example(r#""data":{"name":"media","uid":10}"#);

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
    let root = Root::current("h23shares-stale", &["media"]);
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
    let root = Root::current("h23shares-mcp", &["media"]);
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
// nasone-users-permissions
// ---------------------------------------------------------------------------

fn users_permissions(doc: &mut Doc) {
    up_default_profile(doc);
    up_walkthrough(doc);
    up_passwords(doc);
    up_mcp(doc);
}

/// `plan.steps[i].description`.
fn step(r: &Run, i: usize) -> &str {
    r.env["plan"]["steps"][i]["description"]
        .as_str()
        .unwrap_or_else(|| panic!("no plan.steps[{i}]: {}", r.env))
}

fn last_kind(root: &Root) -> String {
    root.kinds().pop().expect("an audit line")
}

/// "Against [the default profile], admin and destructive dry-runs are refused
/// before any token exists".
fn up_default_profile(doc: &mut Doc) {
    let root = Root::new("h23up-def");
    root.init();
    let st = root.state();
    assert!(!st.join("config.toml").exists());
    let before = root.files();
    for line in [
        "nas share permission set media --access rw --principal alice --principal-kind user --dry-run --json",
        "nas user delete alice --dry-run --json",
    ] {
        let r = doc.take(line).run(&st);
        assert_eq!(
            (r.code, r.err_code()),
            (5, "E_PERMISSION_DENIED"),
            "{line}: {}",
            r.env
        );
        assert_eq!(r.env["error"]["details"]["rule"], json!("profile.max_risk"));
        assert_eq!(r.env["plan"], Value::Null, "{}", r.env);
    }
    assert!(root.files() == before, "a refused dry-run wrote");
}

/// Read, create, permissions, membership, effective access, delete, on one
/// admin mock root in the order the skill's numbers (uids, revisions) assume.
#[allow(clippy::too_many_lines)]
fn up_walkthrough(doc: &mut Doc) {
    let root = Root::current("h23up", &[]);
    let st = root.state();
    let set_args = |share: &str, kind: &str, who: &str, access: &str| -> Vec<String> {
        [
            "share",
            "permission",
            "set",
            share,
            "--access",
            access,
            "--principal",
            who,
            "--principal-kind",
            kind,
        ]
        .map(str::to_owned)
        .to_vec()
    };
    let redeem_set = |args: &[String], tok: &str| -> Run {
        let mut a: Vec<&str> = args.iter().map(String::as_str).collect();
        a.extend_from_slice(&["--confirm-token", tok, "--json"]);
        sh(&st, &a)
    };
    let effective = || -> Value {
        get_data(
            &st,
            &[
                "share",
                "permission",
                "effective",
                "media",
                "--user",
                "alice",
            ],
        )
    };

    // "Real outputs on a seeded state": one fence, one output per line.
    let reads: Vec<Value> = doc
        .fence("json", r#""capability":"user.list""#)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_str(&l.replace(",...}", "}")).expect("read example"))
        .collect();
    assert_eq!(reads.len(), 3, "{reads:?}");

    // Read.
    let r = doc.take("nas user list --json").run(&st);
    assert_example(&reads[0], &r, "user list");
    assert_eq!(revision(&r), 0, "{}", r.env);
    let r = doc.take("nas user get admin --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["uid"], json!(1), "{}", r.env);
    let r = doc.take("nas group list --json").run(&st);
    assert_example(&reads[1], &r, "group list");
    let r = doc.take("nas group get administrators --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["uid"], json!(2), "{}", r.env);
    // Unknown names.
    for (args, msg) in [
        (&["user", "get", "ghost"][..], "User ghost does not exist."),
        (
            &["group", "get", "nosuch"][..],
            "Group nosuch does not exist.",
        ),
        (
            &["share", "permission", "get", "nosuch"][..],
            "Share `nosuch` does not exist.",
        ),
    ] {
        let r = sh(&st, args);
        assert_eq!((r.code, r.err_code()), (3, "E_NOT_FOUND"), "{}", r.env);
        assert_eq!(r.env["error"]["message"], json!(msg), "{}", r.env);
    }

    // Create users and groups (the table).
    let r = doc
        .take("nas user create alice --description Alice --dry-run --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["dry_run"], json!(true));
    assert_eq!(
        r.env["plan"]["affected"],
        json!([{"id": "alice", "kind": "user"}])
    );
    assert_eq!(r.env["plan"]["data_loss"], json!("none"));
    assert_eq!(r.env["plan"]["confirmation"], Value::Null);
    let r = doc
        .take("nas user create alice --description Alice --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["uid"], json!(10), "{}", r.env);
    assert_eq!(r.env["data"]["password_set"], json!(false), "{}", r.env);
    assert_eq!(revision(&r), 1, "meta.revision goes from 0 to 1");
    let r = doc.take("nas user create alice --json").run(&st);
    assert_eq!((r.code, r.err_code()), (4, "E_ALREADY_EXISTS"), "{}", r.env);
    let r = doc.take("nas user create CON --dry-run --json").run(&st);
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    assert_eq!(r.reason(), "invalid_value", "{}", r.env);
    let r = doc
        .take("nas group create editors --description Editors --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["uid"], json!(11), "{}", r.env);
    assert_eq!(r.env["data"]["members"], json!([]), "{}", r.env);
    share_create(&st, "media");
    let r = doc.take("nas share permission get media --json").run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["permissions"], json!([]), "{}", r.env);
    assert_eq!(r.env["data"]["share_uid"], json!(12), "{}", r.env);
    let r = doc
        .take("nas share permission effective media --user alice --json")
        .run(&st);
    assert_example(&reads[2], &r, "effective access");

    // Share permissions: set.
    let r = doc
        .take("nas share permission set media --access rw --principal alice --principal-kind user --dry-run --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(
        r.env["plan"]["affected"],
        json!([{"id": "media/user/alice", "kind": "permission"}])
    );
    assert_eq!(r.env["plan"]["data_loss"], json!("none"));
    assert_eq!(step(&r, 0), "Set user alice on media from none to rw.");
    let tok = r.token();
    approve_ok(&st, &tok);
    let r = redeem_set(&set_args("media", "user", "alice", "rw"), &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(
        r.env["data"],
        json!({"access": "rw", "name": "media", "principal": "alice",
               "principal_kind": "user", "principal_uid": 10, "share_uid": 12}),
        "{}",
        r.env
    );

    // "No-change plans still need approval", and a confirmed no-change
    // redeem commits, raises the revision and spends the token.
    let entries = get_data(&st, &["share", "permission", "get", "media"]);
    let same = perm("media", "user", "alice", "rw");
    let d = same.dry(&st);
    assert_eq!(d.code, 0, "{}", d.env);
    assert_eq!(d.env["plan"]["affected"], json!([]), "{}", d.env);
    assert_eq!(d.env["plan"]["steps"], json!([]), "{}", d.env);
    assert!(d.env["plan"]["confirmation"].is_object(), "{}", d.env);
    let rev = root.revision();
    let tok = d.token();
    approve_ok(&st, &tok);
    assert_eq!(root.revision(), rev + 1, "the approval raises the revision");
    let lines = root.audit_lines().len();
    let r = same.redeem(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(revision(&r), rev + 2, "and the no-change redeem once more");
    assert_eq!(root.audit_lines().len(), lines + 1);
    assert_eq!(last_kind(&root), "commit");
    assert_eq!(
        get_data(&st, &["share", "permission", "get", "media"]),
        entries
    );
    let again = same.redeem(&st, &tok);
    again.assert_refused("E_PLAN_INVALID", "replayed");
    assert_eq!(again.code, 6);
    assert_eq!(root.revision(), rev + 2, "a replay commits nothing");

    // Group membership over the CLI.
    let add_dry = doc.take("nas group member add editors alice --dry-run --json");
    let add = doc.take("nas group member add editors alice --confirm-token <token> --json");
    let add_ok = doc.json_example(r#""capability":"group.member.add""#);
    let r = add_dry.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(
        r.env["plan"]["affected"],
        json!([{"id": "editors/alice", "kind": "membership"}])
    );
    assert_eq!(r.env["plan"]["data_loss"], json!("none"));
    assert_eq!(r.env["plan"]["reversible"], json!(true));
    assert_eq!(
        step(&r, 0),
        "Add alice to editors. This can change their access."
    );
    let tok = r.token();
    approve_ok(&st, &tok);
    let r = add.with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_example(&add_ok, &r, "group member add");
    assert_eq!(group_members(&st, "editors"), vec![10]);
    add.with_token(&st, &tok)
        .assert_refused("E_PLAN_INVALID", "replayed");
    // Already a member: a no-change plan that still needs approval and
    // still spends its token.
    let d = add_dry.run(&st);
    assert_eq!(d.env["plan"]["affected"], json!([]), "{}", d.env);
    let tok = d.token();
    let rev = root.revision();
    approve_ok(&st, &tok);
    let r = add.with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(revision(&r), rev + 2, "{}", r.env);
    add.with_token(&st, &tok)
        .assert_refused("E_PLAN_INVALID", "replayed");
    // Errors.
    let r = sh(
        &st,
        &["group", "member", "add", "editors", "ghost", "--dry-run"],
    );
    assert_eq!((r.code, r.err_code()), (3, "E_NOT_FOUND"), "{}", r.env);
    assert_eq!(
        r.env["error"]["message"],
        json!("User ghost does not exist.")
    );
    let r = sh(&st, &["group", "member", "add", "editors", "--dry-run"]);
    assert_eq!((r.code, r.err_code()), (2, "E_VALIDATION"), "{}", r.env);
    assert_eq!(r.reason(), "missing_field", "{}", r.env);
    assert_eq!(
        r.env["error"]["details"]["field"],
        json!("user"),
        "{}",
        r.env
    );

    // Effective access: the four rows of the skill's table.
    let e = effective();
    assert_eq!(
        (&e["access"], &e["reason"]),
        (&json!("rw"), &json!("matching_rw")),
        "{e}"
    );
    assert_eq!(e["basis"].as_array().map(Vec::len), Some(1), "{e}");
    perm_set(&st, "media", "group", "editors", "rw");
    let e = effective();
    assert_eq!(
        (&e["access"], &e["reason"]),
        (&json!("rw"), &json!("matching_rw")),
        "{e}"
    );
    assert_eq!(e["basis"].as_array().map(Vec::len), Some(2), "{e}");
    perm_set(&st, "media", "group", "editors", "deny");
    let e = effective();
    assert_eq!(
        (&e["access"], &e["reason"]),
        (&json!("none"), &json!("matching_deny")),
        "{e}"
    );
    assert_eq!(e["basis"].as_array().map(Vec::len), Some(2), "{e}");
    // Removing an entry is `--access none` (here the group's deny).
    let r = doc
        .take("nas share permission set media --access none --principal editors --principal-kind group --dry-run --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(
        step(&r, 0),
        "Remove the deny permission for group editors on media. Removing this deny entry can grant access."
    );
    let tok = r.token();
    approve_ok(&st, &tok);
    let r = redeem_set(&set_args("media", "group", "editors", "none"), &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    let e = effective();
    assert_eq!(
        (&e["access"], &e["reason"]),
        (&json!("rw"), &json!("matching_rw")),
        "{e}"
    );
    assert_eq!(e["basis"].as_array().map(Vec::len), Some(1), "{e}");

    // Membership: remove, over the CLI.
    let rm_dry = doc.take("nas group member remove editors alice --dry-run --json");
    let rm = doc.take("nas group member remove editors alice --confirm-token <token> --json");
    let rm_ok = doc.json_example(r#""capability":"group.member.remove""#);
    let r = rm_dry.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(
        r.env["plan"]["affected"],
        json!([{"id": "editors/alice", "kind": "membership"}])
    );
    assert_eq!(
        step(&r, 0),
        "Remove alice from editors. Leaving a group with a deny entry can grant access."
    );
    let tok = r.token();
    approve_ok(&st, &tok);
    let r = rm.with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_example(&rm_ok, &r, "group member remove");
    assert_eq!(group_members(&st, "editors"), Vec::<u64>::new());
    // Back in, for the delete example ("a member of editors").
    cmd(&["group", "member", "add", "editors", "alice"]).flow_ok(&st);

    // Delete a user: plan, approve, redeem.
    let del_dry = doc.take("nas user delete alice --dry-run --json");
    let del_pending = doc.take("nas user delete alice --confirm-token <token> --json");
    let del = doc.take("nas user delete alice --confirm-token <token> --json");
    let want_plan = doc.json_example(r#""capability":"user.delete","dry_run":true"#);
    let want_ok = doc.json_example(r#""capability":"user.delete","data""#);
    let r = del_dry.run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    let (got, want) = (&r.env["plan"], &want_plan["plan"]);
    for k in ["affected", "data_loss", "reversible"] {
        assert_eq!(got[k], want[k], "plan.{k}: {got}");
    }
    let actions = |steps: &Value| -> Vec<Value> {
        steps
            .as_array()
            .expect("steps")
            .iter()
            .map(|s| s["action"].clone())
            .collect()
    };
    assert_eq!(actions(&got["steps"]), actions(&want["steps"]), "{got}");
    let tok = r.token();
    assert_eq!(
        got["confirmation"]["approve_command"],
        json!(format!("nas approve {tok}"))
    );
    assert!(got["confirmation"]["expires_at"].is_string(), "{got}");
    // Before approval: pending, no state change, one refusal line.
    let rev = root.revision();
    let r = del_pending.with_token(&st, &tok);
    assert_eq!(r.code, 6, "{}", r.env);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    assert_eq!(root.revision(), rev);
    assert_eq!(last_kind(&root), "refusal");
    approve_ok(&st, &tok);
    let r = del.with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_example(&want_ok, &r, "user delete");
    assert_eq!(sh(&st, &["user", "get", "alice"]).code, 3);
    assert_eq!(group_members(&st, "editors"), Vec::<u64>::new());
    assert_eq!(
        get_data(&st, &["share", "permission", "get", "media"])["permissions"],
        json!([])
    );
    let r = del.with_token(&st, &tok);
    assert_eq!(r.code, 6, "{}", r.env);
    r.assert_refused("E_PLAN_INVALID", "replayed");

    // group delete: the deny warning first, one entry per dependent.
    user_create(&st, "bob");
    cmd(&["group", "member", "add", "editors", "bob"]).flow_ok(&st);
    perm_set(&st, "media", "group", "editors", "deny");
    let r = doc
        .take("nas group delete editors --dry-run --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    let affected = r.env["plan"]["affected"]
        .as_array()
        .expect("affected")
        .clone();
    assert_eq!(affected[0], json!({"id": "editors", "kind": "group"}));
    let kinds: Vec<&str> = affected[1..]
        .iter()
        .map(|a| a["kind"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(kinds, ["membership", "permission"], "{affected:?}");
    assert_eq!(r.env["plan"]["data_loss"], json!("certain"));
    assert_eq!(
        step(&r, 0),
        "Delete group editors and its memberships and permissions. Removing a deny entry can grant access to former members."
    );
    let r = doc
        .take("nas group delete administrators --dry-run --json")
        .run(&st);
    assert_eq!((r.code, r.err_code()), (7, "E_PRECONDITION"), "{}", r.env);
    assert_eq!(
        r.env["error"]["message"],
        json!("The built-in group administrators cannot be deleted.")
    );
    assert_eq!(r.env["plan"], Value::Null, "no token is issued");

    // The stale example in "Errors at a glance".
    group_create(&st, "staff");
    let tok = cmd(&["user", "delete", "bob"]).issue(&st);
    cmd(&["group", "member", "add", "staff", "bob"]).flow_ok(&st);
    approve_ok(&st, &tok);
    let r = sh(&st, &["user", "delete", "bob", "--confirm-token", &tok]);
    assert_eq!(r.code, 6, "{}", r.env);
    r.assert_refused("E_PLAN_STALE", "state_changed");
}

/// "Passwords: the agent never handles them", with a dummy value on its own
/// mock root.
fn up_passwords(doc: &mut Doc) {
    const SECRET: &str = "H23-dummy-Pass-7f3a";
    let root = Root::current("h23up-pw", &[]);
    let st = root.state();
    user_create(&st, "alice");
    let input = format!("{SECRET}\n");
    let dry = doc.take(
        "nas user password set alice --password-stdin --dry-run --json < <file-the-person-controls>",
    );
    let redeem = doc.take(
        "nas user password set alice --password-stdin --confirm-token <token> --json < <same-file>",
    );
    let get = doc.take("nas user get alice --json");

    let r = dry.run_stdin(&st, None, input.as_bytes());
    assert_eq!(r.code, 0, "{}", r.env);
    assert_run_clean(&r, SECRET, "password dry-run");
    let tok = r.token();
    // A token the person has not approved yet: approval_pending (exit 6).
    let r = redeem.run_stdin(&st, Some(&tok), input.as_bytes());
    assert_eq!(r.code, 6, "{}", r.env);
    r.assert_refused("E_CONFIRMATION_REQUIRED", "approval_pending");
    approve_ok(&st, &tok);
    let r = redeem.run_stdin(&st, Some(&tok), input.as_bytes());
    assert_eq!(r.code, 0, "{}", r.env);
    assert_run_clean(&r, SECRET, "password redeem");
    let r = get.run(&st);
    assert_eq!(r.env["data"]["password_set"], json!(true), "{}", r.env);
    assert!(r.env["data"]["password_changed_at"].is_u64(), "{}", r.env);
    assert_root_clean(&root, SECRET, "after the password was set");

    // "Notes on the secret flags".
    let set = |extra: &[&str], stdin: Option<&[u8]>| -> Run {
        let mut a = vec!["user", "password", "set"];
        a.extend_from_slice(extra);
        nas_io(&st, &a, &[], stdin)
    };
    let r = set(&["alice", "--dry-run"], None);
    assert_eq!((r.code, r.reason()), (2, "missing_field"), "{}", r.env);
    let r = set(&["alice", "--password", SECRET, "--dry-run"], None);
    assert_eq!((r.code, r.reason()), (2, "unknown_field"), "{}", r.env);
    assert_eq!(r.env["error"]["details"]["field"], json!("--password"));
    assert_run_clean(&r, SECRET, "unknown flag");
    let r = set(
        &[
            "alice",
            "--password-stdin",
            "--input",
            r#"{"name":"alice"}"#,
            "--dry-run",
        ],
        Some(input.as_bytes()),
    );
    assert_eq!((r.code, r.reason()), (2, "input_with_flags"), "{}", r.env);
    let r = set(&["alice", "--password-stdin"], Some(input.as_bytes()));
    assert_eq!((r.code, r.reason()), (6, "token_missing"), "{}", r.env);
    let dup = format!(r#"{{"name":"alice","password":"{SECRET}","password":"x{SECRET}"}}"#);
    let r = set(&["--input", "-", "--dry-run"], Some(dup.as_bytes()));
    assert_eq!((r.code, r.reason()), (2, "duplicate_key"), "{}", r.env);
    assert_run_clean(&r, SECRET, "duplicate key");
    let r = set(
        &[
            "--input",
            &format!(r#"{{"name":"alice","password":"{SECRET}"}}"#),
            "--dry-run",
        ],
        None,
    );
    assert_eq!(
        (r.code, r.reason()),
        (2, "secret_inline_input"),
        "{}",
        r.env
    );
    assert_run_clean(&r, SECRET, "inline");

    // "Never set a password over MCP": refused even with dry_run.
    let mut p = root.mcp(&["--max-risk", "admin"]);
    let e = acc::mcp_call(
        &mut p,
        "nas_user_password_set",
        json!({"name": "alice", "password": SECRET, "dry_run": true}),
    );
    assert_refused(
        &e,
        "E_PERMISSION_DENIED",
        "secret_input_not_allowed_via_mcp",
    );
    assert_no_secret(e.to_string().as_bytes(), SECRET, "MCP refusal");
    acc::mcp_finish(p);
    assert_root_clean(&root, SECRET, "at the end");
}

/// The MCP section and the MCP membership example.
fn up_mcp(doc: &mut Doc) {
    let root = Root::current("h23up-mcp", &[]);
    let st = root.state();
    user_create(&st, "alice");
    group_create(&st, "editors");
    let mut lower: Vec<String> = Vec::new();
    for (ceiling, count, adds) in [
        (
            "read",
            20,
            &[
                "nas_user_list",
                "nas_user_get",
                "nas_group_list",
                "nas_group_get",
                "nas_share_permission_get",
                "nas_share_permission_effective",
            ][..],
        ),
        // ADR-003 §8, M3-1 counts (batch 2: 11 / 15 / 17 / 21).
        ("write", 28, &["nas_user_create", "nas_group_create"]),
        ("destructive", 34, &["nas_user_delete"]),
        (
            "admin",
            38,
            &[
                "nas_group_delete",
                "nas_group_member_add",
                "nas_group_member_remove",
                "nas_share_permission_set",
            ],
        ),
    ] {
        let line = doc.take(&format!(
            "nas-mcp --state-dir ./nas-state --max-risk {ceiling}"
        ));
        let mut p = line.spawn_mcp(&st);
        let tools = tool_list(&mut p);
        let names = names_of(&tools);
        assert_eq!(names.len(), count, "{ceiling}: {names:?}");
        for t in adds {
            assert!(names.contains(&(*t).to_owned()), "{ceiling} lacks {t}");
            assert!(
                !lower.contains(&(*t).to_owned()),
                "{t} is listed below {ceiling}"
            );
        }
        assert!(lower.iter().all(|t| names.contains(t)), "{ceiling}");
        assert!(!names.contains(&"nas_user_password_set".to_owned()));
        if ceiling == "write" {
            assert!(!has_destructive(&tools), "{names:?}");
        }
        if ceiling == "admin" {
            for t in [
                "nas_user_delete",
                "nas_group_delete",
                "nas_group_member_add",
                "nas_group_member_remove",
                "nas_share_permission_set",
            ] {
                let tool = tools.iter().find(|x| x["name"] == json!(t)).expect(t);
                assert_eq!(tool["annotations"]["destructiveHint"], json!(true), "{t}");
                for k in ["dry_run", "confirm_token"] {
                    assert!(tool["inputSchema"]["properties"][k].is_object(), "{t}: {k}");
                }
            }
            // The documented MCP call.
            let call: Value = serde_json::from_str(&doc.fence("json", "nas_group_member_add"))
                .expect("MCP example");
            let name = call["name"].as_str().expect("name");
            let e = acc::mcp_call(&mut p, name, call["arguments"].clone());
            assert_eq!(e["ok"], json!(true), "{e}");
            assert_eq!(
                e["plan"]["affected"],
                json!([{"id": "editors/alice", "kind": "membership"}]),
                "{e}"
            );
            assert_eq!(e["plan"]["data_loss"], json!("none"), "{e}");
            assert!(e["plan"]["confirmation"]["token"].is_string(), "{e}");
        }
        acc::mcp_finish(p);
        lower = names;
    }
}

// ---------------------------------------------------------------------------
// nasone-storage
// ---------------------------------------------------------------------------

/// `line` with the mock job duration set in the environment (the skill does
/// not show it: it is a test hook). Duration is fixed at the start, so the
/// dry-run and the redeem of a repair must both use the same value.
fn run_env(line: &Line, state: &Path, tok: Option<&str>, env: &[(&str, &str)]) -> Run {
    let args: Vec<String> = line.argv[1..]
        .iter()
        .map(|a| match tok {
            Some(t) if a == "<token>" => t.to_owned(),
            _ => a.clone(),
        })
        .collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    nas_io(state, &args, env, None)
}

const JOB_1S: &[(&str, &str)] = &[("NASONE_MOCK_JOB_SECS", "1")];

/// The nasone-storage walkthrough, run in document order on one state. The
/// Job IDs the skill shows (10, 13, 14) are the uids the mock hands out in
/// this order: the first start takes 10, the scratch pool 11, its volume 12.
fn storage(doc: &mut Doc) {
    let root = Root::new("h23storage");
    let st = root.state();
    let init = doc.take("nas init --seed home-4bay-degraded --json");
    assert_eq!(init.run(&st).code, 0);
    // The policy file, exactly as printed (minus its comment line).
    let toml = doc.fence("toml", "max_risk = \"destructive\"");
    let policy: String = toml
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    root.config(&policy);

    // Read.
    for line in [
        "nas storage disk list --json",
        "nas storage disk get disk2 --json",
        "nas storage smart get disk1 --json",
        "nas storage pool list --json",
        "nas storage pool get pool1 --json",
        "nas storage volume list --json",
        "nas storage volume get volume1 --json",
    ] {
        let r = doc.take(line).run(&st);
        assert_eq!(r.code, 0, "{line}: {}", r.env);
    }
    let r = sh(&st, &["storage", "pool", "get", "pool1", "--json"]);
    assert_eq!(
        r.env["data"]["pool"]["status"],
        json!("degraded"),
        "{}",
        r.env
    );
    let r = sh(&st, &["storage", "disk", "get", "disk2", "--json"]);
    assert_eq!(
        r.env["data"]["disk"]["status"],
        json!("failed"),
        "{}",
        r.env
    );

    // SMART test as a Job.
    let dry = doc
        .take("nas storage smart test disk1 --kind short --dry-run --json")
        .run(&st);
    assert_eq!(dry.code, 0, "{}", dry.env);
    assert_eq!(dry.env["plan"]["data_loss"], json!("none"), "{}", dry.env);
    let start = run_env(
        &doc.take("nas storage smart test disk1 --kind short --json"),
        &st,
        None,
        JOB_1S,
    );
    assert_eq!(start.code, 0, "{}", start.env);
    assert_eq!(start.env["data"]["job"]["id"], json!(10), "{}", start.env);
    assert_eq!(start.env["data"]["job"]["phase"], json!("running"));
    let list = doc.take("nas job list --json").run(&st);
    assert_eq!(list.env["data"]["jobs"][0]["id"], json!(10), "{}", list.env);
    let waited = doc.take("nas job wait 10 --json").run(&st);
    assert_eq!(waited.code, 0, "{}", waited.env);
    assert_eq!(waited.env["data"]["job"]["phase"], json!("succeeded"));
    let smart = doc.take("nas storage smart get disk1 --json").run(&st);
    assert_eq!(
        smart.env["data"]["last_test"]["result"],
        json!("passed"),
        "{}",
        smart.env
    );

    // Pools and volumes: create, refuse, delete in order (frees disk4).
    let dry = doc
        .take("nas storage pool create scratch --raid basic --disks disk4 --dry-run --json")
        .run(&st);
    assert_eq!(
        dry.env["plan"]["data_loss"],
        json!("certain"),
        "{}",
        dry.env
    );
    let tok = dry.token();
    approve_ok(&st, &tok);
    let r = doc
        .take("nas storage pool create scratch --raid basic --disks disk4 --confirm-token <token> --json")
        .with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["pool"]["uid"], json!(11), "{}", r.env);
    let r = doc
        .take("nas storage volume create scratch1 --pool scratch --size-bytes 1073741824 --json")
        .run(&st);
    assert_eq!(r.code, 0, "{}", r.env);
    assert_eq!(r.env["data"]["volume"]["used_bytes"], json!(0));
    let r = doc
        .take("nas storage pool delete scratch --dry-run --json")
        .run(&st);
    assert_eq!((r.code, r.err_code()), (7, "E_PRECONDITION"), "{}", r.env);
    assert_eq!(r.reason(), "pool_in_use");
    let dry = doc
        .take("nas storage volume delete scratch1 --dry-run --json")
        .run(&st);
    assert_eq!(
        dry.env["plan"]["data_loss"],
        json!("certain"),
        "{}",
        dry.env
    );
    let tok = dry.token();
    approve_ok(&st, &tok);
    let r = doc
        .take("nas storage volume delete scratch1 --confirm-token <token> --json")
        .with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    let dry = doc
        .take("nas storage pool delete scratch --dry-run --json")
        .run(&st);
    assert_eq!(dry.code, 0, "{}", dry.env);
    assert_eq!(dry.env["plan"]["data_loss"], json!("none"), "{}", dry.env);
    assert_eq!(dry.env["plan"]["reversible"], json!(false), "{}", dry.env);
    let tok = dry.token();
    approve_ok(&st, &tok);
    let r = doc
        .take("nas storage pool delete scratch --confirm-token <token> --json")
        .with_token(&st, &tok);
    assert_eq!(r.code, 0, "{}", r.env);
    let disks = sh(&st, &["storage", "disk", "list", "--json"]);
    let d4 = disks.env["data"]["disks"]
        .as_array()
        .and_then(|a| a.iter().find(|d| d["id"] == json!("disk4")))
        .cloned()
        .expect("disk4");
    assert_eq!(d4["status"], json!("unused"), "{}", disks.env);

    // Repair (job 13). Same duration at dry-run and at redeem.
    let dry = run_env(
        &doc.take("nas storage pool repair pool1 --disk disk4 --dry-run --json"),
        &st,
        None,
        JOB_1S,
    );
    assert_eq!(dry.code, 0, "{}", dry.env);
    assert_eq!(
        dry.env["plan"]["data_loss"],
        json!("certain"),
        "{}",
        dry.env
    );
    let tok = dry.token();
    approve_ok(&st, &tok);
    let redeem =
        doc.take("nas storage pool repair pool1 --disk disk4 --confirm-token <token> --json");
    let start = run_env(&redeem, &st, Some(&tok), JOB_1S);
    assert_eq!(start.code, 0, "{}", start.env);
    assert_eq!(start.env["data"]["job"]["id"], json!(13), "{}", start.env);
    assert_eq!(start.env["data"]["job"]["phase"], json!("running"));
    // "redeemed once more within its expiry": replayed.
    let again = run_env(&redeem, &st, Some(&tok), JOB_1S);
    assert_eq!(again.err_code(), "E_PLAN_INVALID", "{}", again.env);
    assert_eq!(again.reason(), "replayed");
    let p = doc.take("nas storage pool get pool1 --json").run(&st);
    assert_eq!(
        p.env["data"]["pool"]["status"],
        json!("repairing"),
        "{}",
        p.env
    );
    assert_eq!(p.env["data"]["pool"]["job_id"], json!(13), "{}", p.env);
    let j = doc.take("nas job get 13 --json").run(&st);
    assert_eq!(j.env["data"]["job"]["phase"], json!("running"), "{}", j.env);
    // The SMART start on a member is refused while the repair holds disk1.
    let busy = doc
        .take("nas storage smart test disk1 --kind short --json")
        .run(&st);
    assert_eq!(
        (busy.code, busy.err_code()),
        (4, "E_CONFLICT"),
        "{}",
        busy.env
    );
    assert_eq!(busy.reason(), "resource_busy");
    assert_eq!(
        busy.env["error"]["details"]["job_id"],
        json!(13),
        "{}",
        busy.env
    );
    let w = doc.take("nas job wait 13 --timeout 150 --json").run(&st);
    assert_eq!(w.code, 0, "{}", w.env);
    assert_eq!(w.env["data"]["job"]["phase"], json!("succeeded"));
    assert_eq!(
        w.env["data"]["job"]["capability"],
        json!("storage.pool.repair")
    );
    let p = doc.take("nas storage pool get pool1 --json").run(&st);
    assert_eq!(
        p.env["data"]["pool"]["status"],
        json!("healthy"),
        "{}",
        p.env
    );

    // A long SMART test, settled too early, then cancelled (job 14).
    let start = doc
        .take("nas storage smart test disk3 --kind long --json")
        .run(&st);
    assert_eq!(start.env["data"]["job"]["id"], json!(14), "{}", start.env);
    let early = doc.take("nas job settle 14 --json").run(&st);
    assert_eq!(
        (early.code, early.err_code()),
        (7, "E_PRECONDITION"),
        "{}",
        early.env
    );
    assert_eq!(early.reason(), "job_running");
    assert!(early.env["error"]["details"]["eta_secs"].as_u64().is_some());
    let c1 = doc.take("nas job cancel 14 --json").run(&st);
    assert_eq!(
        c1.env["data"]["job"]["phase"],
        json!("cancelled"),
        "{}",
        c1.env
    );
    let c2 = doc.take("nas job cancel 14 --json").run(&st);
    assert_eq!(c2.code, 0, "{}", c2.env);
    assert_eq!(
        revision(&c2),
        revision(&c1),
        "a second cancel writes nothing"
    );
    let s = sh(&st, &["storage", "smart", "get", "disk3", "--json"]);
    assert_eq!(
        s.env["data"]["last_test"]["result"],
        json!("aborted"),
        "{}",
        s.env
    );

    // Version gate: a v1 profile refuses storage queries; `nas migrate` fixes it.
    let v1 = Root::from_fixture("h23storage-v1", "media");
    let r = doc.take("nas storage volume list --json").run(&v1.state());
    assert_eq!((r.code, r.err_code()), (8, "E_STATE_VERSION"), "{}", r.env);
    assert_eq!(r.env["error"]["details"]["direction"], json!("older"));
    let m = doc.take("nas migrate --json").run(&v1.state());
    assert_eq!(m.code, 0, "{}", m.env);
    assert_eq!(m.env["data"]["schema_version"], json!(3), "{}", m.env);
    let r = doc.take("nas storage volume list --json").run(&v1.state());
    assert_eq!(r.code, 0, "{}", r.env);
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
fn h23_nasone_users_permissions_every_example_matches_the_product() {
    run_check("nasone-users-permissions", users_permissions);
}

#[test]
fn h23_nasone_storage_every_example_matches_the_product() {
    run_check("nasone-storage", storage);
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
            on_disk.iter().any(|d| d == n),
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
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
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
