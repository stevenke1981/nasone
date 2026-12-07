//! `nas help` (ADR-001 §4, task L-02).
//!
//! Every page is built from `Registry::catalog(&BackendInfo)` and the static
//! error table; nothing here resolves the profile, reads config or state, or
//! opens the backend (ADR-001 G6). Each page is produced twice from the same
//! data: JSON for `--json`/pipes, text for terminals.

use std::fmt::Write as _;

use clap::Command;
use nasone_core::error::{ErrorCode, ErrorInfo, NasError, error_table};
use nasone_core::registry::{Catalog, CatalogCapability, FieldKind, InputField, Registry};

use crate::json::{Json, insert, obj};
use crate::output::render_value;
use crate::{Output, Session, tree};

/// Envelope capability of every help page.
pub const CAP_HELP: &str = "cli.help";

/// Built-in commands: (name, usage, summary).
const BUILTINS: [(&str, &str, &str); 9] = [
    (
        "init",
        "nas init --seed <empty|bare-4bay|home-4bay|home-4bay-degraded>",
        tree::INIT_ABOUT,
    ),
    ("version", "nas version", "Show the version"),
    (
        "help",
        "nas help [capability | group | agent | schema <capability> | errors [CODE]]",
        "Show help for commands and capabilities",
    ),
    ("approve", "nas approve <TOKEN>", tree::APPROVE_ABOUT),
    ("migrate", "nas migrate", tree::MIGRATE_ABOUT),
    ("key rotate", "nas key rotate", tree::ROTATE_ABOUT),
    ("audit repair", "nas audit repair", tree::REPAIR_ABOUT),
    ("audit reanchor", "nas audit reanchor", tree::REANCHOR_ABOUT),
    (
        "job wait",
        "nas job wait <ID> [--timeout SECS]",
        tree::WAIT_ABOUT,
    ),
];

/// ADR-002 §1 and ADR-003 §1, verbatim: what the plan token and human
/// approval do and do not protect, and that storage and Jobs are simulated.
/// The ADR-002 block, a blank line, then the ADR-003 block; it appears
/// unchanged in `nas help`, `nas help agent` and the high-risk help.
pub const LIMITS: &str = "\
第二批沒有 daemon。`nas` 與 `nas-mcp` 以同一個 OS 帳號直接讀寫 `state_dir`。

- **保證範圍**：受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查。token 與人類核准只約束經這兩個入口操作的 agent。
- **不在保護範圍**：同一 OS 帳號下能直接操作檔案或終端的程式。它可以讀取金鑰、改寫狀態檔、或代替人回答終端提示。真正的隔離要等 `nasd`（以另一身分執行）。
- actor 名稱只用於綁定與稽核。終端與 MCP client 自報的名稱都不能鑑別真人。
- 稽核雜湊鏈能檢出第 6.3 節列出的情形，不是防竄改。
- 本批的 backend 是 mock：`share.delete` 只移除模擬的 share metadata 與權限項目。

使用者已核定（2026-12-07）：在上述限制下於第二批公開 `share.delete`，並在 ADR、`nas help`、skill 明載。

ADR-002 §1 全文繼續有效：沒有 daemon；保證範圍是受控的 `nas`／`nas-mcp` 入口上的計畫、權限與核准檢查；同一 OS 帳號下能直接操作檔案或終端的程式不在保護範圍。本批新增兩條：

- `storage.*` 只讀寫模擬的 metadata。不開啟、不探測、不寫入任何實體磁碟或磁碟區；`data_loss` 描述的是操作語意，`meta.simulated` 標示它是模擬。
- Job 沒有背景行程。Job 的進度是 mock 依時間模擬出來的；Job 的結果只在有人執行 `job.settle`（或 `nas job wait`）時才寫入狀態。
";

/// How a destructive/admin capability runs (ADR-002 §4.1, §4.5).
const HIGH_RISK: [&str; 6] = [
    "Destructive and admin commands need a plan token AND a human approval.",
    "1. `nas <command> ... --dry-run` returns the plan with plan.confirmation \
     (token, expires_at, approve_command); nothing is written.",
    "2. A person approves it: at a terminal, run the command without --dry-run and type the \
     target name when asked, or run plan.confirmation.approve_command \
     (`nas approve <token>`) at a terminal.",
    "3. `nas <command> ... --confirm-token <token>` runs the plan once it is approved.",
    "--yes and NASONE_YES never approve anything; answers piped into stdin are never read as \
     an approval (only the controlling terminal is).",
    "A terminal prompt needs: the controlling console (CONIN$/CONOUT$ or /dev/tty), stderr a \
     terminal, stdout a terminal and no --json. Otherwise the command answers \
     E_CONFIRMATION_REQUIRED (token_missing or approval_pending).",
];

const GETTING_STARTED: [(&str, &str); 3] = [
    ("nas init --seed home-4bay", "create the initial state"),
    (
        "nas doctor",
        "check that configuration and state are healthy",
    ),
    (
        "nas help <capability>",
        "details, flags and examples, e.g. `nas help share.create`",
    ),
];

struct Page {
    data: Json,
    text: String,
}

/// Entry point for `nas help ...` and every `--help` form.
pub(crate) fn help(
    s: &Session<'_, '_>,
    cmd: &Command,
    registry: &Registry,
    topic: &[String],
) -> Output {
    let catalog = registry.catalog(&s.rt.compose.backend_info());
    let words: Vec<&str> = topic.iter().map(String::as_str).collect();
    let words = match words.as_slice() {
        ["nas", rest @ ..] => rest,
        all => all,
    };
    let page = match words {
        [] | ["help"] => Ok(overview(&catalog)),
        ["agent"] => Ok(agent(&catalog)),
        ["schema", rest @ ..] => schema(registry, &catalog, rest),
        ["errors", rest @ ..] => errors(rest),
        _ => lookup(cmd, &catalog, words),
    };
    match page {
        Ok(p) if s.json_mode => s.success(CAP_HELP, p.data, None),
        Ok(p) => Output::Text {
            stdout: p.text,
            code: 0,
        },
        Err(e) => s.failure(CAP_HELP, e),
    }
}

fn availability(cap: &CatalogCapability, catalog: &Catalog) -> bool {
    cap.availability
        .get(&catalog.backend.kind)
        .copied()
        .unwrap_or(false)
}

fn split_cli(cap: &CatalogCapability) -> (String, String) {
    let mut parts = cap.cli.split_whitespace().skip(1);
    let group = parts.next().unwrap_or_default().to_owned();
    (group, parts.collect::<Vec<_>>().join(" "))
}

// ---------------------------------------------------------------------------
// overview
// ---------------------------------------------------------------------------

fn overview(catalog: &Catalog) -> Page {
    let mut data = serde_json::to_value(catalog).unwrap_or_else(|_| obj::<&str>([]));
    insert(&mut data, "view", Json::from("overview"));
    insert(
        &mut data,
        "builtins",
        Json::Array(
            BUILTINS
                .iter()
                .map(|(name, usage, summary)| {
                    obj([
                        ("name", Json::from(*name)),
                        ("usage", Json::from(*usage)),
                        ("summary", Json::from(*summary)),
                    ])
                })
                .collect(),
        ),
    );
    insert(&mut data, "high_risk", Json::from(HIGH_RISK.to_vec()));
    insert(&mut data, "limits", Json::from(LIMITS));
    insert(
        &mut data,
        "getting_started",
        Json::Array(
            GETTING_STARTED
                .iter()
                .map(|(c, d)| obj([("command", Json::from(*c)), ("note", Json::from(*d))]))
                .collect(),
        ),
    );

    let mut t = String::new();
    let _ = writeln!(t, "nas - NASone, an agent-first NAS control plane");
    let _ = writeln!(
        t,
        "backend: {}{}\n",
        catalog.backend.kind,
        if catalog.backend.simulated {
            " (simulated)"
        } else {
            ""
        }
    );
    let _ = writeln!(t, "Commands:");
    let mut last_group = String::new();
    for cap in &catalog.capabilities {
        let (group, rest) = split_cli(cap);
        if group != last_group {
            let _ = writeln!(t, "  {group}");
            last_group = group;
        }
        let mut line = format!("    {rest:<14}{}", cap.summary);
        let _ = write!(line, "  [{}]", cap.risk.as_str());
        if !availability(cap, catalog) {
            let _ = write!(line, " (not available on {})", catalog.backend.kind);
        }
        let _ = writeln!(t, "{line}");
    }
    let _ = writeln!(t, "\nBuilt-in:");
    for (name, _, summary) in BUILTINS {
        let _ = writeln!(t, "  {name:<16}{summary}");
    }
    write_high_risk(&mut t);
    let _ = writeln!(t, "\nGlobal flags:");
    for f in &catalog.global_flags {
        let flag = match f.value {
            Some(v) => format!("{} {v}", f.flag),
            None => f.flag.to_owned(),
        };
        let _ = writeln!(t, "  {flag:<24}{}", f.description);
    }
    let _ = writeln!(t, "\nGetting started:");
    for (i, (c, d)) in GETTING_STARTED.iter().enumerate() {
        let _ = writeln!(t, "  {}. {c:<28}{d}", i + 1);
    }
    let _ = writeln!(
        t,
        "\nMore: `nas help agent`, `nas help schema <capability>`, `nas help errors [CODE]`"
    );
    Page { data, text: t }
}

fn write_high_risk(t: &mut String) {
    let _ = writeln!(t, "\nHigh-risk operations (destructive, admin):");
    for line in HIGH_RISK {
        let _ = writeln!(t, "  {line}");
    }
    let _ = writeln!(t, "\nLimits (ADR-002 §1, ADR-003 §1):");
    for line in LIMITS.lines() {
        let _ = writeln!(t, "  {line}");
    }
}

/// `nas help agent`: how an agent drives `nas`, high-risk flow and limits.
fn agent(catalog: &Catalog) -> Page {
    let high: Vec<Json> = catalog
        .capabilities
        .iter()
        .filter(|c| c.risk.is_high())
        .map(|c| {
            obj([
                ("id", Json::from(c.id.as_str())),
                ("cli", Json::from(c.cli.as_str())),
                ("risk", Json::from(c.risk.as_str())),
            ])
        })
        .collect();
    let rules = [
        "Use --json (the default when stdout is not a terminal): stdout carries exactly one \
         envelope; branch on `ok`, `error.code` and `error.details.reason`, not on messages.",
        "Plan every write with --dry-run first and show the plan to the person you work for.",
        "Never try to approve a plan yourself: give the person plan.confirmation.approve_command \
         to run at their terminal, then run the command with --confirm-token.",
        "E_CONFIRMATION_REQUIRED (exit 6): token_missing → run --dry-run; approval_pending → \
         wait for the person's `nas approve`.",
        "E_PLAN_INVALID / E_PLAN_STALE: the token is unusable; dry-run again. Do not resend a \
         token after E_PARTIAL: check state and `nas audit verify` instead.",
    ];
    let mut t = String::from("nas help agent - driving `nas` from an agent\n\n");
    for r in rules {
        let _ = writeln!(t, "- {r}");
    }
    write_high_risk(&mut t);
    if !high.is_empty() {
        let _ = writeln!(t, "\nHigh-risk capabilities:");
        for c in &catalog.capabilities {
            if c.risk.is_high() {
                let _ = writeln!(t, "  {:<28}[{}]", c.cli, c.risk.as_str());
            }
        }
    }
    Page {
        data: obj([
            ("view", Json::from("agent")),
            ("rules", Json::from(rules.to_vec())),
            ("high_risk", Json::from(HIGH_RISK.to_vec())),
            ("limits", Json::from(LIMITS)),
            ("high_risk_capabilities", Json::Array(high)),
        ]),
        text: t,
    }
}

// ---------------------------------------------------------------------------
// capability / group / builtin
// ---------------------------------------------------------------------------

fn lookup(cmd: &Command, catalog: &Catalog, words: &[&str]) -> Result<Page, NasError> {
    if let Some(cap) = find_cap(catalog, words) {
        return Ok(capability(cap, catalog));
    }
    let prefix = format!("nas {} ", words.join(" "));
    let members: Vec<&CatalogCapability> = catalog
        .capabilities
        .iter()
        .filter(|c| c.cli.starts_with(&prefix))
        .collect();
    let joined = words.join(" ");
    if let Some((n, usage, summary)) = BUILTINS.iter().find(|(n, _, _)| *n == joined) {
        let data = obj([
            ("view", Json::from("builtin")),
            ("id", Json::from(format!("cli.{}", n.replace(' ', ".")))),
            ("cli", Json::from(format!("nas {n}"))),
            ("usage", Json::from(*usage)),
            ("summary", Json::from(*summary)),
        ]);
        let mut sub = Some(cmd);
        for w in words {
            sub = sub.and_then(|c| c.find_subcommand(w));
        }
        let text = match sub {
            Some(sub) => sub.clone().render_long_help().to_string(),
            None => format!("{usage}\n\n{summary}\n"),
        };
        return Ok(Page { data, text });
    }
    let builtin_members: Vec<&(&str, &str, &str)> = BUILTINS
        .iter()
        .filter(|(n, _, _)| n.starts_with(&format!("{joined} ")))
        .collect();
    if !members.is_empty() || !builtin_members.is_empty() {
        return Ok(group(&joined, &members, &builtin_members, catalog));
    }
    let asked = words.join(" ");
    let known: Vec<String> = catalog
        .capabilities
        .iter()
        .flat_map(|c| [c.id.clone(), c.cli.trim_start_matches("nas ").to_owned()])
        .collect();
    let mut e = NasError::not_found(format!("no capability or command `{asked}`"))
        .with_detail("topic", asked.as_str())
        .with_hint("see `nas help` for the list of commands");
    if let Some(s) = crate::suggest(&asked, &known) {
        e = e.with_detail("suggestion", s);
    }
    Err(e)
}

fn find_cap<'c>(catalog: &'c Catalog, words: &[&str]) -> Option<&'c CatalogCapability> {
    let by_id = match words {
        [one] => catalog.capabilities.iter().find(|c| c.id == *one),
        _ => None,
    };
    by_id.or_else(|| {
        let cli = format!("nas {}", words.join(" "));
        catalog.capabilities.iter().find(|c| c.cli == cli)
    })
}

fn group(
    name: &str,
    members: &[&CatalogCapability],
    builtins: &[&(&str, &str, &str)],
    catalog: &Catalog,
) -> Page {
    let rows: Vec<Json> = members
        .iter()
        .map(|c| {
            obj([
                ("id", Json::from(c.id.as_str())),
                ("cli", Json::from(c.cli.as_str())),
                ("summary", Json::from(c.summary.as_str())),
                ("risk", Json::from(c.risk.as_str())),
                ("available", Json::from(availability(c, catalog))),
            ])
        })
        .chain(builtins.iter().map(|(n, usage, summary)| {
            obj([
                ("id", Json::from(format!("cli.{}", n.replace(' ', ".")))),
                ("cli", Json::from(*usage)),
                ("summary", Json::from(*summary)),
                ("builtin", Json::from(true)),
            ])
        }))
        .collect();
    let mut t = format!("nas {name}\n\n");
    for c in members {
        let _ = writeln!(t, "  {:<24}{}", c.cli, c.summary);
    }
    for (_, usage, summary) in builtins {
        let _ = writeln!(t, "  {usage:<24}{summary} (built-in)");
    }
    let _ = writeln!(t, "\nDetails: `nas help <capability>`");
    Page {
        data: obj([
            ("view", Json::from("group")),
            ("group", Json::from(name)),
            ("capabilities", Json::Array(rows)),
        ]),
        text: t,
    }
}

fn type_name(f: &InputField) -> String {
    match &f.kind {
        FieldKind::String => "string".to_owned(),
        FieldKind::Integer => "integer".to_owned(),
        FieldKind::Number => "number".to_owned(),
        FieldKind::Boolean => "boolean".to_owned(),
        FieldKind::Enum(v) => format!("enum({})", v.join("|")),
    }
}

fn flag_json(f: &InputField, cap: &CatalogCapability) -> Json {
    let mut v = obj([
        ("name", Json::from(f.name.as_str())),
        (
            "flags",
            Json::Array(f.flags().into_iter().map(Json::from).collect()),
        ),
        ("type", Json::from(type_name(f))),
        ("required", Json::from(f.required)),
        ("repeatable", Json::from(f.array)),
        ("nullable", Json::from(f.nullable)),
        ("positional", Json::from(cap.positional.contains(&f.name))),
        (
            "description",
            f.description.clone().map_or(Json::Null, Json::from),
        ),
    ]);
    if let FieldKind::Enum(values) = &f.kind {
        insert(&mut v, "values", Json::from(values.clone()));
    }
    if f.secret {
        insert(&mut v, "secret", Json::from(true));
    }
    v
}

/// Example arguments without secret fields: a secret has no place in any
/// example, JSON or command line (ADR-002 §8).
fn example_args(cap: &CatalogCapability, args: &Json) -> Json {
    match args {
        Json::Object(m) => Json::Object(
            m.iter()
                .filter(|(k, _)| !cap.fields.iter().any(|f| f.secret && f.name == **k))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn shell_word(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@=,+".contains(c));
    if plain {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// Flags for one example value (`true` is a bare switch, arrays repeat).
fn example_flags(name: &str, value: &Json) -> Vec<String> {
    let flag = format!("--{}", name.replace('_', "-"));
    match value {
        Json::Bool(true) => vec![flag],
        Json::Bool(false) => vec![format!("--no-{}", name.replace('_', "-"))],
        Json::String(s) => vec![format!("{flag} {}", shell_word(s))],
        Json::Number(n) => vec![format!("{flag} {n}")],
        Json::Array(items) => items.iter().flat_map(|i| example_flags(name, i)).collect(),
        _ => Vec::new(),
    }
}

fn example_command(cap: &CatalogCapability, args: &Json) -> String {
    let secrets: Vec<&InputField> = cap.fields.iter().filter(|f| f.secret).collect();
    if secrets.is_empty() {
        return match args {
            Json::Object(m) if m.is_empty() => cap.cli.clone(),
            other => format!("{} --input '{other}'", cap.cli),
        };
    }
    // Secret input never rides in `--input` JSON on a command line: show the
    // other fields as flags and the secret as stdin (first) or a file.
    let mut parts = vec![cap.cli.clone()];
    if let Json::Object(m) = example_args(cap, args) {
        for (k, v) in &m {
            parts.extend(example_flags(k, v));
        }
    }
    for (i, f) in secrets.iter().enumerate() {
        let flags = f.flags();
        parts.push(if i == 0 {
            flags[0].clone()
        } else {
            format!("{} PATH", flags[1])
        });
    }
    parts.join(" ")
}

fn usage(cap: &CatalogCapability) -> String {
    let mut u = cap.cli.clone();
    for p in &cap.positional {
        let required = cap.fields.iter().any(|f| f.name == *p && f.required);
        let name = p.to_uppercase();
        let _ = write!(
            u,
            " {}",
            if required {
                format!("<{name}>")
            } else {
                format!("[{name}]")
            }
        );
    }
    u.push_str(" [FLAGS]");
    u
}

fn error_row(code: ErrorCode, table: &[ErrorInfo]) -> Json {
    table
        .iter()
        .find(|r| r.code == code)
        .and_then(|r| serde_json::to_value(r).ok())
        .unwrap_or_else(|| obj([("code", Json::from(code.as_str()))]))
}

fn capability(cap: &CatalogCapability, catalog: &Catalog) -> Page {
    let table = error_table();
    let mut v = serde_json::to_value(cap).unwrap_or_else(|_| obj::<&str>([]));
    insert(&mut v, "usage", Json::from(usage(cap)));
    insert(
        &mut v,
        "flags",
        Json::Array(cap.fields.iter().map(|f| flag_json(f, cap)).collect()),
    );
    insert(
        &mut v,
        "errors",
        Json::Array(cap.errors.iter().map(|c| error_row(*c, &table)).collect()),
    );
    insert(
        &mut v,
        "examples",
        Json::Array(
            cap.examples
                .iter()
                .map(|e| {
                    obj([
                        ("title", Json::from(e.title.as_str())),
                        ("args", example_args(cap, &e.args)),
                        ("note", Json::from(e.note.as_str())),
                        ("cli", Json::from(example_command(cap, &e.args))),
                    ])
                })
                .collect(),
        ),
    );

    let mut t = String::new();
    let _ = writeln!(t, "{} - {}", cap.id, cap.summary);
    let _ = writeln!(t, "  {}   (MCP tool: {})\n", cap.cli, cap.mcp_tool);
    let _ = writeln!(t, "{}\n", cap.description);
    let _ = writeln!(
        t,
        "Risk: {}   Idempotent: {}   Stability: {}",
        cap.risk.as_str(),
        if cap.idempotent { "yes" } else { "no" },
        serde_json::to_value(cap.stability)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default()
    );
    let _ = writeln!(
        t,
        "Backend {}: {}\n",
        catalog.backend.kind,
        if availability(cap, catalog) {
            "available"
        } else {
            "not available"
        }
    );
    let _ = writeln!(t, "Usage: {}", usage(cap));
    if cap.fields.is_empty() {
        let _ = writeln!(t, "\nFlags: (none besides the global flags)");
    } else {
        let _ = writeln!(t, "\nFlags:");
        for f in &cap.fields {
            let mut left = f.flags().join(" / ");
            if f.secret {
                left = format!("{} / {} <PATH>", f.flags()[0], f.flags()[1]);
            } else if f.kind != FieldKind::Boolean || f.array {
                let _ = write!(left, " <{}>", type_name(f));
            }
            let mut tags = Vec::new();
            if f.required {
                tags.push("required");
            }
            if f.secret {
                tags.push("secret: stdin or file only, never an argument");
            }
            if f.array {
                tags.push("repeatable");
            }
            if cap.positional.contains(&f.name) {
                tags.push("positional");
            }
            let tags = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            let _ = writeln!(
                t,
                "  {left}\n      {}{tags}",
                f.description.as_deref().unwrap_or("")
            );
        }
    }
    if cap.risk.is_high() {
        let _ = writeln!(
            t,
            "  --confirm-token <TOKEN>\n      Plan token from --dry-run (plan.confirmation.token); \
             runs the plan once a human approved it"
        );
        let _ = writeln!(t, "\nHigh risk:");
        for line in HIGH_RISK {
            let _ = writeln!(t, "  {line}");
        }
        let _ = writeln!(
            t,
            "
Limits (ADR-002 §1, ADR-003 §1):"
        );
        for line in LIMITS.lines() {
            let _ = writeln!(t, "  {line}");
        }
    }
    if !cap.errors.is_empty() {
        let _ = writeln!(t, "\nErrors:");
        for c in &cap.errors {
            let row = table.iter().find(|r| r.code == *c);
            let _ = writeln!(
                t,
                "  {} (exit {})  {}",
                c.as_str(),
                c.exit_code(),
                row.map_or("", |r| r.description.as_str())
            );
        }
    }
    if !cap.examples.is_empty() {
        let _ = writeln!(t, "\nExamples:");
        for e in &cap.examples {
            let _ = writeln!(t, "  # {}\n  {}", e.title, example_command(cap, &e.args));
        }
    }
    let _ = writeln!(t, "\nSchemas: `nas help schema {}`", cap.id);
    Page {
        data: obj([("view", Json::from("capability")), ("capability", v)]),
        text: t,
    }
}

// ---------------------------------------------------------------------------
// schema
// ---------------------------------------------------------------------------

fn schema(registry: &Registry, catalog: &Catalog, words: &[&str]) -> Result<Page, NasError> {
    if words.is_empty() {
        return Err(NasError::usage("`nas help schema` needs a capability")
            .with_hint("e.g. `nas help schema share.create`"));
    }
    let words = match words {
        ["nas", rest @ ..] => rest,
        all => all,
    };
    let Some(cap) = find_cap(catalog, words) else {
        return Err(
            NasError::not_found(format!("no capability `{}`", words.join(" ")))
                .with_detail("topic", words.join(" "))
                .with_hint("see `nas help` for the list of capabilities"),
        );
    };
    let reg = registry
        .get(&cap.id)
        .ok_or_else(|| NasError::internal("catalog and registry disagree"))?;
    let input = reg.mcp_input_schema();
    let output = reg.mcp_output_schema();
    let examples: Vec<Json> = cap
        .examples
        .iter()
        .map(|e| {
            obj([
                ("title", Json::from(e.title.as_str())),
                ("args", example_args(cap, &e.args)),
                ("note", Json::from(e.note.as_str())),
                ("cli", Json::from(example_command(cap, &e.args))),
            ])
        })
        .collect();
    let pretty = |v: &Json| serde_json::to_string_pretty(v).unwrap_or_default();
    let mut t = format!(
        "{} - {}\n\nInput schema:\n{}\n",
        cap.id,
        cap.summary,
        pretty(&input)
    );
    let _ = writeln!(t, "\nOutput schema:\n{}", pretty(&output));
    if !examples.is_empty() {
        let _ = writeln!(t, "\nExamples:");
        for e in &cap.examples {
            let _ = writeln!(t, "  # {}\n  {}", e.title, example_command(cap, &e.args));
        }
    }
    Ok(Page {
        data: obj([
            ("view", Json::from("schema")),
            ("capability", Json::from(cap.id.as_str())),
            ("cli", Json::from(cap.cli.as_str())),
            ("mcp_tool", Json::from(cap.mcp_tool.as_str())),
            ("input_schema", input),
            ("output_schema", output),
            ("examples", Json::Array(examples)),
        ]),
        text: t,
    })
}

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

fn errors(words: &[&str]) -> Result<Page, NasError> {
    let table = error_table();
    let rows: Vec<&ErrorInfo> = match words {
        [] => table.iter().collect(),
        [one] => {
            let want = one.to_uppercase();
            let want = if want.starts_with("E_") {
                want
            } else {
                format!("E_{want}")
            };
            let found: Vec<&ErrorInfo> = table.iter().filter(|r| r.code.as_str() == want).collect();
            if found.is_empty() {
                return Err(NasError::not_found(format!("unknown error code `{one}`"))
                    .with_detail("code", *one)
                    .with_hint("see `nas help errors` for the table"));
            }
            found
        }
        _ => {
            return Err(NasError::usage("`nas help errors` takes at most one code")
                .with_hint("e.g. `nas help errors E_NOT_FOUND`"));
        }
    };
    let json_rows: Vec<Json> = rows
        .iter()
        .filter_map(|r| serde_json::to_value(r).ok())
        .collect();
    let text = if rows.len() == 1 {
        let r = rows[0];
        format!(
            "{}\n  exit code  {}\n  retryable  {}\n  {}\n",
            r.code.as_str(),
            r.exit_code,
            r.retryable,
            r.description
        )
    } else {
        render_value(&Json::Array(json_rows.clone()))
    };
    Ok(Page {
        data: obj([
            ("view", Json::from("errors")),
            ("errors", Json::Array(json_rows)),
        ]),
        text,
    })
}
