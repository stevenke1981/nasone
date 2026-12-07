//! Generation of `docs/reference/*.md` and the generated command blocks in
//! `skills/*/SKILL.md`, from the same registry the CLI serves.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use nasone_core::backend::BackendInfo;
use nasone_core::registry::{
    Catalog, CatalogCapability, CatalogExample, FieldKind, InputField, Registry, Risk,
};

/// Marker that opens the generated region of a skill.
pub const BEGIN: &str = "<!-- BEGIN GENERATED: commands -->";
/// Marker that closes the generated region of a skill.
pub const END: &str = "<!-- END GENERATED: commands -->";

/// The mock backend as the CLI describes it (see `nasone-cli` `compose.rs`).
const BACKEND_INFO: BackendInfo = BackendInfo {
    kind: "mock",
    simulated: true,
    supported: &["system.info", "share.list", "share.create", "doctor.run"],
};

/// Builds the catalog exactly as the CLI's registry does.
pub fn build_catalog() -> Result<Catalog, String> {
    let mut registry = Registry::new();
    nasone_ops::register_all(&mut registry).map_err(|e| format!("register ops: {e}"))?;
    let denv = nasone_doctor::DoctorEnv::new(std::path::PathBuf::new());
    nasone_doctor::register(&mut registry, denv).map_err(|e| format!("register doctor: {e}"))?;
    let mut catalog = registry.catalog(&BACKEND_INFO);
    catalog.capabilities.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(catalog)
}

fn lf(s: &str) -> String {
    s.replace("\r\n", "\n")
}

// ---------------------------------------------------------------------------
// Rendering helpers
// ---------------------------------------------------------------------------

fn type_name(f: &InputField) -> String {
    let base = match &f.kind {
        FieldKind::String => "string".to_owned(),
        FieldKind::Integer => "integer".to_owned(),
        FieldKind::Number => "number".to_owned(),
        FieldKind::Boolean => "boolean".to_owned(),
        FieldKind::Enum(v) => format!("enum({})", v.join("|")),
    };
    if f.array { format!("{base}[]") } else { base }
}

fn placeholder(f: &InputField) -> String {
    match &f.kind {
        FieldKind::Enum(v) => format!("<{}>", v.join("|")),
        FieldKind::String => "<string>".to_owned(),
        FieldKind::Integer => "<integer>".to_owned(),
        FieldKind::Number => "<number>".to_owned(),
        FieldKind::Boolean => String::new(),
    }
}

/// The usage piece of a secret field: its two mutually exclusive sources
/// (ADR-002 §8). `--x-stdin` takes no value; `--x-file` takes a path.
fn secret_piece(f: &InputField) -> String {
    let flags = f.flags();
    match flags.as_slice() {
        [stdin, file] => format!("({stdin} | {file} <path>)"),
        _ => flags.join(" | "),
    }
}

/// The CLI flags of a field for the field table, without the outer
/// backticks: a secret's file source shows its `<path>` value.
fn flag_cell(f: &InputField) -> String {
    let flags = f.flags();
    match flags.as_slice() {
        [stdin, file] if f.secret => format!("{stdin}`, `{file} <path>"),
        _ => flags.join("`, `"),
    }
}

/// Whether the capability is reachable over MCP. A capability with secret
/// input is CLI-only and never listed by `tools/list` (ADR-002 §3, §8).
fn on_mcp(cap: &CatalogCapability) -> bool {
    !cap.fields.iter().any(|f| f.secret)
}

/// What the tables show for a CLI-only capability.
const NOT_ON_MCP: &str = "— (not available over MCP)";

/// The MCP tool cell of a commands table.
fn mcp_cell(cap: &CatalogCapability) -> String {
    if on_mcp(cap) {
        format!("`{}`", cap.mcp_tool)
    } else {
        NOT_ON_MCP.to_owned()
    }
}

/// `nas share create <NAME> --volume <string> [--description <string>]`;
/// a secret field renders as `(--password-stdin | --password-file <path>)`.
fn usage(cap: &CatalogCapability) -> String {
    let mut u = cap.cli.clone();
    for p in &cap.positional {
        let _ = write!(u, " <{}>", p.to_uppercase());
    }
    for f in cap
        .fields
        .iter()
        .filter(|f| !cap.positional.contains(&f.name))
    {
        let flag = f.flags().first().cloned().unwrap_or_default();
        let value = placeholder(f);
        let mut piece = if f.secret {
            secret_piece(f)
        } else if value.is_empty() {
            flag
        } else if f.array {
            format!("{flag} {value}...")
        } else {
            format!("{flag} {value}")
        };
        if !f.required {
            piece = format!("[{piece}]");
        }
        let _ = write!(u, " {piece}");
    }
    u
}

fn shell_word(s: Option<&str>, raw: String) -> String {
    let Some(s) = s else { return raw };
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-/:@=+,".contains(c));
    if plain {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

/// Renders an example's args as a CLI command using flags.
fn example_cli(cap: &CatalogCapability, ex: &CatalogExample) -> String {
    let mut out = cap.cli.clone();
    let Some(map) = ex.args.as_object() else {
        return out;
    };
    for p in &cap.positional {
        if let Some(v) = map.get(p.as_str()) {
            let _ = write!(out, " {}", shell_word(v.as_str(), v.to_string()));
        }
    }
    let mut dry_run = false;
    // serde_json maps iterate in key order, so the output is deterministic.
    for (k, v) in map {
        if cap.positional.contains(k) {
            continue;
        }
        if k == "dry_run" {
            dry_run = v.as_bool() == Some(true);
            continue;
        }
        let flag = nasone_core::registry::field_flag(k);
        if let Some(b) = v.as_bool() {
            if b {
                let _ = write!(out, " {flag}");
            } else {
                let _ = write!(out, " {}", nasone_core::registry::negated_field_flag(k));
            }
        } else if let Some(items) = v.as_array() {
            for item in items {
                let _ = write!(
                    out,
                    " {flag} {}",
                    shell_word(item.as_str(), item.to_string())
                );
            }
        } else {
            let _ = write!(out, " {flag} {}", shell_word(v.as_str(), v.to_string()));
        }
    }
    if dry_run {
        out.push_str(" --dry-run");
    }
    out
}

fn dry_run_capable(cap: &CatalogCapability) -> bool {
    cap.risk != Risk::Read && cap.kind != nasone_core::registry::CapabilityKind::Probe
}

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

// ---------------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------------

/// `docs/reference/capabilities.md`.
pub fn render_capabilities(catalog: &Catalog) -> String {
    let mut t = String::new();
    t.push_str("<!-- Generated by `cargo xtask gen`; do not edit. -->\n\n");
    t.push_str("# NASone capability reference\n\n");
    let _ = writeln!(
        t,
        "API version: `{}`. Backend: `{}` (simulated: {}).\n",
        catalog.api_version, catalog.backend.kind, catalog.backend.simulated
    );
    t.push_str(
        "Every capability is available as a `nas` CLI command and as an MCP tool with the \
         same input and the same output envelope, except capabilities with secret input, which \
         are CLI-only and not available over MCP. Write capabilities accept `--dry-run` on \
         the CLI and `\"dry_run\": true` in MCP arguments.\n\n",
    );
    t.push_str("| Capability | CLI | MCP tool | Risk |\n|---|---|---|---|\n");
    for c in &catalog.capabilities {
        let _ = writeln!(
            t,
            "| [`{id}`](#{anchor}) | `{cli}` | {tool} | {risk} |",
            id = c.id,
            anchor = c.id.replace('.', ""),
            cli = c.cli,
            tool = mcp_cell(c),
            risk = c.risk.as_str()
        );
    }
    for c in &catalog.capabilities {
        let _ = write!(t, "\n## {}\n\n{}\n\n", c.id, c.summary);
        let _ = writeln!(t, "{}\n", c.description);
        let _ = writeln!(t, "- CLI: `{}`", usage(c));
        if on_mcp(c) {
            let _ = writeln!(t, "- MCP tool: `{}`", c.mcp_tool);
        } else {
            t.push_str("- MCP tool: not available over MCP (secret input is CLI-only)\n");
        }
        let _ = writeln!(t, "- Risk: {}", c.risk.as_str());
        let _ = writeln!(
            t,
            "- Idempotent: {}",
            if c.idempotent { "yes" } else { "no" }
        );
        let _ = writeln!(
            t,
            "- Dry-run: {}",
            if dry_run_capable(c) {
                "supported"
            } else {
                "not applicable (read-only)"
            }
        );
        let errors: Vec<String> = c
            .errors
            .iter()
            .map(|e| format!("`{}`", e.as_str()))
            .collect();
        let _ = writeln!(
            t,
            "- Errors: {}",
            if errors.is_empty() {
                "none specific (common errors still apply)".to_owned()
            } else {
                errors.join(", ")
            }
        );
        if !c.fields.is_empty() {
            t.push_str(
                "\n| Field | CLI flag | Type | Required | Description |\n|---|---|---|---|---|\n",
            );
            for f in &c.fields {
                let positional = if c.positional.contains(&f.name) {
                    " (positional)"
                } else {
                    ""
                };
                let _ = writeln!(
                    t,
                    "| `{}` | `{}`{} | {} | {} | {} |",
                    f.name,
                    flag_cell(f),
                    positional,
                    type_name(f),
                    if f.required { "yes" } else { "no" },
                    cell(f.description.as_deref().unwrap_or(""))
                );
            }
        }
        for ex in &c.examples {
            let _ = write!(t, "\nExample: {}\n\n", ex.title);
            if !ex.note.is_empty() {
                let _ = write!(t, "{}\n\n", ex.note);
            }
            let _ = write!(t, "```sh\n{}\n```\n", example_cli(c, ex));
            if on_mcp(c) {
                let _ = write!(
                    t,
                    "\nMCP `{}` arguments:\n\n```json\n{}\n```\n",
                    c.mcp_tool, ex.args
                );
            }
        }
    }
    t
}

/// `docs/reference/errors.md`.
pub fn render_errors(catalog: &Catalog) -> String {
    let mut t = String::new();
    t.push_str("<!-- Generated by `cargo xtask gen`; do not edit. -->\n\n# NASone error codes\n\n");
    t.push_str(
        "Read `error.code` in the envelope (or the process exit code). Never parse messages.\n\n",
    );
    t.push_str("| Code | Exit | Retryable | Description |\n|---|---|---|---|\n");
    for e in &catalog.errors {
        let _ = writeln!(
            t,
            "| `{}` | {} | {} | {} |",
            e.code.as_str(),
            e.exit_code,
            if e.retryable { "yes" } else { "no" },
            cell(&e.description)
        );
    }
    t.push_str(
        "\n`nas doctor` additionally exits 20 when there are warnings and 21 when a check fails.\n",
    );
    t
}

/// Skills whose name does not equal their registry tag(s). A skill listed here
/// gets every capability carrying any of its tags.
const SKILL_TAGS: &[(&str, &[&str])] = &[
    ("nasone-shares", &["share"]),
    ("nasone-users-permissions", &["user", "group", "permission"]),
    // ADR-003 §11 (L3-06 writes the skill itself): the `storage` tag.
    ("nasone-storage", &["storage"]),
];

/// Capabilities a skill gets by id prefix in addition to its tags. The Job
/// capabilities carry no tag of their own (only Job starters carry `job`),
/// and `nasone-storage` documents the whole Job flow (ADR-003 §11).
const SKILL_ID_PREFIXES: &[(&str, &[&str])] = &[("nasone-storage", &["job."])];

/// Capabilities relevant to a skill: `nasone-basics` gets all of them,
/// `nasone-<tag>` those tagged `<tag>` (or the tags given in `SKILL_TAGS`).
fn skill_capabilities<'a>(catalog: &'a Catalog, skill: &str) -> Vec<&'a CatalogCapability> {
    if skill == "nasone-basics" {
        return catalog.capabilities.iter().collect();
    }
    let tags: Vec<&str> = match SKILL_TAGS.iter().find(|(name, _)| *name == skill) {
        Some((_, tags)) => tags.to_vec(),
        None => vec![skill.strip_prefix("nasone-").unwrap_or(skill)],
    };
    let prefixes: &[&str] = SKILL_ID_PREFIXES
        .iter()
        .find(|(name, _)| *name == skill)
        .map_or(&[], |(_, p)| p);
    catalog
        .capabilities
        .iter()
        .filter(|c| {
            c.tags.iter().any(|t| tags.contains(&t.as_str()))
                || prefixes.iter().any(|p| c.id.starts_with(p))
        })
        .collect()
}

/// Compact command reference placed between the skill markers.
pub fn render_skill_block(catalog: &Catalog, skill: &str) -> String {
    let caps = skill_capabilities(catalog, skill);
    let mut t = String::new();
    t.push_str("Generated by `cargo xtask gen`; do not edit by hand. Full reference: `docs/reference/capabilities.md`.\n\n");
    if caps.is_empty() {
        t.push_str("No capabilities are registered for this skill yet.\n");
        return t;
    }
    t.push_str("| Command | MCP tool | Risk | What it does |\n|---|---|---|---|\n");
    for c in caps {
        let _ = writeln!(
            t,
            "| `{}` | {} | {}{} | {} |",
            cell(&usage(c)),
            mcp_cell(c),
            c.risk.as_str(),
            if dry_run_capable(c) { ", dry-run" } else { "" },
            cell(&c.summary)
        );
    }
    t
}

/// Replaces the text between the markers, keeping everything else.
pub fn replace_block(text: &str, block: &str) -> Result<String, String> {
    let text = lf(text);
    if text.matches(BEGIN).count() != 1 {
        return Err(format!("expected exactly one `{BEGIN}` marker"));
    }
    if text.matches(END).count() != 1 {
        return Err(format!("expected exactly one `{END}` marker"));
    }
    let begin = text.find(BEGIN).unwrap_or(0) + BEGIN.len();
    let end = text.find(END).unwrap_or(0);
    if end < begin {
        return Err("END marker comes before BEGIN marker".to_owned());
    }
    Ok(format!(
        "{}\n{}\n{}",
        &text[..begin],
        block.trim_end(),
        &text[end..]
    ))
}

// ---------------------------------------------------------------------------
// Driver
// ---------------------------------------------------------------------------

/// Computes every generated file as (path relative to `root`, content).
pub fn outputs(root: &Path, catalog: &Catalog) -> Result<Vec<(String, String)>, String> {
    let mut out = vec![
        (
            "docs/reference/capabilities.md".to_owned(),
            render_capabilities(catalog),
        ),
        (
            "docs/reference/errors.md".to_owned(),
            render_errors(catalog),
        ),
    ];
    let skills = root.join("skills");
    let mut names = Vec::new();
    if let Ok(rd) = fs::read_dir(&skills) {
        for entry in rd.flatten() {
            if entry.path().join("SKILL.md").is_file() {
                names.push(entry.file_name().to_string_lossy().into_owned());
            }
        }
    }
    names.sort();
    for name in names {
        let rel = format!("skills/{name}/SKILL.md");
        let current =
            fs::read_to_string(root.join(&rel)).map_err(|e| format!("read {rel}: {e}"))?;
        let next = replace_block(&current, &render_skill_block(catalog, &name))
            .map_err(|e| format!("{rel}: {e}"))?;
        out.push((rel, next));
    }
    Ok(out)
}

/// Writes (or with `check`, only compares) the generated files. Returns the
/// relative paths that were stale (check) or written (gen).
pub fn run(root: &Path, check: bool) -> Result<Vec<String>, String> {
    let catalog = build_catalog()?;
    let mut changed = Vec::new();
    for (rel, content) in outputs(root, &catalog)? {
        let path = root.join(&rel);
        let current = fs::read_to_string(&path).ok().map(|s| lf(&s));
        if current.as_deref() == Some(content.as_str()) {
            continue;
        }
        if !check {
            if let Some(dir) = path.parent() {
                fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
            }
            fs::write(&path, content.as_bytes()).map_err(|e| format!("write {rel}: {e}"))?;
        }
        changed.push(rel);
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    fn temp_root(skill: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "nasone-xtask-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let dir = root.join("skills/nasone-basics");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(dir.join("SKILL.md"), skill).expect("write");
        root
    }

    const SKILL: &str = "---\nname: nasone-basics\n---\nbefore\n<!-- BEGIN GENERATED: commands -->\nold\n<!-- END GENERATED: commands -->\nafter\n";

    #[test]
    fn output_is_deterministic_lf_and_sorted() {
        let c = build_catalog().expect("catalog");
        let a = render_capabilities(&c);
        assert_eq!(a, render_capabilities(&build_catalog().expect("catalog")));
        assert!(!a.contains('\r'));
        let ids: Vec<_> = c.capabilities.iter().map(|c| c.id.clone()).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        assert_eq!(ids, sorted);
        assert!(a.contains("nas share create media --volume volume1 --dry-run"));
        assert!(a.contains("\"dry_run\":true"));
        assert!(render_errors(&c).contains("| `E_PARTIAL` | 10 | no |"));
    }

    #[test]
    fn shares_skill_block_lists_the_share_capabilities() {
        let c = build_catalog().expect("catalog");
        let block = render_skill_block(&c, "nasone-shares");
        assert!(block.contains("`nas share delete <NAME>`"), "{block}");
        assert!(block.contains("`nas share create <NAME>"), "{block}");
        assert!(!block.contains("system info"), "{block}");
        assert!(!block.contains("No capabilities"), "{block}");
    }

    #[test]
    fn secret_flags_render_without_a_value_and_with_a_path() {
        let c = build_catalog().expect("catalog");
        let cap = c
            .capabilities
            .iter()
            .find(|c| c.id == "user.password.set")
            .expect("user.password.set");
        assert_eq!(
            usage(cap),
            "nas user password set <NAME> (--password-stdin | --password-file <path>)"
        );
        for text in [
            render_capabilities(&c),
            render_skill_block(&c, "nasone-basics"),
        ] {
            assert!(!text.contains("--password-stdin <"), "{text}");
            assert!(text.contains("--password-file <path>"), "{text}");
        }
        assert!(
            render_capabilities(&c)
                .contains("| `password` | `--password-stdin`, `--password-file <path>` |")
        );
        // Inside a table the alternative bar is escaped, so the row keeps
        // its five cells.
        assert!(
            render_skill_block(&c, "nasone-basics")
                .contains(r"(--password-stdin \| --password-file <path>)")
        );
    }

    #[test]
    fn secret_capabilities_are_not_listed_as_mcp_tools() {
        let c = build_catalog().expect("catalog");
        let secret: Vec<_> = c
            .capabilities
            .iter()
            .filter(|c| c.fields.iter().any(|f| f.secret))
            .collect();
        assert!(!secret.is_empty(), "the catalog has a secret capability");
        let docs = render_capabilities(&c);
        let skill = render_skill_block(&c, "nasone-basics");
        for cap in secret {
            for text in [&docs, &skill] {
                assert!(!text.contains(&cap.mcp_tool), "{}: {text}", cap.mcp_tool);
            }
            let row = format!(
                "| [`{}`](#{}) | `{}` | {NOT_ON_MCP} |",
                cap.id,
                cap.id.replace('.', ""),
                cap.cli
            );
            assert!(docs.contains(&row), "{row}");
            assert!(
                skill.contains(&format!("`{}` | {NOT_ON_MCP} |", cell(&usage(cap)))),
                "{skill}"
            );
        }
        assert!(docs.contains("- MCP tool: not available over MCP"));
        // Other capabilities keep their tool name.
        assert!(skill.contains("| `nas_share_create` |"), "{skill}");
        assert!(docs.contains("- MCP tool: `nas_user_create`"));
    }

    #[test]
    fn users_permissions_skill_block_lists_user_group_and_permission_capabilities() {
        let c = build_catalog().expect("catalog");
        let block = render_skill_block(&c, "nasone-users-permissions");
        for id in [
            "`nas user list`",
            "`nas user password set",
            "`nas group member add",
            "`nas share permission set",
        ] {
            assert!(block.contains(id), "{block}");
        }
        assert!(!block.contains("share create"), "{block}");
        assert!(!block.contains("No capabilities"), "{block}");
    }

    /// ADR-003 §11: `nasone-storage` (written by L3-06) gets the storage
    /// commands and the Job commands, nothing else, and only what the
    /// registry holds (§11: a skill never shows an unregistered command; at
    /// M3-1 that excludes the five M3-2 capabilities).
    #[test]
    fn storage_skill_block_lists_the_registered_storage_and_job_capabilities() {
        let c = build_catalog().expect("catalog");
        let block = render_skill_block(&c, "nasone-storage");
        for cmd in [
            "`nas storage disk list`",
            "`nas storage smart test",
            "`nas storage pool get",
            "`nas storage volume list`",
            "`nas job list",
            "`nas job get",
            "`nas job settle",
            "`nas job cancel",
        ] {
            assert!(block.contains(cmd), "{cmd}: {block}");
        }
        for other in ["share create", "user list", "doctor run", "audit verify"] {
            assert!(!block.contains(other), "{other}: {block}");
        }
        let registered = |id: &str| c.capabilities.iter().any(|x| x.id == id);
        for (id, cmd) in [
            ("storage.volume.create", "storage volume create"),
            ("storage.pool.create", "storage pool create"),
            ("storage.pool.delete", "storage pool delete"),
            ("storage.pool.repair", "storage pool repair"),
            ("storage.volume.delete", "storage volume delete"),
        ] {
            assert_eq!(block.contains(cmd), registered(id), "{id}: {block}");
        }
    }

    #[test]
    fn a_storage_skill_file_is_generated_like_the_others() {
        let root = temp_root(SKILL);
        let dir = root.join("skills/nasone-storage");
        fs::create_dir_all(&dir).expect("mkdir");
        fs::write(
            dir.join("SKILL.md"),
            SKILL.replace("nasone-basics", "nasone-storage"),
        )
        .expect("write");
        let catalog = build_catalog().expect("catalog");
        let out = outputs(&root, &catalog).expect("outputs");
        let (_, text) = out
            .iter()
            .find(|(rel, _)| rel == "skills/nasone-storage/SKILL.md")
            .expect("nasone-storage is generated");
        assert!(text.contains("`nas job settle"), "{text}");
        assert!(
            text.contains(
                "before
"
            ) && text.contains(
                "after
"
            ),
            "{text}"
        );
    }

    #[test]
    fn replacement_keeps_surrounding_text_and_is_idempotent() {
        let once = replace_block(SKILL, "NEW\nLINES\n").expect("replace");
        assert_eq!(
            once,
            "---\nname: nasone-basics\n---\nbefore\n<!-- BEGIN GENERATED: commands -->\nNEW\nLINES\n<!-- END GENERATED: commands -->\nafter\n"
        );
        assert_eq!(replace_block(&once, "NEW\nLINES\n").expect("again"), once);
    }

    #[test]
    fn missing_or_misordered_marker_is_an_error() {
        assert!(replace_block("no markers", "x").is_err());
        assert!(replace_block(&format!("{BEGIN}\n"), "x").is_err());
        assert!(replace_block(&format!("{END}\n{BEGIN}\n"), "x").is_err());
    }

    #[test]
    fn check_detects_drift_and_writes_nothing_then_gen_fixes_it() {
        let root = temp_root(SKILL);
        let stale = run(&root, true).expect("check");
        assert!(stale.contains(&"skills/nasone-basics/SKILL.md".to_owned()));
        assert!(stale.contains(&"docs/reference/errors.md".to_owned()));
        assert!(!root.join("docs").exists(), "check writes nothing");
        assert!(
            fs::read_to_string(root.join("skills/nasone-basics/SKILL.md"))
                .expect("read")
                .contains("old")
        );

        run(&root, false).expect("gen");
        assert!(run(&root, true).expect("check").is_empty());
        let skill = fs::read_to_string(root.join("skills/nasone-basics/SKILL.md")).expect("read");
        assert!(skill.starts_with("---\nname: nasone-basics\n---\nbefore\n"));
        assert!(skill.ends_with("after\n"));
        assert!(skill.contains("`nas_share_create`"));

        fs::write(root.join("docs/reference/errors.md"), "tampered").expect("tamper");
        assert_eq!(
            run(&root, true).expect("check"),
            vec!["docs/reference/errors.md".to_owned()]
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn crlf_checkout_is_not_drift() {
        let root = temp_root(SKILL);
        run(&root, false).expect("gen");
        let p = root.join("skills/nasone-basics/SKILL.md");
        let crlf = fs::read_to_string(&p).expect("read").replace('\n', "\r\n");
        fs::write(&p, crlf).expect("write");
        assert!(run(&root, true).expect("check").is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn skill_without_marker_fails_the_run() {
        let root = temp_root("no markers here\n");
        assert!(run(&root, true).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
