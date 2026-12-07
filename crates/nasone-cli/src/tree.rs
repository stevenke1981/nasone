//! Registry → clap command tree (ADR-001 §4.1).
//!
//! Capability id segments become nested subcommands (`share.create` →
//! `nas share create`). Each input field becomes a long flag (kebab-case);
//! optional booleans get `--x` / `--no-x`; arrays are repeatable; fields named
//! in `spec.positional` are also accepted positionally; enums list their
//! possible values.
//!
//! clap never prints anything itself: help and version flags are plain
//! switches handled by the runner, and every parse error is turned into an
//! envelope by the caller.

use std::collections::BTreeMap;

use clap::builder::PossibleValuesParser;
use clap::{Arg, ArgAction, ColorChoice, Command};
use nasone_core::registry::{FieldKind, InputField, RegisteredCapability, Registry};

/// Built-in `init` command name.
pub const CMD_INIT: &str = "init";
/// Built-in `version` command name.
pub const CMD_VERSION: &str = "version";
/// Built-in `help` command name (L-02).
pub const CMD_HELP: &str = "help";
/// Built-in `doctor` command name (L-03); also the `doctor.*` group.
pub const CMD_DOCTOR: &str = "doctor";
/// Built-in `approve <token>` (ADR-002 §4.5(b)).
pub const CMD_APPROVE: &str = "approve";
/// Built-in `migrate` (ADR-002 §7).
pub const CMD_MIGRATE: &str = "migrate";
/// Built-in `key` group (`key rotate`, ADR-002 §5).
pub const CMD_KEY: &str = "key";
/// `key rotate`.
pub const CMD_ROTATE: &str = "rotate";
/// The `audit` group: `audit.verify` (a capability) plus the built-in
/// `audit repair` and `audit reanchor` (ADR-002 §6.2).
pub const CMD_AUDIT: &str = "audit";
/// `audit repair`.
pub const CMD_REPAIR: &str = "repair";
/// `audit reanchor`.
pub const CMD_REANCHOR: &str = "reanchor";

/// The `job` group: `job.get`, `job.list`, `job.settle` and `job.cancel`
/// (capabilities) plus the built-in `job wait` (ADR-003 §6.3).
pub const CMD_JOB: &str = "job";
/// `job wait`.
pub const CMD_WAIT: &str = "wait";
/// Arg id of the `job wait` Job ID.
pub const ARG_JOB_ID: &str = "id";
/// Arg id of `job wait --timeout`.
pub const ARG_TIMEOUT: &str = "timeout";
/// Default `job wait --timeout` (seconds).
pub const WAIT_DEFAULT_SECS: u64 = 60;
/// Largest `job wait --timeout` (seconds).
pub const WAIT_MAX_SECS: u64 = 3600;

/// Seeds accepted by `nas init --seed` (ADR-003 §4.4) with what each holds.
pub const SEED_DESCRIPTIONS: [(&str, &str); 4] = [
    ("empty", "no disks"),
    ("bare-4bay", "4 unused disks, no pool"),
    (
        "home-4bay",
        "4 disks; healthy raid5 `pool1` on disk1-3; disk4 unused; `volume1` under 80% used; \
         the default users and groups",
    ),
    (
        "home-4bay-degraded",
        "like home-4bay, but disk2 has failed (health failing), `pool1` is degraded and \
         `volume1` is 92% used",
    ),
];

/// Seeds accepted by `nas init --seed`.
pub const SEEDS: [&str; 4] = [
    SEED_DESCRIPTIONS[0].0,
    SEED_DESCRIPTIONS[1].0,
    SEED_DESCRIPTIONS[2].0,
    SEED_DESCRIPTIONS[3].0,
];

/// `nas init --seed` help text: every seed and its content.
pub fn seed_help() -> String {
    let rows: Vec<String> = SEED_DESCRIPTIONS
        .iter()
        .map(|(n, d)| format!("{n} ({d})"))
        .collect();
    format!("Initial content: {}", rows.join("; "))
}

/// Global arg ids.
pub mod global {
    /// `--json`
    pub const JSON: &str = "json";
    /// `--dry-run`
    pub const DRY_RUN: &str = "dry_run";
    /// `--yes`
    pub const YES: &str = "yes";
    /// `--profile`
    pub const PROFILE: &str = "profile";
    /// `--state-dir`
    pub const STATE_DIR: &str = "state_dir";
    /// `--input`
    pub const INPUT: &str = "input";
    /// `--help`
    pub const HELP: &str = "help";
    /// `--version`
    pub const VERSION: &str = "version";
}

/// Arg id of `init --seed`.
pub const ARG_SEED: &str = "seed";
/// Arg id of the `approve` token.
pub const ARG_TOKEN: &str = "token";
/// Arg id of `--confirm-token` on high-risk capabilities.
pub const ARG_CONFIRM_TOKEN: &str = "confirm_token";
/// Arg id of the `help` topic words.
pub const ARG_TOPIC: &str = "topic";

/// Arg id of a field flag (`--x`).
pub fn field_arg_id(field: &str) -> String {
    format!("field:{field}")
}

/// Arg id of a negated boolean flag (`--no-x`).
pub fn negated_arg_id(field: &str) -> String {
    format!("no-field:{field}")
}

/// Arg id of a secret field's `--x-stdin` switch (ADR-002 §8).
pub fn secret_stdin_arg_id(field: &str) -> String {
    format!("secret-stdin:{field}")
}

/// Arg id of a secret field's `--x-file <PATH>` option (ADR-002 §8).
pub fn secret_file_arg_id(field: &str) -> String {
    format!("secret-file:{field}")
}

/// Arg id of a positional field.
pub fn positional_arg_id(field: &str) -> String {
    format!("pos:{field}")
}

fn kebab(name: &str) -> String {
    name.replace('_', "-")
}

fn base(cmd: Command) -> Command {
    cmd.disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args_override_self(true)
        .color(ColorChoice::Never)
}

fn switch(id: &'static str, long: &'static str, help: &'static str) -> Arg {
    Arg::new(id)
        .long(long)
        .action(ArgAction::SetTrue)
        .global(true)
        .help(help)
}

fn option(id: &'static str, long: &'static str, value: &'static str, help: &'static str) -> Arg {
    Arg::new(id)
        .long(long)
        .value_name(value)
        .action(ArgAction::Set)
        .num_args(1)
        .global(true)
        .help(help)
}

/// Global flags (ADR-001 §4.1). Environment fallbacks are applied by the
/// runner, not by clap, so tests can inject the environment.
fn global_args() -> Vec<Arg> {
    vec![
        switch(
            global::JSON,
            "json",
            "Print exactly one JSON envelope on stdout (default when stdout is not a TTY)",
        ),
        switch(
            global::DRY_RUN,
            "dry-run",
            "Plan a write without changing anything; returns the plan",
        ),
        switch(
            global::YES,
            "yes",
            "Accepted but has no effect; never replaces a plan token or human approval",
        ),
        option(
            global::PROFILE,
            "profile",
            "NAME",
            "Policy profile to use [env: NASONE_PROFILE]",
        ),
        option(
            global::STATE_DIR,
            "state-dir",
            "PATH",
            "Root directory for configuration and state [env: NASONE_STATE_DIR]",
        ),
        option(
            global::INPUT,
            "input",
            "@FILE|-|JSON",
            "Whole input as JSON; mutually exclusive with field flags",
        )
        .allow_hyphen_values(true),
        switch(global::HELP, "help", "Show help").short('h'),
        switch(global::VERSION, "version", "Show version"),
    ]
}

fn value_name(field: &InputField) -> String {
    match &field.kind {
        FieldKind::Integer => "INT".to_owned(),
        FieldKind::Number => "NUMBER".to_owned(),
        FieldKind::Boolean => "BOOL".to_owned(),
        _ => field.name.to_uppercase(),
    }
}

fn with_values(arg: Arg, field: &InputField) -> Arg {
    let arg = arg.value_name(value_name(field)).num_args(1);
    match &field.kind {
        FieldKind::Enum(values) => arg.value_parser(PossibleValuesParser::new(values.clone())),
        FieldKind::Boolean => arg.value_parser(PossibleValuesParser::new(["true", "false"])),
        FieldKind::Integer | FieldKind::Number => arg.allow_negative_numbers(true),
        FieldKind::String => arg,
    }
}

fn field_help(field: &InputField) -> String {
    let mut help = field.description.clone().unwrap_or_default();
    let mut tags = Vec::new();
    if field.required {
        tags.push("required");
    }
    if field.array {
        tags.push("repeatable");
    }
    if !tags.is_empty() {
        if !help.is_empty() {
            help.push(' ');
        }
        help.push_str(&format!("[{}]", tags.join(", ")));
    }
    help
}

/// The leaf command of one capability, named `name` (its last path segment).
pub fn capability_command(name: &str, cap: &RegisteredCapability) -> Command {
    let spec = cap.spec();
    let mut cmd = base(Command::new(name.to_owned()))
        .about(spec.summary)
        .long_about(spec.description);
    if cap.is_high_risk() {
        cmd = cmd.arg(
            Arg::new(ARG_CONFIRM_TOKEN)
                .long("confirm-token")
                .value_name("TOKEN")
                .num_args(1)
                .action(ArgAction::Set)
                .help(
                    "Plan token from `--dry-run` (plan.confirmation.token); runs the plan once                      a human approved it",
                ),
        );
    }
    // Positionals take consecutive indexes. Only the trailing one may be
    // variadic (an array field): clap requires every earlier positional to
    // take exactly one value, and rejects a multi-valued positional that is
    // not last (`Command::debug_assert`).
    let positionals: Vec<&InputField> = spec
        .positional
        .iter()
        .filter_map(|pos| cap.fields().iter().find(|f| f.name == *pos && !f.secret))
        .collect();
    let last = positionals.len().saturating_sub(1);
    for (index, field) in positionals.into_iter().enumerate() {
        let variadic = field.array && index == last;
        let arg = with_values(
            Arg::new(positional_arg_id(&field.name))
                .index(index + 1)
                .action(if variadic {
                    ArgAction::Append
                } else {
                    ArgAction::Set
                }),
            field,
        )
        .help(field_help(field));
        cmd = cmd.arg(if variadic { arg.num_args(1..) } else { arg });
    }
    for field in cap.fields() {
        let long = kebab(&field.name);
        if field.secret {
            // No valued flag: the secret never travels on argv (ADR-002 §8).
            cmd = cmd
                .arg(
                    Arg::new(secret_stdin_arg_id(&field.name))
                        .long(format!("{long}-stdin"))
                        .action(ArgAction::Count)
                        .help(format!(
                            "Read `{}` from stdin: one value, one trailing LF or CRLF removed",
                            field.name
                        )),
                )
                .arg(
                    Arg::new(secret_file_arg_id(&field.name))
                        .long(format!("{long}-file"))
                        .value_name("PATH")
                        .num_args(1)
                        .action(ArgAction::Append)
                        .help(format!(
                            "Read `{}` from a file (same rules as stdin)",
                            field.name
                        )),
                );
            continue;
        }
        if field.kind == FieldKind::Boolean && !field.array {
            cmd = cmd
                .arg(
                    Arg::new(field_arg_id(&field.name))
                        .long(long.clone())
                        .action(ArgAction::Count)
                        .help(field_help(field)),
                )
                .arg(
                    Arg::new(negated_arg_id(&field.name))
                        .long(format!("no-{long}"))
                        .action(ArgAction::Count)
                        .help(format!("Set `{}` to false", field.name)),
                );
        } else {
            cmd = cmd.arg(
                with_values(
                    Arg::new(field_arg_id(&field.name))
                        .long(long)
                        .action(ArgAction::Append),
                    field,
                )
                .help(field_help(field)),
            );
        }
    }
    cmd
}

#[derive(Default)]
struct Node<'a> {
    leaf: Option<&'a RegisteredCapability>,
    children: BTreeMap<String, Node<'a>>,
}

fn node_command<'a>(name: &str, node: &Node<'a>, top: bool) -> Command {
    if let Some(cap) = node.leaf {
        return capability_command(name, cap);
    }
    // `nas doctor` alone is the doctor hook (L-03); other groups need a leaf.
    let required = !(top && name == CMD_DOCTOR);
    let mut cmd = base(Command::new(name.to_owned()))
        .about(format!("{name} commands"))
        .subcommand_required(required);
    for (child, n) in &node.children {
        cmd = cmd.subcommand(node_command(child, n, false));
    }
    // `nas doctor --category x` is `nas doctor run --category x`: the group
    // also accepts the flags of its `run` leaf.
    if !required && let Some(run) = node.children.get("run").and_then(|n| n.leaf) {
        for arg in capability_command("run", run).get_arguments() {
            if !arg.is_positional() {
                cmd = cmd.arg(arg.clone());
            }
        }
    }
    cmd
}

/// The full `nas` command tree for `registry`, plus the built-in commands.
pub fn build_command(registry: &Registry) -> Command {
    let mut root = Node::default();
    for cap in registry.iter() {
        let mut node = &mut root;
        for seg in cap.cli_path() {
            node = node.children.entry(seg.clone()).or_default();
        }
        node.leaf = Some(cap);
    }
    let mut cmd = base(Command::new("nas"))
        .about("NASone: an agent-first NAS control plane")
        .args(global_args())
        .subcommand(
            base(Command::new(CMD_INIT)).about(INIT_ABOUT).arg(
                Arg::new(ARG_SEED)
                    .long("seed")
                    .value_name("SEED")
                    .num_args(1)
                    .required(true)
                    .value_parser(PossibleValuesParser::new(SEEDS))
                    .help(seed_help()),
            ),
        )
        .subcommand(base(Command::new(CMD_VERSION)).about("Show the version"))
        .subcommand(
            base(Command::new(CMD_HELP))
                .about("Show help for commands and capabilities")
                .arg(Arg::new(ARG_TOPIC).num_args(0..).action(ArgAction::Append)),
        );
    if !root.children.contains_key(CMD_DOCTOR) {
        cmd = cmd
            .subcommand(base(Command::new(CMD_DOCTOR)).about("Diagnose configuration and state"));
    }
    cmd = cmd
        .subcommand(
            base(Command::new(CMD_APPROVE)).about(APPROVE_ABOUT).arg(
                Arg::new(ARG_TOKEN)
                    .value_name("TOKEN")
                    .required(true)
                    .num_args(1)
                    .help("Plan token from `--dry-run` (plan.confirmation.token)"),
            ),
        )
        .subcommand(base(Command::new(CMD_MIGRATE)).about(MIGRATE_ABOUT))
        .subcommand(
            base(Command::new(CMD_KEY))
                .about("Plan-token key commands")
                .subcommand_required(true)
                .subcommand(base(Command::new(CMD_ROTATE)).about(ROTATE_ABOUT)),
        );
    let mut audit = None;
    let mut job = None;
    for (name, node) in &root.children {
        let sub = node_command(name, node, true);
        if name == CMD_AUDIT {
            audit = Some(sub);
        } else if name == CMD_JOB {
            job = Some(sub);
        } else {
            cmd = cmd.subcommand(sub);
        }
    }
    let audit = audit
        .unwrap_or_else(|| {
            base(Command::new(CMD_AUDIT))
                .about("audit commands")
                .subcommand_required(true)
        })
        .subcommand(base(Command::new(CMD_REPAIR)).about(REPAIR_ABOUT))
        .subcommand(base(Command::new(CMD_REANCHOR)).about(REANCHOR_ABOUT));
    let job = job
        .unwrap_or_else(|| {
            base(Command::new(CMD_JOB))
                .about("job commands")
                .subcommand_required(true)
        })
        .subcommand(
            base(Command::new(CMD_WAIT))
                .about(WAIT_ABOUT)
                .arg(
                    Arg::new(ARG_JOB_ID)
                        .value_name("ID")
                        .required(true)
                        .num_args(1)
                        .value_parser(clap::value_parser!(u64))
                        .help("Job ID (`job.id` of the capability that started it)"),
                )
                .arg(
                    Arg::new(ARG_TIMEOUT)
                        .long("timeout")
                        .value_name("SECS")
                        .num_args(1)
                        .action(ArgAction::Set)
                        .value_parser(clap::value_parser!(u64).range(1..=3600))
                        .help(format!(
                            "Give up after this many seconds (1-{WAIT_MAX_SECS}, default \
                             {WAIT_DEFAULT_SECS}); the Job is not affected"
                        )),
                ),
        );
    cmd.subcommand(audit).subcommand(job)
}

/// `nas approve` summary.
pub const APPROVE_ABOUT: &str =
    "Approve a plan token at a terminal (writes the approval ledger; needs a terminal)";
/// `nas init` summary.
pub const INIT_ABOUT: &str =
    "Create the initial state for a profile (the only command that creates files)";
/// `nas migrate` summary.
pub const MIGRATE_ABOUT: &str = "Upgrade a profile's state to the current schema (v1 to v2 to v3, \
     one committed step at a time; adds data only; no terminal needed)";
/// `nas job wait` summary.
pub const WAIT_ABOUT: &str = "Wait for a Job to finish and settle it: polls once a second; \
     stops with E_TIMEOUT (exit 9) after --timeout seconds without touching the Job";
/// `nas key rotate` summary.
pub const ROTATE_ABOUT: &str =
    "Replace the plan-token key; every pending token and approval stops working (needs a terminal)";
/// `nas audit repair` summary.
pub const REPAIR_ABOUT: &str =
    "Append committed audit lines missing from audit.jsonl (no terminal needed)";
/// `nas audit reanchor` summary.
pub const REANCHOR_ABOUT: &str =
    "Acknowledge a broken audit chain and start a new anchor (needs a terminal)";
