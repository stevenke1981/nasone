//! The `nas` command-line front end (ADR-001 §4.1, task L-01).
//!
//! [`run`] is the whole program as a library function, so tests drive it
//! in-process with an injected environment, stdin, composition and output
//! streams; `main.rs` only wires the real process into it.
//!
//! Flow: registry → clap tree ([`tree`]) → parse (clap errors become
//! `E_USAGE`/`E_VALIDATION` envelopes) → built-in command or capability →
//! raw input ([`input`]) → [`LocalInvoker`] → envelope → output
//! ([`output`]); the exit code is the envelope's (ADR-001 §3.3).

pub mod compose;
pub mod json;
pub mod output;
pub mod terminal;
pub mod tree;

mod builtin;
mod confirm;
mod help;
pub mod input;
mod job;
mod maint;

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use clap::error::{ContextKind, ErrorKind};
use clap::{ArgMatches, Command};
use nasone_core::envelope::{Envelope, Meta};
use nasone_core::error::NasError;
use nasone_core::invoke::{Actor, ActorKind, InvokeRequest, Invoker, LocalInvoker, Via};
use nasone_core::policy::{
    DEFAULT_PROFILE, PROFILE_ENV, ResolvedProfile, load_profiles_config, resolve_profile,
    resolve_state_dir,
};
use nasone_core::registry::{Registry, Risk};

pub use compose::{Compose, Production};
pub use json::Json;
pub use terminal::{NoTerminal, OpenTerminal, Terminal};

/// Process environment as seen by [`run`].
pub struct Runtime<'a> {
    /// Environment variable lookup.
    pub env: &'a dyn Fn(&str) -> Option<OsString>,
    /// Whether stdout is a terminal (decides the `--json` default).
    pub stdout_is_terminal: bool,
    /// Whether stderr is a terminal (a condition for confirmation prompts,
    /// ADR-002 §4.5(a)).
    pub stderr_is_terminal: bool,
    /// Source for `--input -`.
    pub stdin: &'a mut dyn Read,
    /// Registry and backend provider.
    pub compose: &'a dyn Compose,
    /// Opens the controlled terminal (`CONIN$`/`CONOUT$`, `/dev/tty`) that
    /// confirmations are typed on; never stdin.
    pub terminal: &'a OpenTerminal,
}

/// Runs the `nas` binary in the real process and returns its exit code.
pub fn main_entry() -> i32 {
    let env = |k: &str| std::env::var_os(k);
    let mut stdin = std::io::stdin();
    let production = Production::default();
    let mut rt = Runtime {
        env: &env,
        stdout_is_terminal: std::io::stdout().is_terminal(),
        stderr_is_terminal: std::io::stderr().is_terminal(),
        stdin: &mut stdin,
        compose: &production,
        terminal: &terminal::open_controlled,
    };
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    run(std::env::args_os(), &mut rt, &mut out, &mut err)
}

/// Runs `nas` with `args` (including the program name) and returns the exit
/// code. In `--json` mode `out` receives exactly one envelope; diagnostics go
/// to `err`.
pub fn run<I, T>(args: I, rt: &mut Runtime<'_>, out: &mut dyn Write, err: &mut dyn Write) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString>,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let json_mode = wants_json(&args) || !rt.stdout_is_terminal;
    let mut session = Session::new(rt, json_mode);
    let result = session.dispatch(&args, err);
    let (result, exit_override) = match result {
        Output::Exit(env, code) => (Output::Envelope(env), Some(code)),
        other => (other, None),
    };
    match result {
        Output::Envelope(mut env) => {
            if rt.compose.fault_injection_active() {
                note_fault_injection(&mut env);
            }
            let written = if json_mode {
                output::write_json(&env, out)
            } else {
                output::write_human(&env, out, err)
            };
            if let Err(e) = written {
                let _ = writeln!(err, "nas: cannot write output: {e}");
                return NasError::internal("output failed").exit_code();
            }
            exit_override.unwrap_or_else(|| env.exit_code())
        }
        Output::Exit(..) => unreachable!("normalized above"),
        Output::Text { stdout, code } => {
            let _ = out.write_all(stdout.as_bytes());
            code
        }
        Output::Stderr { text, code } => {
            let _ = err.write_all(text.as_bytes());
            code
        }
    }
}

/// Adds `W_FAULT_INJECTION_ACTIVE` once (ADR-002 §9).
pub fn note_fault_injection(env: &mut Envelope) {
    use nasone_core::envelope::{Warning, warning::W_FAULT_INJECTION_ACTIVE};
    if !env
        .warnings
        .iter()
        .any(|w| w.code == W_FAULT_INJECTION_ACTIVE)
    {
        env.warnings.push(Warning::new(
            W_FAULT_INJECTION_ACTIVE,
            "NASONE_MOCK_FAULT or NASONE_MOCK_JOB_SECS is set: the mock backend injects failures or simulated Job durations",
        ));
    }
}

/// `--json` anywhere before a `--` terminator.
fn wants_json(args: &[OsString]) -> bool {
    args.iter()
        .skip(1)
        .take_while(|a| *a != "--")
        .any(|a| a == "--json")
}

/// `--help` or `-h` anywhere before a `--` terminator.
fn wants_help(args: &[OsString]) -> bool {
    args.iter()
        .skip(1)
        .take_while(|a| *a != "--")
        .any(|a| a == "--help" || a == "-h")
}

pub(crate) enum Output {
    Envelope(Box<Envelope>),
    /// Envelope whose exit code is not the envelope's own (`nas doctor`
    /// exits 20/21 on a successful report).
    Exit(Box<Envelope>, i32),
    /// Human-mode text on stdout (help text).
    Text {
        stdout: String,
        code: i32,
    },
    /// Human-mode text on stderr (clap usage errors).
    Stderr {
        text: String,
        code: i32,
    },
}

/// Global flags after parsing.
#[derive(Default)]
pub(crate) struct Globals {
    pub dry_run: bool,
    pub profile: Option<String>,
    pub state_dir: Option<PathBuf>,
    pub input: Option<String>,
    pub help: bool,
    pub version: bool,
    pub confirm_token: Option<String>,
}

impl Globals {
    fn from_matches(m: &ArgMatches) -> Self {
        let flag = |id: &str| m.try_get_one::<bool>(id).ok().flatten() == Some(&true);
        let value = |id: &str| m.try_get_one::<String>(id).ok().flatten().cloned();
        Self {
            dry_run: flag(tree::global::DRY_RUN),
            profile: value(tree::global::PROFILE),
            state_dir: value(tree::global::STATE_DIR).map(PathBuf::from),
            input: value(tree::global::INPUT),
            help: flag(tree::global::HELP),
            version: flag(tree::global::VERSION),
            confirm_token: value(tree::ARG_CONFIRM_TOKEN),
        }
    }
}

pub(crate) struct Session<'r, 'a> {
    pub rt: &'r mut Runtime<'a>,
    pub json_mode: bool,
    pub started: Instant,
    pub profile_name: String,
    pub globals: Globals,
    /// The run's request ID: one per `nas` invocation, shared by its
    /// envelope and any audit line written for it.
    request_id: String,
}

impl<'r, 'a> Session<'r, 'a> {
    fn new(rt: &'r mut Runtime<'a>, json_mode: bool) -> Self {
        let profile_name = non_empty((rt.env)(PROFILE_ENV))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| DEFAULT_PROFILE.to_owned());
        Self {
            rt,
            json_mode,
            started: Instant::now(),
            profile_name,
            globals: Globals::default(),
            request_id: new_request_id(),
        }
    }

    pub fn request_id(&self) -> String {
        self.request_id.clone()
    }

    pub fn meta(&self, revision: Option<u64>) -> Meta {
        let info = self.rt.compose.backend_info();
        Meta {
            profile: self.profile_name.clone(),
            backend: info.kind.to_owned(),
            simulated: info.simulated,
            revision,
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    pub fn failure(&self, capability: &str, e: NasError) -> Output {
        Output::Envelope(Box::new(Envelope::failure(
            capability,
            self.request_id(),
            self.globals.dry_run,
            e,
            self.meta(None),
        )))
    }

    pub fn success(&self, capability: &str, data: Json, revision: Option<u64>) -> Output {
        Output::Envelope(Box::new(Envelope::success(
            capability,
            self.request_id(),
            data,
            self.meta(revision),
        )))
    }

    pub fn actor(&self) -> Actor {
        let name = ["USERNAME", "USER"]
            .iter()
            .find_map(|k| non_empty((self.rt.env)(k)))
            .map(|v| v.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unknown".to_owned());
        // The CLI cannot tell people from agents; an interactive terminal is
        // the best available signal.
        let kind = if self.rt.stdout_is_terminal {
            ActorKind::Human
        } else {
            ActorKind::Agent
        };
        Actor::new(kind, name, Via::Cli)
    }

    /// State dir and resolved profile; never touches the filesystem except
    /// reading `config.toml`.
    pub fn resolve(&self) -> Result<(PathBuf, ResolvedProfile), NasError> {
        let state_dir = resolve_state_dir(self.globals.state_dir.as_deref(), self.rt.env)?;
        let resolved = resolve_profile(&self.profile_name, load_profiles_config(&state_dir))?;
        Ok((state_dir, resolved))
    }

    /// The controlled terminal, if a confirmation prompt may be shown
    /// (ADR-002 §4.5(a)): the controlling console opens, stderr is a
    /// terminal and JSON mode is off. Whether stdin is redirected does not
    /// matter.
    pub fn controlled_terminal(&self) -> Result<Box<dyn Terminal>, NoTerminal> {
        let term = (self.rt.terminal)().map_err(|_| NoTerminal::Unavailable)?;
        if !self.rt.stderr_is_terminal {
            return Err(NoTerminal::StderrNotTerminal);
        }
        if self.json_mode {
            return Err(NoTerminal::JsonMode);
        }
        Ok(term)
    }

    fn dispatch(&mut self, args: &[OsString], err: &mut dyn Write) -> Output {
        let (registry, registry_error) = match self.rt.compose.registry(None) {
            Ok(r) => (r, None),
            Err(e) => (Registry::new(), Some(e)),
        };
        let mut cmd = tree::build_command(&registry);
        let matches = match cmd.try_get_matches_from_mut(args) {
            Ok(m) => m,
            // `--help` wins over any other parse error (a group without its
            // subcommand, a missing required flag).
            Err(_) if wants_help(args) => {
                let path = command_path(&cmd, args);
                return help::help(self, &cmd, &registry, &path);
            }
            Err(e) => return self.clap_error(&e, registry_error, &cmd, args, &registry),
        };
        let mut path = Vec::new();
        let mut leaf = &matches;
        while let Some((name, sub)) = leaf.subcommand() {
            path.push(name.to_owned());
            leaf = sub;
        }
        self.globals = Globals::from_matches(leaf);
        if let Some(p) = self.globals.profile.clone().filter(|p| !p.is_empty()) {
            self.profile_name = p;
        }
        if self.globals.help {
            return help::help(self, &cmd, &registry, &path);
        }
        let Some(first) = path.first().map(String::as_str) else {
            if self.globals.version {
                return builtin::version(self);
            }
            let e = NasError::usage("missing command").with_hint("see `nas help`");
            if !self.json_mode {
                return Output::Stderr {
                    text: format!("nas: missing command\n\n{}", cmd.render_help()),
                    code: e.exit_code(),
                };
            }
            return self.failure("cli.usage", e);
        };
        match (first, path.len()) {
            (tree::CMD_VERSION, _) => builtin::version(self),
            (tree::CMD_HELP, _) => {
                let topic: Vec<String> = leaf
                    .try_get_many::<String>(tree::ARG_TOPIC)
                    .ok()
                    .flatten()
                    .map(|v| v.cloned().collect())
                    .unwrap_or_default();
                help::help(self, &cmd, &registry, &topic)
            }
            (tree::CMD_INIT, _) => {
                let seed = leaf
                    .try_get_one::<String>(tree::ARG_SEED)
                    .ok()
                    .flatten()
                    .cloned()
                    .unwrap_or_default();
                builtin::init(self, &seed, err)
            }
            (tree::CMD_APPROVE, _) => {
                let token = leaf
                    .try_get_one::<String>(tree::ARG_TOKEN)
                    .ok()
                    .flatten()
                    .cloned()
                    .unwrap_or_default();
                maint::approve(self, &token, err)
            }
            (tree::CMD_MIGRATE, _) => maint::migrate(self, err),
            (tree::CMD_JOB, _) if path.get(1).map(String::as_str) == Some(tree::CMD_WAIT) => {
                let id = leaf
                    .try_get_one::<u64>(tree::ARG_JOB_ID)
                    .ok()
                    .flatten()
                    .copied()
                    .unwrap_or_default();
                let timeout = leaf
                    .try_get_one::<u64>(tree::ARG_TIMEOUT)
                    .ok()
                    .flatten()
                    .copied();
                job::wait(self, id, timeout, err)
            }
            (tree::CMD_KEY, _) if path.get(1).map(String::as_str) == Some(tree::CMD_ROTATE) => {
                maint::rotate_key(self, err)
            }
            (tree::CMD_AUDIT, _) if path.get(1).map(String::as_str) == Some(tree::CMD_REPAIR) => {
                maint::repair(self, err)
            }
            (tree::CMD_AUDIT, _) if path.get(1).map(String::as_str) == Some(tree::CMD_REANCHOR) => {
                maint::reanchor(self, err)
            }
            // `nas doctor` alone is `nas doctor run`.
            (tree::CMD_DOCTOR, 1) => {
                let run = [tree::CMD_DOCTOR.to_owned(), "run".to_owned()];
                if registry.by_cli_path(&run).is_some() {
                    self.invoke(registry, &run, leaf, err)
                } else {
                    builtin::doctor(self, registry_error)
                }
            }
            _ => match registry.by_cli_path(&path) {
                Some(_) => self.invoke(registry, &path, leaf, err),
                None => self.failure(
                    "cli.usage",
                    registry_error.unwrap_or_else(|| {
                        NasError::internal(format!("no capability at `nas {}`", path.join(" ")))
                    }),
                ),
            },
        }
    }

    fn clap_error(
        &self,
        e: &clap::Error,
        registry_error: Option<NasError>,
        cmd: &Command,
        args: &[OsString],
        registry: &Registry,
    ) -> Output {
        if let (Some(re), ErrorKind::InvalidSubcommand) = (registry_error, e.kind()) {
            return self.failure("cli.usage", re);
        }
        let secret_cap = registry
            .by_cli_path(&command_path(cmd, args))
            .filter(|c| c.has_secret_input());
        // clap quotes the offending argument; for a capability with secret
        // input that could be the secret itself (`--password=x`, an extra
        // positional), so its text is replaced by a fixed one (ADR-002 §8).
        let rendered = match (secret_cap, e.get(ContextKind::InvalidArg)) {
            (Some(_), Some(clap::error::ContextValue::String(flag))) if flag.starts_with('-') => {
                format!(
                    "error: unknown flag `{}`
",
                    flag.split('=').next().unwrap_or_default()
                )
            }
            (Some(cap), _) => format!(
                "error: invalid command line for `{}`; details are withheld because it takes secret input
",
                cap.id()
            ),
            (None, _) => e.render().to_string(),
        };
        if let Some(cap) = secret_cap
            && !(e.kind() == ErrorKind::UnknownArgument
                && matches!(e.get(ContextKind::InvalidArg),
                    Some(clap::error::ContextValue::String(f)) if f.starts_with('-')))
        {
            let nas = NasError::usage(first_line(&rendered))
                .with_detail("capability", cap.id())
                .with_detail("reason", "usage")
                .with_hint(format!("see `nas help {}`", cap.cli_path().join(" ")));
            return if self.json_mode {
                self.failure(cap.id(), nas)
            } else {
                Output::Stderr {
                    text: rendered,
                    code: nas.exit_code(),
                }
            };
        }
        // An unknown flag on a known capability is an unknown input field
        // (ADR-001 G7), like an unknown key in MCP input.
        if e.kind() == ErrorKind::UnknownArgument
            && let Some(clap::error::ContextValue::String(flag)) = e.get(ContextKind::InvalidArg)
            && flag.starts_with('-')
            && let Some(cap) = registry.by_cli_path(&command_path(cmd, args))
        {
            let allowed: Vec<String> = cap.fields().iter().flat_map(|f| f.flags()).collect();
            let flag_name = flag.split('=').next().unwrap_or(flag).to_owned();
            let mut nas = NasError::validation(format!("unknown flag `{flag_name}`"))
                .with_detail("capability", cap.id())
                .with_detail("field", flag_name.as_str())
                .with_detail("reason", "unknown_field")
                .with_hint(format!("see `nas help {}`", cap.cli_path().join(" ")));
            if let Some(s) = suggest(&flag_name, &allowed) {
                nas = nas.with_detail("suggestion", s);
            }
            nas = nas.with_detail("allowed", allowed);
            return if self.json_mode {
                self.failure(cap.id(), nas)
            } else {
                Output::Stderr {
                    text: rendered,
                    code: nas.exit_code(),
                }
            };
        }
        // A value outside a field's possible values is an input error (as it
        // is for MCP); a missing value is a usage error.
        let bad_value = matches!(
            e.get(ContextKind::InvalidValue),
            Some(clap::error::ContextValue::String(v)) if !v.is_empty()
        );
        let mut nas = if e.kind() == ErrorKind::InvalidValue && bad_value {
            NasError::validation(first_line(&rendered)).with_detail("reason", "invalid_value")
        } else {
            NasError::usage(first_line(&rendered))
        };
        nas = nas.with_detail("kind", format!("{:?}", e.kind()));
        if let Some(arg) = e.get(ContextKind::InvalidArg) {
            nas = nas.with_detail("arg", arg.to_string());
        }
        if let Some(clap::error::ContextValue::String(v)) = e.get(ContextKind::InvalidValue) {
            nas = nas.with_detail("value", v.as_str());
        }
        nas = nas.with_hint("see `nas help`");
        if self.json_mode {
            self.failure("cli.usage", nas)
        } else {
            Output::Stderr {
                text: rendered,
                code: nas.exit_code(),
            }
        }
    }

    fn invoke(
        &mut self,
        registry: Registry,
        path: &[String],
        leaf: &ArgMatches,
        err: &mut dyn Write,
    ) -> Output {
        let Some(cap) = registry.by_cli_path(path) else {
            return self.failure("cli.usage", NasError::internal("capability vanished"));
        };
        let id = cap.id();
        let used = input::used_field_args(cap, leaf);
        let raw = match &self.globals.input {
            // stdin cannot carry both the whole input and a secret.
            Some(spec)
                if spec == "-"
                    && cap.has_secret_input()
                    && used.iter().any(|u| u.ends_with("-stdin")) =>
            {
                Err(
                    NasError::usage("stdin cannot supply both --input and a secret")
                        .with_detail("capability", id)
                        .with_detail("reason", "stdin_used_twice"),
                )
            }
            Some(_) if !used.is_empty() => Err(input::input_with_flags(cap, &used)),
            Some(spec) => input::read_input_for(cap, spec, self.rt.stdin),
            None => input::from_args_with(cap, leaf, self.rt.stdin),
        };
        let raw = match raw {
            Ok(v) => v,
            Err(e) => return self.failure(id, e),
        };
        let (state_dir, resolved) = match self.resolve() {
            Ok(r) => r,
            Err(e) => return self.failure(id, e),
        };
        if let Some(ce) = &resolved.config_error {
            let _ = writeln!(
                err,
                "nas: warning: {} (using a read-only profile)",
                ce.message
            );
        }
        self.profile_name = resolved.profile.name.clone();
        let backend = match self.rt.compose.backend(&state_dir, &resolved.profile.name) {
            Ok(b) => b,
            Err(e) => return self.failure(id, e),
        };
        // Rebuild with runtime context (the doctor needs the state dir and
        // config error); the tree registry only carried specs.
        drop(registry);
        let env = compose::RegistryEnv {
            state_dir: state_dir.clone(),
            config_error: resolved.config_error.clone(),
        };
        let registry = match self.rt.compose.registry(Some(&env)) {
            Ok(r) => Arc::new(r),
            Err(e) => return self.failure(id, e),
        };
        self.rt.compose.registry_shared(&registry);
        // The raw input goes to the invoker unchanged (not through
        // `InvokeRequest::from_raw_input`), so transport fields inside
        // `--input` get exactly the checks MCP input gets, including a
        // `dry_run` key on read capabilities.
        // `--dry-run` absent is "not given" (None), never an explicit false,
        // so read capabilities accept the call (ADR-002 §9).
        let dry_run = self.globals.dry_run.then_some(true);
        let confirm_token = self.globals.confirm_token.clone();
        let high_risk = registry.get(id).is_some_and(|c| c.is_high_risk());
        // Every call re-reads config.toml for its policy (ADR-002 §4.4). The
        // CLI has no process-wide `--max-risk`: the profile alone limits it.
        let invoker = LocalInvoker::new(Arc::clone(&registry), Arc::clone(&backend), resolved)
            .with_config_dir(state_dir)
            .with_max_risk(Risk::Admin);
        // A high-risk execution at a controlled terminal is confirmed there
        // in this process: plan, prompt, redeem (ADR-002 §4.5(a)). Otherwise
        // the invoker answers `token_missing` / `approval_pending` or finds
        // the ledger approval.
        if high_risk
            && !confirm::is_dry_run(dry_run, &raw)
            && let Ok(term) = self.controlled_terminal()
        {
            let cap = registry.get(id).expect("checked above");
            return confirm::confirm_and_run(
                self,
                confirm::Confirm {
                    invoker: &invoker,
                    backend: &*backend,
                    cap,
                    raw,
                    token: confirm_token,
                },
                term,
            );
        }
        let mut req = InvokeRequest::new(id, raw, self.actor()).with_dry_run(dry_run);
        if let Some(t) = confirm_token {
            req = req.with_confirm_token(t);
        }
        let envelope = invoker.invoke(req);
        // `nas audit verify` exits 7 on a break (ADR-002 §6.3); MCP gets the
        // report as data.
        if id == nasone_doctor::AUDIT_VERIFY_ID {
            return Output::Envelope(Box::new(maint::verify_exit(envelope)));
        }
        // A successful doctor report exits 0/20/21 (ADR-001 §3.3); a failed
        // envelope keeps its normal exit code.
        if id == nasone_doctor::DOCTOR_RUN_ID
            && envelope.ok
            && !envelope.dry_run
            && let Some(code) = envelope
                .data
                .as_ref()
                .and_then(nasone_doctor::DoctorReport::exit_code_from_data)
        {
            return Output::Exit(Box::new(envelope), code);
        }
        Output::Envelope(Box::new(envelope))
    }
}

/// Subcommand path named by `args` (stops at the first leaf command).
fn command_path(cmd: &Command, args: &[OsString]) -> Vec<String> {
    const VALUE_GLOBALS: [&str; 3] = ["--profile", "--state-dir", "--input"];
    let mut path = Vec::new();
    let mut current = cmd;
    let mut skip = false;
    for arg in args.iter().skip(1) {
        if skip {
            skip = false;
            continue;
        }
        let a = arg.to_string_lossy();
        if a == "--" || current.get_subcommands().next().is_none() {
            break;
        }
        if a.starts_with('-') {
            skip = VALUE_GLOBALS.contains(&a.as_ref());
            continue;
        }
        match current.find_subcommand(a.as_ref()) {
            Some(sub) => {
                path.push(a.into_owned());
                current = sub;
            }
            None => break,
        }
    }
    path
}

/// Closest allowed flag within edit distance 2, if any.
fn suggest(flag: &str, allowed: &[String]) -> Option<String> {
    fn distance(a: &str, b: &str) -> usize {
        let b: Vec<char> = b.chars().collect();
        let mut prev: Vec<usize> = (0..=b.len()).collect();
        for (i, ca) in a.chars().enumerate() {
            let mut cur = vec![i + 1];
            for (j, cb) in b.iter().enumerate() {
                let sub = prev[j] + usize::from(ca != *cb);
                cur.push(sub.min(prev[j + 1] + 1).min(cur[j] + 1));
            }
            prev = cur;
        }
        prev[b.len()]
    }
    allowed
        .iter()
        .map(|a| (distance(flag, a), a))
        .filter(|(d, _)| *d <= 2)
        .min_by_key(|(d, _)| *d)
        .map(|(_, a)| a.clone())
}

fn first_line(rendered: &str) -> String {
    let line = rendered.lines().next().unwrap_or("usage error").trim();
    line.strip_prefix("error: ").unwrap_or(line).to_owned()
}

/// `cli-<ms>-<pid>[-<n>]`: unique per run, also for several runs in one
/// process (tests).
fn new_request_id() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    if n == 0 {
        format!("cli-{ms:x}-{:x}", std::process::id())
    } else {
        format!("cli-{ms:x}-{:x}-{n:x}", std::process::id())
    }
}

fn non_empty(v: Option<OsString>) -> Option<OsString> {
    v.filter(|s| !s.is_empty())
}
