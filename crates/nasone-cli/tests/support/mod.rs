//! Test-only composition: a tiny file-backed backend and test capabilities.
//! Lives in tests, never in `src` (the real ones come from C-01/C-02).

#![allow(dead_code)]

pub mod v2;

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use nasone_cli::{Compose, Json, Runtime, Terminal, run};
use nasone_core::backend::{
    Backend, BackendInfo, StateProbe, Txn, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{Revision, Share, ShareName, SystemInfo};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::NasError;
use nasone_core::invoke::Ctx;
use schemars::JsonSchema;
use serde::Deserialize;

use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ProbeCapability, ReadCapability, Registry, Risk, Stability,
    WriteCapability,
};

pub const SUPPORTED: &[&str] = &["system.info", "share.list", "share.create", "secret.set"];

// ---------------------------------------------------------------------------
// File-backed test backend: <state_dir>/profiles/<profile>/state.txt
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct State {
    revision: Revision,
    shares: Vec<Share>,
}

impl View for State {
    fn revision(&self) -> Revision {
        self.revision
    }
    fn shares(&self) -> &[Share] {
        &self.shares
    }
    fn volume_exists(&self, name: &str) -> bool {
        name == "volume1" || name == "volume2"
    }
}

impl Txn for State {
    fn create_share(&mut self, share: Share) -> Result<(), NasError> {
        let key = share.name.comparison_key();
        if self.shares.iter().any(|s| s.name.comparison_key() == key) {
            return Err(NasError::already_exists("share exists"));
        }
        self.shares.push(share);
        Ok(())
    }
}

pub struct FileBackend {
    dir: PathBuf,
}

impl FileBackend {
    fn file(&self) -> PathBuf {
        self.dir.join("state.txt")
    }

    fn load(&self) -> Result<State, NasError> {
        let text = std::fs::read_to_string(self.file())
            .map_err(|_| NasError::not_initialized("no state; run `nas init`"))?;
        let mut lines = text.lines();
        let revision = lines
            .next()
            .and_then(|l| l.parse().ok())
            .ok_or_else(|| NasError::state_corrupt("bad revision"))?;
        let shares = lines
            .map(|l| {
                let mut p = l.split('\t');
                let name = ShareName::new(p.next().unwrap_or_default())
                    .map_err(|_| NasError::state_corrupt("bad name"))?;
                let volume = p.next().unwrap_or_default().to_owned();
                let description = p.next().filter(|d| !d.is_empty()).map(str::to_owned);
                Ok(Share {
                    name,
                    volume,
                    description,
                })
            })
            .collect::<Result<_, NasError>>()?;
        Ok(State { revision, shares })
    }

    fn save(&self, s: &State) -> Result<(), NasError> {
        let mut text = format!("{}\n", s.revision);
        for sh in &s.shares {
            text.push_str(&format!(
                "{}\t{}\t{}\n",
                sh.name,
                sh.volume,
                sh.description.as_deref().unwrap_or("")
            ));
        }
        std::fs::write(self.file(), text).map_err(|e| NasError::backend(e.to_string()))
    }
}

impl Backend for FileBackend {
    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "test",
            simulated: true,
            supported: SUPPORTED,
        }
    }

    fn probe(&self) -> StateProbe {
        match self.load() {
            Ok(s) => StateProbe::Healthy {
                revision: s.revision,
            },
            Err(_) => StateProbe::Missing,
        }
    }

    fn init(&self, seed: &str) -> Result<Revision, NasError> {
        if self.file().exists() {
            return Err(NasError::already_exists("state already exists"));
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| NasError::backend(e.to_string()))?;
        let mut state = State {
            revision: 0,
            shares: Vec::new(),
        };
        if seed == "home-4bay" {
            state.shares.push(Share {
                name: ShareName::new("homes").map_err(|_| NasError::internal("seed"))?,
                volume: "volume1".into(),
                description: None,
            });
        }
        self.save(&state)?;
        Ok(0)
    }

    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        f(&self.load()?)
    }

    /// The file backend has one state format; `nas init` reaches it here.
    fn init_v2(&self, seed: &str) -> Result<Revision, WriteError> {
        self.init(seed).map_err(WriteError::Uncommitted)
    }

    fn write(&self, attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        let state = self.load().map_err(WriteError::Uncommitted)?;
        match attempt {
            WriteAttempt::DryRun(f) => {
                f(&state).map_err(WriteError::Uncommitted)?;
                Ok(WriteOutcome::Planned(state.revision))
            }
            WriteAttempt::Commit { apply, audit } => {
                let mut txn = state.clone();
                apply(&mut txn).map_err(WriteError::Uncommitted)?;
                txn.revision += 1;
                self.save(&txn).map_err(WriteError::Uncommitted)?;
                let revision = txn.revision;
                audit(revision).map_err(|source| WriteError::Committed { revision, source })?;
                Ok(WriteOutcome::Committed(revision))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Test capabilities
// ---------------------------------------------------------------------------

const fn spec(
    id: &'static str,
    risk: Risk,
    examples: &'static [Example],
    positional: &'static [&'static str],
) -> CapabilitySpec {
    CapabilitySpec {
        id,
        summary: "test capability",
        description: "test capability",
        risk,
        idempotent: false,
        stability: Stability::Experimental,
        errors: &[],
        examples,
        positional,
        tags: &[],
    }
}

const NO_ARGS: &[Example] = &[Example {
    title: "no args",
    args: "{}",
    note: "",
}];

const CREATE_ARGS: &[Example] = &[Example {
    title: "create",
    args: r#"{"name":"media","volume":"volume1"}"#,
    note: "",
}];

pub struct SystemInfoCap;
impl ProbeCapability for SystemInfoCap {
    type Input = NoInput;
    type Output = SystemInfo;
    const SPEC: CapabilitySpec = spec("system.info", Risk::Read, NO_ARGS, &[]);
    fn run(&self, cx: &Ctx<'_>, _: NoInput) -> Result<SystemInfo, NasError> {
        let info = cx.backend.info();
        Ok(SystemInfo {
            version: "0.0.0".into(),
            platform: "test".into(),
            backend: info.kind.into(),
            simulated: info.simulated,
            state: cx.backend.probe(),
        })
    }
}

pub struct ShareList;
impl ReadCapability for ShareList {
    type Input = NoInput;
    type Output = Vec<Share>;
    const SPEC: CapabilitySpec = spec("share.list", Risk::Read, NO_ARGS, &[]);
    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<Vec<Share>, NasError> {
        Ok(view.shares().to_vec())
    }
}

/// `share.create` with `Share` as its input (`name` positional).
pub struct ShareCreate;
impl WriteCapability for ShareCreate {
    type Input = Share;
    type Output = Share;
    const SPEC: CapabilitySpec = spec("share.create", Risk::Write, CREATE_ARGS, &["name"]);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &Share) -> Result<Plan, NasError> {
        if !view.volume_exists(&input.volume) {
            return Err(NasError::not_found("volume not found"));
        }
        let key = input.name.comparison_key();
        if view.shares().iter().any(|s| s.name.comparison_key() == key) {
            return Err(NasError::already_exists("share exists"));
        }
        let target = ResourceRef::new("share", input.name.as_str());
        Ok(Plan {
            steps: vec![PlanStep {
                action: "create".into(),
                target: target.clone(),
                description: format!("create share {}", input.name),
            }],
            affected: vec![target],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: format!("rev{}:{key}", view.revision()),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, input: Share) -> Result<Share, NasError> {
        txn.create_share(input.clone())?;
        Ok(input)
    }
}

/// Marker that tests plant as a secret and then look for everywhere.
pub const MARKER: &str = "s3cr3t-marker-7f3a";

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretInput {
    /// Account name.
    pub name: String,
    /// The secret.
    #[schemars(extend("x-nasone-secret" = true))]
    pub password: String,
    /// A second secret, to test two secrets competing for stdin.
    #[schemars(extend("x-nasone-secret" = true))]
    pub token: Option<String>,
}

const SECRET_ARGS: &[Example] = &[Example {
    title: "set",
    args: r#"{"name":"admin"}"#,
    note: "",
}];

/// Test-only capability with secret input (the real one is `user.password.set`).
pub struct SecretSet;
impl WriteCapability for SecretSet {
    type Input = SecretInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = spec("secret.set", Risk::Write, SECRET_ARGS, &["name"]);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, input: &SecretInput) -> Result<Plan, NasError> {
        let target = ResourceRef::new("account", input.name.as_str());
        Ok(Plan {
            steps: vec![PlanStep {
                action: "set_secret".into(),
                target: target.clone(),
                description: format!("set the secret of {}", input.name),
            }],
            affected: vec![target],
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint: format!("rev{}:{}", view.revision(), input.name),
        })
    }
    fn apply(&self, _: &Ctx<'_>, _: &mut dyn Txn, input: SecretInput) -> Result<NoInput, NasError> {
        // Like the real capability: the secret is checked, never stored.
        assert!(!input.password.is_empty());
        Ok(NoInput {})
    }
}

pub fn test_registry() -> Registry {
    secret_registry(false)
}

pub fn secret_registry(secret: bool) -> Registry {
    let mut r = Registry::new();
    r.register_probe(SystemInfoCap).expect("system.info");
    r.register_read(ShareList).expect("share.list");
    r.register_write(ShareCreate).expect("share.create");
    if secret {
        r.register_write(SecretSet).expect("secret.set");
    }
    r
}

pub struct TestCompose {
    pub secret: bool,
    pub registry_error: Option<NasError>,
}

impl Compose for TestCompose {
    fn backend_info(&self) -> BackendInfo {
        BackendInfo {
            kind: "test",
            simulated: true,
            supported: SUPPORTED,
        }
    }
    fn registry(
        &self,
        _env: Option<&nasone_cli::compose::RegistryEnv>,
    ) -> Result<Registry, NasError> {
        match &self.registry_error {
            Some(e) => Err(e.clone()),
            None => Ok(secret_registry(self.secret)),
        }
    }
    fn backend(&self, state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError> {
        Ok(Arc::new(FileBackend {
            dir: state_dir.join("profiles").join(profile),
        }))
    }
}

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

pub struct Out {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    /// The single JSON document on stdout.
    pub fn json(&self) -> Json {
        let lines: Vec<&str> = self.stdout.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "exactly one line on stdout: {:?}",
            self.stdout
        );
        assert!(self.stdout.ends_with('\n'));
        nasone_cli::json::parse(lines[0]).expect("stdout is one JSON document")
    }

    pub fn code_str(&self) -> String {
        self.json()["error"]["code"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }
}

pub struct Harness {
    pub state_dir: PathBuf,
    pub env: Vec<(String, String)>,
    pub tty: bool,
    pub stdin: Vec<u8>,
    pub registry_error: Option<NasError>,
    /// Also register the test-only secret capability `secret.set`.
    pub secret: bool,
    /// Whether stderr is a terminal.
    pub stderr_tty: bool,
    /// The controlled terminal: `None` = cannot be opened; otherwise the
    /// lines a person types there, in order (an exhausted script is end of
    /// input).
    pub terminal: Option<Arc<Mutex<VecDeque<String>>>>,
    /// Everything shown on the controlled terminal.
    pub transcript: Arc<Mutex<String>>,
    /// How often the controlled terminal was opened.
    pub opened: Arc<AtomicU64>,
    /// v2 composition (MemV2 + fake maintenance) instead of the file backend.
    pub v2: Option<v2::V2Compose>,
    /// Pretend the backend reports `fault_injection_active` once it has been
    /// opened (`Backend::fault_injection_active`).
    pub fault_injection: bool,
}

/// Wraps a composition so that `fault_injection_active` turns true once
/// `backend()` succeeded, like `Production` with `NASONE_MOCK_FAULT` set.
pub struct Faulty<'a> {
    pub inner: &'a dyn Compose,
    pub opened: std::sync::atomic::AtomicBool,
}

impl Compose for Faulty<'_> {
    fn backend_info(&self) -> BackendInfo {
        self.inner.backend_info()
    }
    fn registry(
        &self,
        env: Option<&nasone_cli::compose::RegistryEnv>,
    ) -> Result<Registry, NasError> {
        self.inner.registry(env)
    }
    fn registry_shared(&self, registry: &Arc<Registry>) {
        self.inner.registry_shared(registry);
    }
    fn backend(&self, state_dir: &Path, profile: &str) -> Result<Arc<dyn Backend>, NasError> {
        let b = self.inner.backend(state_dir, profile)?;
        self.opened.store(true, Ordering::SeqCst);
        Ok(b)
    }
    fn maintenance(
        &self,
        state_dir: &Path,
        profile: &str,
        request: &nasone_cli::compose::MaintenanceRequest,
    ) -> Result<Box<dyn nasone_cli::compose::Maintenance>, NasError> {
        self.inner.maintenance(state_dir, profile, request)
    }
    fn fault_injection_active(&self) -> bool {
        self.opened.load(Ordering::SeqCst)
    }
}

/// A scripted controlled terminal.
pub struct Scripted {
    answers: Arc<Mutex<VecDeque<String>>>,
    transcript: Arc<Mutex<String>>,
}

impl Terminal for Scripted {
    fn show(&mut self, text: &str) -> std::io::Result<()> {
        self.transcript.lock().unwrap().push_str(text);
        Ok(())
    }
    fn read_line(&mut self) -> std::io::Result<Option<String>> {
        let line = self.answers.lock().unwrap().pop_front();
        if let Some(l) = &line {
            self.transcript.lock().unwrap().push_str(&format!(
                "{l}
"
            ));
        }
        Ok(line)
    }
}

static SEQ: AtomicU64 = AtomicU64::new(0);

/// A fresh, not yet existing state dir under the system temp dir.
pub fn temp_root(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "nasone-cli-test-{tag}-{}-{n}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    assert!(!dir.exists());
    dir
}

impl Harness {
    /// Harness whose state dir is `<root>/state` (root is created, state is not).
    pub fn new(tag: &str) -> Self {
        let root = temp_root(tag);
        std::fs::create_dir_all(&root).expect("mkdir root");
        let state_dir = root.join("state");
        Self {
            env: vec![("NASONE_STATE_DIR".into(), state_dir.display().to_string())],
            state_dir,
            tty: false,
            stdin: Vec::new(),
            registry_error: None,
            secret: false,
            stderr_tty: false,
            terminal: None,
            transcript: Arc::new(Mutex::new(String::new())),
            opened: Arc::new(AtomicU64::new(0)),
            v2: None,
            fault_injection: false,
        }
    }

    /// v2 harness: a fresh MemV2 world with share `media`, a config that
    /// allows admin, no terminal.
    pub fn v2(tag: &str) -> Self {
        let mut h = Self::new(tag);
        let profile = h.state_dir.join("profiles").join("default");
        std::fs::create_dir_all(&profile).expect("mkdir profile");
        // `audit.verify` snapshots under the real shared state lock.
        std::fs::write(profile.join("state.lock"), b"").expect("state.lock");
        std::fs::write(h.state_dir.join("config.toml"), v2::ADMIN_CONFIG).expect("config");
        h.v2 = Some(v2::world());
        h
    }

    /// [`Harness::v2`] with the basis fixture `storage.fixture.wipe`
    /// registered (destructive; its token carries `summary.facts`).
    pub fn v2_wipe(tag: &str) -> Self {
        let mut h = Self::v2(tag);
        h.v2 = Some(v2::world_with_wipe());
        h
    }

    /// An interactive session: stdout and stderr are terminals and the
    /// controlled terminal answers `answers`.
    pub fn interactive(mut self, answers: &[&str]) -> Self {
        self.tty = true;
        self.stderr_tty = true;
        self.answer(answers);
        self
    }

    /// Replaces the scripted answers of the controlled terminal.
    pub fn answer(&mut self, answers: &[&str]) {
        self.terminal = Some(Arc::new(Mutex::new(
            answers.iter().map(|a| (*a).to_owned()).collect(),
        )));
    }

    pub fn transcript(&self) -> String {
        self.transcript.lock().unwrap().clone()
    }

    pub fn mem(&self) -> &v2::mem_v2::MemV2 {
        &self.v2.as_ref().expect("v2 harness").mem
    }

    pub fn maint(&self) -> &v2::FakeMaint {
        &self.v2.as_ref().expect("v2 harness").maint
    }

    /// Harness with the secret capability registered.
    pub fn with_secret(tag: &str) -> Self {
        let mut h = Self::new(tag);
        h.secret = true;
        h
    }

    pub fn root(&self) -> PathBuf {
        self.state_dir.parent().expect("root").to_path_buf()
    }

    pub fn run(&self, args: &[&str]) -> Out {
        let env = self.env.clone();
        let lookup = move |k: &str| {
            env.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| OsString::from(v))
        };
        let file_compose = TestCompose {
            secret: self.secret,
            registry_error: self.registry_error.clone(),
        };
        let base: &dyn Compose = match &self.v2 {
            Some(c) => c,
            None => &file_compose,
        };
        let faulty = Faulty {
            inner: base,
            opened: std::sync::atomic::AtomicBool::new(false),
        };
        let compose: &dyn Compose = if self.fault_injection { &faulty } else { base };
        let mut stdin: &[u8] = &self.stdin;
        let answers = self.terminal.clone();
        let transcript = self.transcript.clone();
        let opened = self.opened.clone();
        let open = move || -> std::io::Result<Box<dyn Terminal>> {
            opened.fetch_add(1, Ordering::SeqCst);
            match &answers {
                Some(a) => Ok(Box::new(Scripted {
                    answers: a.clone(),
                    transcript: transcript.clone(),
                })),
                None => Err(std::io::Error::other("no controlling console")),
            }
        };
        let mut rt = Runtime {
            env: &lookup,
            stdout_is_terminal: self.tty,
            stderr_is_terminal: self.stderr_tty,
            stdin: &mut stdin,
            compose,
            terminal: &open,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let mut argv = vec!["nas"];
        argv.extend_from_slice(args);
        let code = run(argv, &mut rt, &mut out, &mut err);
        Out {
            code,
            stdout: String::from_utf8(out).expect("utf8 stdout"),
            stderr: String::from_utf8(err).expect("utf8 stderr"),
        }
    }

    /// Recursive listing of the root with file contents.
    pub fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
        fn walk(dir: &Path, acc: &mut Vec<(PathBuf, Vec<u8>)>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    acc.push((p.clone(), Vec::new()));
                    walk(&p, acc);
                } else {
                    acc.push((p.clone(), std::fs::read(&p).unwrap_or_default()));
                }
            }
        }
        let mut acc = Vec::new();
        walk(&self.root(), &mut acc);
        acc.sort();
        acc
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.root());
    }
}
