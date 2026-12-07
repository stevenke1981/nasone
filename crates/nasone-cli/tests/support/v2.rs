//! v2 test composition for L2-02: the in-memory v2 backend of the core tests
//! (`MemV2`), a destructive `share.delete`, an admin capability with secret
//! input, and a fake of the backend maintenance entry points (init_v2,
//! migrate, rotate_key, repair_audit, reanchor_audit) whose failures tests
//! can script; the real mock is covered by `l202_e2e`.

#![allow(dead_code)]

#[path = "../../../nasone-core/tests/support/mem_v2.rs"]
pub mod mem_v2;

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nasone_cli::Compose;
use nasone_cli::compose::{
    Maintenance, MaintenanceRequest, ReanchorOutcome, RegistryEnv, RepairOutcome,
};
use nasone_core::audit::{self, Anchor};
use nasone_core::backend::{
    AuditReanchorPreview, Backend, BackendInfo, MigrationError, Txn, View, WriteError,
};
use nasone_core::canon::{self, Basis};
use nasone_core::domain::{Name, Revision, ShareV2};
use nasone_core::envelope::{DataLoss, Plan, PlanStep, ResourceRef};
use nasone_core::error::NasError;
use nasone_core::invoke::Ctx;
use nasone_core::registry::{
    CapabilitySpec, Example, NoInput, ReadCapability, Registry, Risk, Stability, WriteCapability,
};
use nasone_core::token::TokenKey;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use mem_v2::{KeyFile, MemV2};

pub const V2_SUPPORTED: &[&str] = &[
    "share.list",
    "share.delete",
    "account.password.set",
    "share.permission.set",
    "audit.verify",
];

pub const V2_SUPPORTED_WIPE: &[&str] = &[
    "share.list",
    "share.delete",
    "account.password.set",
    "share.permission.set",
    "audit.verify",
    "storage.fixture.wipe",
];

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

const NAME_ARGS: &[Example] = &[Example {
    title: "by name",
    args: r#"{"name":"media"}"#,
    note: "",
}];

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NameInput {
    /// Share name.
    pub name: Name,
}

#[derive(Serialize, JsonSchema)]
pub struct Deleted {
    pub deleted: String,
    pub uid: u64,
}

fn find(view: &dyn View, name: &Name) -> Result<ShareV2, NasError> {
    let key = name.comparison_key();
    view.shares_v2()?
        .iter()
        .find(|s| s.name.comparison_key() == key)
        .cloned()
        .ok_or_else(|| NasError::not_found(format!("share `{name}` not found")))
}

/// `share.list` over v2 shares.
pub struct ShareList;
impl ReadCapability for ShareList {
    type Input = NoInput;
    type Output = Vec<ShareV2>;
    const SPEC: CapabilitySpec = spec("share.list", Risk::Read, NO_ARGS, &[]);
    fn read(&self, _: &Ctx<'_>, view: &dyn View, _: NoInput) -> Result<Vec<ShareV2>, NasError> {
        Ok(view.shares_v2()?.to_vec())
    }
}

/// Destructive `share.delete` (`name` positional).
pub struct ShareDelete;
impl WriteCapability for ShareDelete {
    type Input = NameInput;
    type Output = Deleted;
    const SPEC: CapabilitySpec = spec("share.delete", Risk::Destructive, NAME_ARGS, &["name"]);
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        let acl = view.share_acl(share.uid)?.to_vec();
        Ok(Plan {
            steps: vec![PlanStep {
                action: "delete".into(),
                target: ResourceRef::new("share", share.name.as_str()),
                description: format!("delete share {}", share.name),
            }],
            affected: vec![ResourceRef::new("share", share.name.as_str())],
            data_loss: DataLoss::Certain,
            reversible: false,
            fingerprint: canon::fingerprint("share.delete", &json!(share), &json!(acl))
                .unwrap_or_default(),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: NameInput) -> Result<Deleted, NasError> {
        let share = find(&*txn, &i.name)?;
        txn.delete_share(share.uid)?;
        Ok(Deleted {
            deleted: share.name.to_string(),
            uid: share.uid,
        })
    }
}

/// Fact keys of [`StorageWipe`].
pub const WIPE_KEYS: &[&str] = &["target.name", "dependents.shares.name", "semantics.note"];

/// What `storage.fixture.wipe` says it means: contains a control sequence
/// and a line break that a terminal must not interpret.
pub const WIPE_NOTE: &str = "all data on the share is lost\u{1b}[2J\nsecond line";

/// A destructive capability with a plan basis (the shape of the ADR-003 §7
/// storage capabilities; not registered in the product): its `summary.facts`
/// list the target, then every share (a list that can be made long), then
/// its meaning. Deletes the named share.
pub struct StorageWipe;
impl WriteCapability for StorageWipe {
    type Input = NameInput;
    type Output = Deleted;
    const SPEC: CapabilitySpec = spec(
        "storage.fixture.wipe",
        Risk::Destructive,
        NAME_ARGS,
        &["name"],
    );
    const FACT_KEYS: &'static [&'static str] = WIPE_KEYS;
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        Ok(Plan {
            steps: vec![PlanStep {
                action: "delete".into(),
                target: ResourceRef::new("share", share.name.as_str()),
                description: format!("wipe share {}", share.name),
            }],
            affected: vec![ResourceRef::new("share", share.name.as_str())],
            data_loss: DataLoss::Certain,
            reversible: false,
            // Core seals the basis; a capability never sets it.
            fingerprint: String::new(),
        })
    }
    fn basis(&self, _: &Ctx<'_>, view: &dyn View, i: &NameInput) -> Result<Basis, NasError> {
        let share = find(view, &i.name)?;
        let shares: Vec<_> = view
            .shares_v2()?
            .iter()
            .map(|s| json!({"uid": s.uid, "name": s.name.as_str()}))
            .collect();
        let mut dependents = serde_json::Map::new();
        dependents.insert("shares".into(), json!(shares));
        Ok(Basis {
            target: json!({"uid": share.uid, "name": share.name.as_str()}),
            dependents,
            semantics: json!({"note": WIPE_NOTE}),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: NameInput) -> Result<Deleted, NasError> {
        let share = find(&*txn, &i.name)?;
        txn.delete_share(share.uid)?;
        Ok(Deleted {
            deleted: share.name.to_string(),
            uid: share.uid,
        })
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PasswordInput {
    /// Account name.
    pub name: Name,
    /// The secret.
    #[schemars(extend("x-nasone-secret" = true))]
    pub password: String,
}

const ACCOUNT_ARGS: &[Example] = &[Example {
    title: "set",
    args: r#"{"name":"admin"}"#,
    note: "",
}];

/// Admin capability with secret input (like `user.password.set`).
pub struct AccountPasswordSet;
impl WriteCapability for AccountPasswordSet {
    type Input = PasswordInput;
    type Output = NoInput;
    const SPEC: CapabilitySpec = spec("account.password.set", Risk::Admin, ACCOUNT_ARGS, &["name"]);
    fn plan(&self, _: &Ctx<'_>, _: &dyn View, i: &PasswordInput) -> Result<Plan, NasError> {
        Ok(Plan {
            steps: vec![PlanStep {
                action: "update".into(),
                target: ResourceRef::new("account", i.name.as_str()),
                description: format!("set the password of {}", i.name),
            }],
            affected: vec![ResourceRef::new("account", i.name.as_str())],
            data_loss: DataLoss::None,
            reversible: false,
            fingerprint: canon::fingerprint(
                "account.password.set",
                &json!(i.name.as_str()),
                &json!([]),
            )
            .unwrap_or_default(),
        })
    }
    fn apply(&self, _: &Ctx<'_>, txn: &mut dyn Txn, i: PasswordInput) -> Result<NoInput, NasError> {
        assert!(!i.password.is_empty());
        // A visible effect: a share named after the account appears.
        let name =
            Name::new(format!("pw-{}", i.name.as_str())).map_err(|_| NasError::internal("name"))?;
        txn.create_share_v2(nasone_core::domain::ShareInput {
            name,
            volume: "volume1".into(),
            description: None,
        })?;
        Ok(NoInput {})
    }
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PermissionInput {
    /// Share name.
    pub name: Name,
    /// User UID.
    pub uid: u64,
    /// New access; `none` removes the entry.
    pub access: nasone_core::domain::PermissionAccess,
}

#[derive(Serialize, JsonSchema)]
pub struct PermissionSet {
    pub name: String,
    pub changed: bool,
}

const PERMISSION_ARGS: &[Example] = &[Example {
    title: "set",
    args: r#"{"name":"media","uid":1000,"access":"ro"}"#,
    note: "",
}];

/// Admin `share.permission.set` shaped like C2-05: a change that already
/// holds (the same access, or removing a missing entry) plans no steps and
/// `affected = []`. Only the no-change case is applied here (`MemV2` has no
/// ACL writes); a real change is refused at apply time.
pub struct PermissionSetCap;
impl WriteCapability for PermissionSetCap {
    type Input = PermissionInput;
    type Output = PermissionSet;
    const SPEC: CapabilitySpec = spec(
        "share.permission.set",
        Risk::Admin,
        PERMISSION_ARGS,
        &["name"],
    );
    fn plan(&self, _: &Ctx<'_>, view: &dyn View, i: &PermissionInput) -> Result<Plan, NasError> {
        let share = find(view, &i.name)?;
        let acl = view.share_acl(share.uid)?.to_vec();
        let principal = nasone_core::domain::Principal::User(i.uid);
        let current = acl
            .iter()
            .find(|e| e.principal == principal)
            .map(|e| e.access);
        let fingerprint = canon::fingerprint(
            "share.permission.set",
            &json!({"share_uid": share.uid, "uid": i.uid, "current": current}),
            &json!(acl),
        )
        .unwrap_or_default();
        let (steps, affected) = if current == i.access.stored_access() {
            (Vec::new(), Vec::new())
        } else {
            let target = ResourceRef::new("permission", format!("{}/user/{}", share.name, i.uid));
            (
                vec![PlanStep {
                    action: "set".into(),
                    target: target.clone(),
                    description: "set the permission".into(),
                }],
                vec![target],
            )
        };
        Ok(Plan {
            steps,
            affected,
            data_loss: DataLoss::None,
            reversible: true,
            fingerprint,
        })
    }
    fn apply(
        &self,
        cx: &Ctx<'_>,
        txn: &mut dyn Txn,
        i: PermissionInput,
    ) -> Result<PermissionSet, NasError> {
        let changed = !self.plan(cx, &*txn, &i)?.steps.is_empty();
        if changed {
            return Err(NasError::unsupported("the test backend has no ACL writes"));
        }
        Ok(PermissionSet {
            name: i.name.to_string(),
            changed,
        })
    }
}

/// Registry of the v2 composition (plus `audit.verify` from the doctor).
pub fn v2_registry(env: Option<&RegistryEnv>, wipe: bool) -> Registry {
    let mut r = Registry::new();
    if wipe {
        r.register_write(StorageWipe).expect("storage.fixture.wipe");
    }
    r.register_read(ShareList).expect("share.list");
    r.register_write(ShareDelete).expect("share.delete");
    r.register_write(AccountPasswordSet)
        .expect("account.password.set");
    r.register_write(PermissionSetCap)
        .expect("share.permission.set");
    let denv = nasone_doctor::DoctorEnv::new(env.map(|e| e.state_dir.clone()).unwrap_or_default());
    nasone_doctor::register(&mut r, denv).expect("doctor");
    r
}

// ---------------------------------------------------------------------------
// Fake maintenance
// ---------------------------------------------------------------------------

/// Fake of the backend maintenance entry points over a [`MemV2`].
pub struct FakeMaint {
    pub mem: Arc<MemV2>,
    /// `(entry, request)` of every call.
    pub calls: Mutex<Vec<(String, MaintenanceRequest)>>,
    /// Error returned by the next call instead of its effect.
    pub fail_next: Mutex<Option<WriteError>>,
    /// If set, `reanchor_audit` appends a `reanchor` line carrying this
    /// `break` (what the backend re-verified and recorded).
    pub reanchor_break: Mutex<Option<serde_json::Value>>,
    /// Scripted answers of `migrate_v3`, in order; with none left the entry
    /// point is unsupported (a backend without the v3 contract).
    pub v3: Mutex<VecDeque<Result<Revision, MigrationError>>>,
    /// Scripted answers of `init_v3`; none left is unsupported.
    pub init_v3: Mutex<VecDeque<Result<Revision, WriteError>>>,
    /// Whether `reanchor_audit_checked` is supported (records the preview
    /// and does what `reanchor_audit` does).
    pub checked: AtomicBool,
    /// Previews passed to `reanchor_audit_checked`.
    pub previews: Mutex<Vec<AuditReanchorPreview>>,
}

impl FakeMaint {
    pub fn new(mem: Arc<MemV2>) -> Self {
        Self {
            mem,
            calls: Mutex::new(Vec::new()),
            fail_next: Mutex::new(None),
            reanchor_break: Mutex::new(None),
            v3: Mutex::new(VecDeque::new()),
            init_v3: Mutex::new(VecDeque::new()),
            checked: AtomicBool::new(false),
            previews: Mutex::new(Vec::new()),
        }
    }

    pub fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(e, _)| e.clone())
            .collect()
    }

    pub fn fail_next(&self, e: WriteError) {
        *self.fail_next.lock().unwrap() = Some(e);
    }
}

struct Handle(Arc<FakeMaint>, MaintenanceRequest);

impl Handle {
    fn enter(&self, entry: &str) -> Result<(), WriteError> {
        self.0
            .calls
            .lock()
            .unwrap()
            .push((entry.to_owned(), self.1.clone()));
        match self.0.fail_next.lock().unwrap().take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

fn anchor(mem: &MemV2) -> Anchor {
    let h = mem.state().audit_head;
    Anchor {
        seq: h.seq,
        hash: h.hash,
        offset: h.offset,
        unconfirmed: h.unconfirmed.into_bytes(),
    }
}

impl Maintenance for Handle {
    fn init_v2(&self, _seed: &str) -> Result<Revision, WriteError> {
        self.enter("init_v2")?;
        Err(WriteError::Uncommitted(NasError::already_exists(
            "state already exists",
        )))
    }

    fn init_v3(&self, _seed: &str) -> Result<Revision, WriteError> {
        match self.0.init_v3.lock().unwrap().pop_front() {
            Some(answer) => {
                self.0
                    .calls
                    .lock()
                    .unwrap()
                    .push(("init_v3".to_owned(), self.1.clone()));
                answer
            }
            None => Err(WriteError::Uncommitted(NasError::unsupported("no v3"))),
        }
    }

    fn migrate_v3(&self) -> Result<Revision, MigrationError> {
        match self.0.v3.lock().unwrap().pop_front() {
            Some(answer) => {
                self.0
                    .calls
                    .lock()
                    .unwrap()
                    .push(("migrate_v3".to_owned(), self.1.clone()));
                answer
            }
            None => Err(MigrationError::Uncommitted(NasError::unsupported("no v3"))),
        }
    }

    fn reanchor_audit_checked(
        &self,
        preview: &AuditReanchorPreview,
    ) -> Result<ReanchorOutcome, WriteError> {
        if !self.0.checked.load(Ordering::SeqCst) {
            return Err(WriteError::Uncommitted(NasError::unsupported("no v3")));
        }
        self.0.previews.lock().unwrap().push(preview.clone());
        self.reanchor_audit()
    }

    fn migrate(&self) -> Result<Revision, WriteError> {
        self.enter("migrate")?;
        Ok(self.0.mem.state().revision)
    }

    fn rotate_key(&self) -> Result<Revision, WriteError> {
        self.enter("rotate_key")?;
        let g = self.0.mem.state().key_generation + 1;
        self.0.mem.set_key(KeyFile::Ok(TokenKey::new(g, [9; 32])));
        self.0.mem.edit(|s| {
            s.key_generation = g;
            s.approvals.clear();
            s.consumed_nonces.clear();
            s.revision += 1;
        });
        Ok(self.0.mem.state().revision)
    }

    fn repair_audit(&self) -> Result<RepairOutcome, WriteError> {
        self.enter("repair_audit")?;
        let (_, file) = self.0.mem.files();
        let missing = audit::repair_bytes(&file, &anchor(&self.0.mem))
            .map_err(|b| WriteError::Uncommitted(b.to_error()))?;
        if missing.is_empty() {
            return Ok(RepairOutcome::Unchanged);
        }
        self.0.mem.edit_audit(|a, _| a.extend_from_slice(&missing));
        Ok(RepairOutcome::Repaired {
            bytes: missing.len() as u64,
        })
    }

    fn reanchor_audit(&self) -> Result<ReanchorOutcome, WriteError> {
        self.enter("reanchor_audit")?;
        let seq = self.0.mem.state().audit_head.seq + 1;
        if let Some(brk) = self.0.reanchor_break.lock().unwrap().take() {
            let line = json!({"kind": "reanchor", "seq": seq, "break": brk});
            self.0.mem.edit_audit(|a, _| {
                a.extend_from_slice(line.to_string().as_bytes());
                a.push(b'\n');
            });
        }
        Ok(ReanchorOutcome { seq })
    }
}

/// The v2 composition.
pub struct V2Compose {
    pub mem: Arc<MemV2>,
    pub maint: Arc<FakeMaint>,
    /// Also register the `storage.fixture.wipe` capability with a basis.
    pub wipe: bool,
}

impl Compose for V2Compose {
    fn backend_info(&self) -> BackendInfo {
        self.mem.info()
    }
    fn registry(&self, env: Option<&RegistryEnv>) -> Result<Registry, NasError> {
        Ok(v2_registry(env, self.wipe))
    }
    fn backend(&self, _state_dir: &Path, _profile: &str) -> Result<Arc<dyn Backend>, NasError> {
        Ok(self.mem.clone())
    }
    fn maintenance(
        &self,
        _state_dir: &Path,
        _profile: &str,
        request: &MaintenanceRequest,
    ) -> Result<Box<dyn Maintenance>, NasError> {
        Ok(Box::new(Handle(self.maint.clone(), request.clone())))
    }
}

/// A fresh v2 world: `MemV2` at revision 0 with share `media`.
pub fn world() -> V2Compose {
    let mem = Arc::new(MemV2::new(V2_SUPPORTED));
    mem.seed_share("media", Vec::new());
    let maint = Arc::new(FakeMaint::new(mem.clone()));
    V2Compose {
        mem,
        maint,
        wipe: false,
    }
}

/// [`world`] with `storage.fixture.wipe` registered (and supported).
pub fn world_with_wipe() -> V2Compose {
    let mem = Arc::new(MemV2::new(V2_SUPPORTED_WIPE));
    mem.seed_share("media", Vec::new());
    let maint = Arc::new(FakeMaint::new(mem.clone()));
    V2Compose {
        mem,
        maint,
        wipe: true,
    }
}

/// `config.toml` that lets the default profile run admin capabilities.
pub const ADMIN_CONFIG: &str = "[profiles.default]\nmax_risk = \"admin\"\n";
