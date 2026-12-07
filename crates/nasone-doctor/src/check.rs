use std::cell::OnceCell;
use std::path::{Path, PathBuf};

use nasone_core::backend::{Backend, StateProbe};
use nasone_core::domain::name_key;
use nasone_core::error::{NasError, doctor_exit_code};
use nasone_core::policy::{config_path, profile_dir};
use nasone_core::registry::Registry;

use crate::snapshot::{Taken, V3Data};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Outcome of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Ok,
    Warn,
    Fail,
    Skip,
}

/// What to do next; doctor never executes the commands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Suggestion {
    pub text: String,
    pub commands: Vec<String>,
}

/// Result of one check (ADR-001 §4.3).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct CheckResult {
    pub id: String,
    pub category: String,
    pub status: CheckStatus,
    pub title: String,
    pub evidence: Value,
    pub suggestion: Option<Suggestion>,
}

impl CheckResult {
    pub fn new(
        id: &str,
        category: &str,
        status: CheckStatus,
        title: impl Into<String>,
    ) -> CheckResult {
        CheckResult {
            id: id.to_owned(),
            category: category.to_owned(),
            status,
            title: title.into(),
            evidence: json!({}),
            suggestion: None,
        }
    }

    #[must_use]
    pub fn evidence(mut self, evidence: Value) -> Self {
        self.evidence = evidence;
        self
    }

    #[must_use]
    pub fn suggest(mut self, text: impl Into<String>, commands: &[&str]) -> Self {
        self.suggestion = Some(Suggestion {
            text: text.into(),
            commands: commands.iter().map(|c| (*c).to_owned()).collect(),
        });
        self
    }
}

/// A single diagnostic. Implementations must be read-only.
pub trait Check: Send + Sync {
    /// Stable id such as `state.file`.
    fn id(&self) -> &'static str;
    /// Category, the id prefix such as `state`.
    fn category(&self) -> &'static str;
    /// Runs the check. Must not write and must not panic on broken input.
    fn run(&self, cx: &DoctorCtx<'_>) -> CheckResult;
}

/// Everything a check may look at.
pub struct DoctorCtx<'a> {
    backend: &'a dyn Backend,
    state_dir: &'a Path,
    profile: &'a str,
    config_error: Option<&'a NasError>,
    registry: Option<&'a Registry>,
    probe: OnceCell<StateProbe>,
    v3: OnceCell<Taken<Result<V3Data, NasError>>>,
    unix_time: Option<u64>,
}

impl<'a> DoctorCtx<'a> {
    pub fn new(backend: &'a dyn Backend, state_dir: &'a Path, profile: &'a str) -> Self {
        Self {
            backend,
            state_dir,
            profile,
            config_error: None,
            registry: None,
            probe: OnceCell::new(),
            v3: OnceCell::new(),
            unix_time: None,
        }
    }

    /// The error from loading `config.toml`, as data (doctor runs anyway).
    #[must_use]
    pub fn with_config_error(mut self, error: Option<&'a NasError>) -> Self {
        self.config_error = error;
        self
    }

    /// The assembled registry, for `registry.selfcheck`.
    #[must_use]
    pub fn with_registry(mut self, registry: Option<&'a Registry>) -> Self {
        self.registry = registry;
        self
    }

    /// Fixes the system clock reading (Unix seconds), for tests.
    #[must_use]
    pub fn with_unix_time(mut self, secs: u64) -> Self {
        self.unix_time = Some(secs);
        self
    }

    /// The system clock in Unix seconds (0 before the epoch).
    pub fn unix_time(&self) -> u64 {
        self.unix_time.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        })
    }

    pub fn backend(&self) -> &dyn Backend {
        self.backend
    }
    pub fn state_dir(&self) -> &Path {
        self.state_dir
    }
    pub fn profile(&self) -> &str {
        self.profile
    }
    pub fn config_error(&self) -> Option<&NasError> {
        self.config_error
    }
    pub fn registry(&self) -> Option<&Registry> {
        self.registry
    }
    pub fn config_path(&self) -> PathBuf {
        config_path(self.state_dir)
    }
    pub fn profile_dir(&self) -> PathBuf {
        // Same key rule as the backends: ASCII-lowercased profile name.
        let key = name_key(self.profile).unwrap_or_else(|_| self.profile.to_owned());
        profile_dir(self.state_dir, &key)
    }

    pub(crate) fn v3_cell(&self) -> &OnceCell<Taken<Result<V3Data, NasError>>> {
        &self.v3
    }

    /// `Backend::probe`, taken once per run.
    pub fn probe(&self) -> &StateProbe {
        self.probe.get_or_init(|| self.backend.probe())
    }
}

/// Counts per status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Summary {
    pub ok: usize,
    pub warn: usize,
    pub fail: usize,
    pub skip: usize,
}

/// `data` of `doctor.run`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct DoctorReport {
    pub summary: Summary,
    pub checks: Vec<CheckResult>,
}

impl DoctorReport {
    pub fn from_checks(checks: Vec<CheckResult>) -> Self {
        let mut summary = Summary::default();
        for c in &checks {
            match c.status {
                CheckStatus::Ok => summary.ok += 1,
                CheckStatus::Warn => summary.warn += 1,
                CheckStatus::Fail => summary.fail += 1,
                CheckStatus::Skip => summary.skip += 1,
            }
        }
        DoctorReport { summary, checks }
    }

    /// `nas doctor` exit code: 0, 20 (warn) or 21 (fail).
    pub fn exit_code(&self) -> i32 {
        doctor_exit_code(self.summary.warn, self.summary.fail)
    }

    /// Exit code from the `data` of a `doctor.run` envelope, if it has the
    /// report shape.
    pub fn exit_code_from_data(data: &Value) -> Option<i32> {
        serde_json::from_value::<DoctorReport>(data.clone())
            .ok()
            .map(|r| r.exit_code())
    }
}

/// Selects checks; both set means both must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DoctorFilter {
    pub category: Option<String>,
    pub check: Option<String>,
}

/// Runs the selected checks in registry order.
///
/// Unknown filter values, or a filter that selects nothing, are `E_VALIDATION`.
pub fn run_checks(
    cx: &DoctorCtx<'_>,
    checks: &[Box<dyn Check>],
    filter: &DoctorFilter,
) -> Result<DoctorReport, NasError> {
    let ids: Vec<&str> = checks.iter().map(|c| c.id()).collect();
    let mut categories: Vec<&str> = checks.iter().map(|c| c.category()).collect();
    categories.dedup();
    if let Some(check) = &filter.check
        && !ids.contains(&check.as_str())
    {
        return Err(NasError::validation(format!("unknown check `{check}`"))
            .with_detail("field", "check")
            .with_detail("allowed", ids));
    }
    if let Some(category) = &filter.category
        && !categories.contains(&category.as_str())
    {
        return Err(
            NasError::validation(format!("unknown category `{category}`"))
                .with_detail("field", "category")
                .with_detail("allowed", categories),
        );
    }
    let selected: Vec<&Box<dyn Check>> = checks
        .iter()
        .filter(|c| filter.check.as_deref().is_none_or(|id| id == c.id()))
        .filter(|c| {
            filter
                .category
                .as_deref()
                .is_none_or(|cat| cat == c.category())
        })
        .collect();
    if selected.is_empty() {
        return Err(
            NasError::validation("`category` and `check` select no check")
                .with_detail("category", filter.category.clone())
                .with_detail("check", filter.check.clone()),
        );
    }
    Ok(DoctorReport::from_checks(
        selected.into_iter().map(|c| c.run(cx)).collect(),
    ))
}
