//! File-backed simulation of the NASone state and share metadata.

mod files;
mod state;

use std::path::{Path, PathBuf};

use nasone_core::backend::{
    Backend, BackendInfo, StateProbe, View, WriteAttempt, WriteError, WriteOutcome,
};
use nasone_core::domain::{Revision, name_key};
use nasone_core::error::NasError;

use self::files::{FileKind, open_lock, path_metadata, wait_for_lock};
use self::state::{LoadError, State};

/// A mock backend using an explicit state root and one case-insensitive profile.
///
/// The state root and its ancestors must be under the caller's control. All
/// cooperating processes use the same persistent lock file, which must stay in
/// place for the lifetime of the state. Shares are metadata in `state.json`.
#[derive(Debug)]
pub struct MockBackend {
    profile_dir: PathBuf,
}

impl MockBackend {
    /// Selects a profile without creating files or directories.
    /// A relative root is resolved against the current directory at this call.
    pub fn new(state_dir: impl AsRef<Path>, profile: &str) -> Result<Self, NasError> {
        let profile = name_key(profile)
            .map_err(|error| NasError::validation(format!("Invalid profile name: {error}")))?;
        let root = files::resolve_root(state_dir.as_ref())?;
        Ok(Self {
            profile_dir: root.join("profiles").join(profile),
        })
    }

    fn load_state(&self) -> Result<State, LoadError> {
        if !files::ensure_directory(&self.profile_dir, false).map_err(LoadError::Backend)? {
            return Err(LoadError::Missing);
        }
        State::load(&self.profile_dir.join("state.json"))
    }
}

impl Backend for MockBackend {
    fn write(&self, attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError> {
        let state_path = self.profile_dir.join("state.json");
        let lock_path = self.profile_dir.join("state.lock");
        if !files::ensure_directory(&self.profile_dir, false).map_err(WriteError::Uncommitted)? {
            return Err(WriteError::Uncommitted(LoadError::Missing.into_error()));
        }
        let mut lock = open_lock(&lock_path, false).map_err(WriteError::Uncommitted)?;
        if lock.is_none() {
            // Preserve missing/corrupt/newer error codes even when no lock file
            // exists. A concurrent init may have published state and the lock
            // after the first lookup. Never use this observation for planning.
            self.load_state()
                .map_err(|error| WriteError::Uncommitted(error.into_error()))?;
            lock = open_lock(&lock_path, false).map_err(WriteError::Uncommitted)?;
        }
        let lock = lock.ok_or_else(|| {
            WriteError::Uncommitted(NasError::backend(format!(
                "State lock is missing at {}.",
                lock_path.display()
            )))
        })?;
        wait_for_lock(&lock, &lock_path).map_err(WriteError::Uncommitted)?;
        let mut state = State::load(&state_path)
            .map_err(|error| WriteError::Uncommitted(error.into_error()))?;
        let (apply, audit) = match attempt {
            WriteAttempt::DryRun(plan) => {
                plan(&state).map_err(WriteError::Uncommitted)?;
                return Ok(WriteOutcome::Planned(state.revision()));
            }
            WriteAttempt::Commit { apply, audit } => (apply, audit),
        };

        let revision = state.revision().checked_add(1).ok_or_else(|| {
            WriteError::Uncommitted(NasError::precondition("State revision is exhausted."))
        })?;
        apply(&mut state).map_err(WriteError::Uncommitted)?;
        state.revision = revision;
        let metadata = path_metadata(&state_path, FileKind::Regular)
            .map_err(WriteError::Uncommitted)?
            .ok_or_else(|| WriteError::Uncommitted(LoadError::Missing.into_error()))?;
        if metadata.permissions().readonly() {
            return Err(WriteError::Uncommitted(NasError::backend(format!(
                "State file is read-only at {}.",
                state_path.display()
            ))));
        }
        files::persist_state(&state_path, &state).map_err(WriteError::Uncommitted)?;

        let appended = audit(revision).and_then(|mut entry| {
            entry.insert("revision".into(), revision.into());
            files::append_audit(&self.profile_dir.join("audit.jsonl"), entry)
        });
        appended.map_err(|source| WriteError::Committed {
            revision,
            source: source.with_retryable(false),
        })?;
        Ok(WriteOutcome::Committed(revision))
    }

    fn info(&self) -> BackendInfo {
        BackendInfo {
            kind: "mock",
            simulated: true,
            supported: &["system.info", "share.list", "share.create", "doctor.run"],
        }
    }

    fn probe(&self) -> StateProbe {
        match self.load_state() {
            Ok(state) => StateProbe::Healthy {
                revision: state.revision(),
            },
            Err(error) => error.into_probe(),
        }
    }

    fn init(&self, seed: &str) -> Result<Revision, NasError> {
        self.init_with_state_write(seed, files::persist_state)
    }

    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError> {
        let state = self.load_state().map_err(LoadError::into_error)?;
        f(&state)
    }
}

impl MockBackend {
    fn init_with_state_write(
        &self,
        seed: &str,
        write_state: impl FnOnce(&Path, &State) -> Result<(), NasError>,
    ) -> Result<Revision, NasError> {
        let state_path = self.profile_dir.join("state.json");
        let audit_path = self.profile_dir.join("audit.jsonl");
        let check_uninitialized = || {
            if path_metadata(&state_path, FileKind::Regular)?.is_some() {
                return Err(NasError::already_exists(format!(
                    "State already exists at {}.",
                    state_path.display()
                )));
            }
            if path_metadata(&audit_path, FileKind::Regular)?
                .is_some_and(|metadata| metadata.len() > 0)
            {
                return Err(NasError::precondition(format!(
                    "State is missing but audit history exists at {}.",
                    audit_path.display()
                ))
                .with_hint("Restore state.json from a backup or initialize a different profile."));
            }
            Ok(())
        };
        // When prior state is known to exist, return before creating a lock.
        if files::ensure_directory(&self.profile_dir, false)? {
            check_uninitialized()?;
        }
        let state = State::seed(seed)?;
        files::ensure_directory(&self.profile_dir, true)?;
        let lock_path = self.profile_dir.join("state.lock");
        let lock = open_lock(&lock_path, true)?
            .ok_or_else(|| NasError::backend("Failed to create the state lock."))?;
        wait_for_lock(&lock, &lock_path)?;
        check_uninitialized()?;
        write_state(&state_path, &state)?;
        Ok(state.revision())
    }
}

#[cfg(test)]
mod tests {
    use std::fs::{self, TryLockError};
    use std::io;
    use std::time::{SystemTime, UNIX_EPOCH};

    use nasone_core::error::ErrorCode;

    use super::*;

    #[test]
    fn retry_after_initial_state_write_failure_publishes_revision_zero() {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let parent = fs::canonicalize(std::env::temp_dir()).unwrap();
        let path = parent.join(format!(
            "nasone-init-retry-{}-{}",
            std::process::id(),
            time.as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        let temp = TempDir(path);
        let root = temp.0.join("new-state-root");
        let backend = MockBackend::new(&root, "default").unwrap();
        let lock_path = backend.profile_dir.join("state.lock");
        assert!(!root.exists());

        let error = backend
            .init_with_state_write("home-4bay", |path, state| {
                assert_eq!(path, backend.profile_dir.join("state.json"));
                assert_eq!(state.revision(), 0);
                let competing = open_lock(&lock_path, false).unwrap().unwrap();
                assert!(matches!(
                    competing.try_lock(),
                    Err(TryLockError::WouldBlock)
                ));
                let denied = io::Error::from(io::ErrorKind::PermissionDenied);
                Err(files::io_error(
                    "publish the initial state file",
                    path,
                    &denied,
                ))
            })
            .unwrap_err();

        assert_eq!(error.code, ErrorCode::Backend);
        assert_eq!(backend.probe(), StateProbe::Missing);
        let entries: Vec<_> = fs::read_dir(&backend.profile_dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(entries, ["state.lock"]);

        assert_eq!(backend.init("home-4bay").unwrap(), 0);
        assert_eq!(backend.probe(), StateProbe::Healthy { revision: 0 });
        assert!(!backend.profile_dir.join("audit.jsonl").exists());
    }
}
