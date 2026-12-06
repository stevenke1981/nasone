use serde_json::{Map, Value};

pub use crate::domain::StateProbe;
use crate::domain::{Revision, Share};
use crate::error::NasError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendInfo {
    pub kind: &'static str,
    pub simulated: bool,
    pub supported: &'static [&'static str],
}

/// Read-only access to one loaded revision.
pub trait View {
    fn revision(&self) -> Revision;
    fn shares(&self) -> &[Share];
    fn volume_exists(&self, name: &str) -> bool;
}

/// Changes staged in memory until the backend commits the transaction.
pub trait Txn: View {
    /// Stages a share on an existing volume.
    ///
    /// A matching [`ShareName::comparison_key`](crate::domain::ShareName::comparison_key)
    /// returns `E_ALREADY_EXISTS`.
    fn create_share(&mut self, share: Share) -> Result<(), NasError>;
}

/// Work to perform once the backend has the exclusive lock and fresh state.
///
/// Callbacks run at most once, synchronously under the lock. They must work
/// through the supplied view or transaction and avoid reentering the backend.
pub enum WriteAttempt<'a> {
    /// Plans against the loaded revision using read-only access.
    DryRun(&'a mut dyn FnMut(&dyn View) -> Result<(), NasError>),
    Commit {
        /// Replans, stages the changes, and prepares the response before commit.
        apply: &'a mut dyn FnMut(&mut dyn Txn) -> Result<(), NasError>,
        /// Produces one audit object for the committed revision. The backend
        /// appends it to the audit log before releasing the lock.
        audit: &'a mut dyn FnMut(Revision) -> Result<Map<String, Value>, NasError>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOutcome {
    /// The revision used to generate a dry-run plan.
    Planned(Revision),
    /// The new revision after the write and audit append succeed.
    Committed(Revision),
}

#[derive(Debug)]
pub enum WriteError {
    /// A failure before the new state was committed.
    Uncommitted(NasError),
    /// Audit processing failed after the state was committed. Report the
    /// revision with `E_PARTIAL` and never retry the write automatically.
    Committed {
        revision: Revision,
        source: NasError,
    },
}

/// Synchronous access to the state for a selected profile.
pub trait Backend: Send + Sync {
    fn info(&self) -> BackendInfo;

    /// Probes state without creating or modifying any files.
    fn probe(&self) -> StateProbe;

    /// Creates initial state at revision zero without an audit entry.
    /// An existing state returns `E_ALREADY_EXISTS`.
    fn init(&self, seed: &str) -> Result<Revision, NasError>;

    /// Calls `f` once with a loaded view and leaves persistent state unchanged.
    fn read(&self, f: &mut dyn FnMut(&dyn View) -> Result<(), NasError>) -> Result<(), NasError>;

    /// Loads state under the exclusive lock. Dry-runs and failures before
    /// commit leave persistent state and audit unchanged. A successful commit
    /// increments the revision before appending audit, with the lock held
    /// through the append attempt.
    ///
    /// ```
    /// use nasone_core::backend::{Backend, WriteAttempt, WriteError, WriteOutcome};
    ///
    /// fn preview_revision(backend: &dyn Backend) -> Result<WriteOutcome, WriteError> {
    ///     backend.write(WriteAttempt::DryRun(&mut |_| Ok(())))
    /// }
    /// ```
    fn write(&self, attempt: WriteAttempt<'_>) -> Result<WriteOutcome, WriteError>;
}
