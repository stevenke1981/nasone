use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{self, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
#[cfg(windows)]
use std::path::{Component, Prefix};

use nasone_core::error::NasError;
use nasone_core::token::TokenKey;
use serde::Serialize;
use serde_json::{Map, Value};

use crate::fault::{Faults, Point};
use crate::state::{LoadError, ProfileState};

mod key;
#[cfg(test)]
pub(crate) mod test_support;
mod v2;
mod v3;

pub(crate) use v2::{
    committed, init_v2, migrate_v2, next_counter, rotate_key, rotate_key_for_schema,
};
pub(crate) use v3::{init_v3, migrate_v3};

pub(crate) const STATE_FILE: &str = "state.json";
const LOCK_FILE: &str = "state.lock";

const LOCK_TIMEOUT: Duration = Duration::from_secs(1);
const LOCK_POLL: Duration = Duration::from_millis(10);
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
#[cfg(windows)]
const FILE_SHARE_READ_WRITE: u32 = 0x1 | 0x2;

#[derive(Clone, Copy)]
pub(crate) enum FileKind {
    Directory,
    Regular,
}

pub(crate) fn resolve_root(root: &Path) -> Result<PathBuf, NasError> {
    if root.as_os_str().is_empty() || root.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(NasError::validation(
            "An explicit state directory is required.",
        ));
    }
    #[cfg(windows)]
    for component in root.components() {
        if matches!(component, Component::Prefix(prefix) if matches!(prefix.kind(), Prefix::DeviceNS(_) | Prefix::Verbatim(_)))
            || matches!(component, Component::Normal(name) if name.as_encoded_bytes().contains(&b':'))
        {
            return Err(NasError::validation(
                "Invalid Windows state directory path.",
            ));
        }
    }
    path::absolute(root).map_err(|error| io_error("resolve the state directory", root, &error))
}

/// Walks top-down so an existing symlink, junction or other reparse point is
/// rejected before a child beneath it is inspected or created.
pub(crate) fn ensure_directory(path: &Path, create: bool) -> Result<bool, NasError> {
    let ancestors: Vec<_> = path.ancestors().collect();
    for directory in ancestors.into_iter().rev() {
        if !directory.has_root() || path_metadata(directory, FileKind::Directory)?.is_some() {
            continue;
        }
        if !create {
            return Ok(false);
        }
        match fs::create_dir(directory) {
            Ok(()) => (),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                if path_metadata(directory, FileKind::Directory)?.is_none() {
                    return Err(io_error("create the state directory", directory, &error));
                }
            }
            Err(error) => return Err(io_error("create the state directory", directory, &error)),
        }
    }
    Ok(true)
}

pub(crate) fn path_metadata(path: &Path, kind: FileKind) -> Result<Option<Metadata>, NasError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            check_kind(path, &metadata, kind)?;
            Ok(Some(metadata))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error("inspect the path", path, &error)),
    }
}

pub(crate) fn open_regular(
    path: &Path,
    options: &mut OpenOptions,
    create: bool,
) -> Result<Option<File>, NasError> {
    if path_metadata(path, FileKind::Regular)?.is_none() && !create {
        return Ok(None);
    }
    #[cfg(windows)]
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let file = match options.create(create).open(path) {
        Ok(file) => file,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error("open the file", path, &error)),
    };
    let metadata = file
        .metadata()
        .map_err(|error| io_error("inspect the open file", path, &error))?;
    check_kind(path, &metadata, FileKind::Regular)?;
    Ok(Some(file))
}

pub(crate) fn open_lock(path: &Path, create: bool) -> Result<Option<File>, NasError> {
    let mut options = File::options();
    options.read(true).write(true).truncate(false);
    // Prevent deletion of the lock file while a Windows process owns a handle.
    #[cfg(windows)]
    options.share_mode(FILE_SHARE_READ_WRITE);
    open_regular(path, &mut options, create)
}

#[derive(Clone, Copy)]
pub(crate) enum LockMode {
    Exclusive,
    Shared,
}

pub(crate) fn lock_existing(
    profile_dir: &Path,
    mode: LockMode,
    faults: Faults,
) -> Result<File, NasError> {
    if !ensure_directory(profile_dir, false)? {
        return Err(LoadError::Missing.into_error());
    }
    let lock_path = profile_dir.join(LOCK_FILE);
    let mut lock = open_lock(&lock_path, false)?;
    if lock.is_none() {
        // A concurrent initializer may publish the lock after our first lookup.
        // This state read is diagnostic only. The caller reloads under the lock.
        ProfileState::load(&profile_dir.join(STATE_FILE)).map_err(LoadError::into_error)?;
        lock = open_lock(&lock_path, false)?;
    }
    let lock = lock.ok_or_else(|| NasError::backend("The profile state lock is missing."))?;
    acquire_lock(&lock, &lock_path, mode, faults)?;
    Ok(lock)
}

pub(crate) fn acquire_lock(
    file: &File,
    path: &Path,
    mode: LockMode,
    faults: Faults,
) -> Result<(), NasError> {
    faults.check(Point::LockBusy)?;
    let acquire = match mode {
        LockMode::Exclusive => File::try_lock,
        LockMode::Shared => File::try_lock_shared,
    };
    let start = Instant::now();
    loop {
        match acquire(file) {
            Ok(()) => return Ok(()),
            Err(TryLockError::WouldBlock) => {
                let remaining = LOCK_TIMEOUT.saturating_sub(start.elapsed());
                if remaining.is_zero() {
                    return Err(NasError::busy(format!(
                        "Timed out waiting for the state lock at {}.",
                        path.display()
                    )));
                }
                thread::sleep(remaining.min(LOCK_POLL));
            }
            Err(TryLockError::Error(error)) => {
                return Err(io_error("acquire the state lock", path, &error));
            }
        }
    }
}

pub(crate) fn persist_state(
    path: &Path,
    state: &impl Serialize,
    faults: Faults,
) -> Result<(), NasError> {
    faults.check(Point::StatePersist)?;
    let (temporary, mut file) = create_temp(path)?;
    let staged = (|| {
        let mut writer = BufWriter::new(&mut file);
        serde_json::to_writer_pretty(&mut writer, state).map_err(io::Error::other)?;
        writer.write_all(b"\n")?;
        writer.flush()?;
        drop(writer);
        file.sync_all()
    })();
    drop(file);
    // The source and destination are in the same directory. The old state is
    // never removed as a separate step, including on Windows replacement failure.
    let result = staged
        .map_err(|error| io_error("stage the state file", &temporary, &error))
        .and_then(|()| {
            fs::rename(&temporary, path)
                .map_err(|error| io_error("replace the state file", path, &error))
        });
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn append_audit(
    path: &Path,
    entry: Map<String, Value>,
    faults: Faults,
) -> Result<(), NasError> {
    let mut line = serde_json::to_vec(&entry)
        .map_err(|error| NasError::backend(format!("Could not encode the audit entry: {error}")))?;
    line.push(b'\n');
    faults.check(Point::AuditAppend)?;
    let mut file = open_regular(path, File::options().read(true).append(true), true)?
        .ok_or_else(|| NasError::backend("Failed to open the audit file."))?;
    let result = (|| {
        if file.metadata()?.len() > 0 {
            file.seek(SeekFrom::End(-1))?;
            let mut last = [0];
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                // Keep a torn record detectable and the new record readable.
                line.insert(0, b'\n');
            }
        }
        Ok(())
    })();
    result.map_err(|error| io_error("inspect the audit tail", path, &error))?;
    append_and_sync(&mut file, path, &line, faults)
}

/// Reads the audit bytes exactly as stored. A missing file is distinct from
/// an empty file so callers can apply the operation's creation rules.
pub(crate) fn read_audit_bytes(path: &Path) -> Result<Option<Vec<u8>>, NasError> {
    let Some(mut file) = open_regular(path, File::options().read(true), false)? else {
        return Ok(None);
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|error| io_error("read the audit file", path, &error))?;
    Ok(Some(bytes))
}

/// Appends sealed bytes under the caller's existing profile lock. Byte
/// framing, including any needed separator LF, belongs to the audit anchor.
pub(crate) fn append_audit_bytes(
    path: &Path,
    bytes: &[u8],
    create: bool,
    faults: Faults,
) -> Result<(), NasError> {
    if bytes.is_empty() {
        return Ok(());
    }
    faults.check(Point::AuditAppend)?;
    let mut file = open_regular(path, File::options().append(true), create)?.ok_or_else(|| {
        NasError::backend(format!("Audit file is missing at {}.", path.display()))
    })?;
    append_and_sync(&mut file, path, bytes, faults)
}

fn append_and_sync(
    file: &mut File,
    path: &Path,
    bytes: &[u8],
    faults: Faults,
) -> Result<(), NasError> {
    file.write_all(bytes)
        .map_err(|error| io_error("append the audit bytes", path, &error))?;
    faults.check(Point::AuditFlush)?;
    file.flush()
        .and_then(|()| file.sync_all())
        .map_err(|error| io_error("flush the audit bytes", path, &error))
}

pub(crate) fn read_token_key(
    profile_dir: &Path,
    expected_generation: u64,
    faults: Faults,
) -> Result<TokenKey, NasError> {
    faults.check(Point::KeyRead)?;
    key::read_token_key(profile_dir, expected_generation)
}

fn create_temp(path: &Path) -> Result<(PathBuf, File), NasError> {
    for _ in 0..32 {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temporary = path.with_file_name(format!(".state-{}-{id}.tmp", std::process::id()));
        match File::options()
            .write(true)
            .create_new(true)
            .open(&temporary)
        {
            Ok(file) => return Ok((temporary, file)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(io_error(
                    "create the temporary state file",
                    &temporary,
                    &error,
                ));
            }
        }
    }
    Err(NasError::backend(format!(
        "Could not reserve a temporary file for {}.",
        path.display()
    )))
}

fn check_kind(path: &Path, metadata: &Metadata, kind: FileKind) -> Result<(), NasError> {
    #[cfg(windows)]
    let redirected = metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0;
    #[cfg(not(windows))]
    let redirected = metadata.file_type().is_symlink();
    let correct_kind = match kind {
        FileKind::Directory => metadata.is_dir(),
        FileKind::Regular => metadata.is_file(),
    };
    if redirected || !correct_kind {
        return Err(NasError::backend(format!(
            "Unexpected file type or redirected path at {}.",
            path.display()
        )));
    }
    Ok(())
}

pub(crate) fn io_error(action: &str, path: &Path, error: &io::Error) -> NasError {
    NasError::backend(format!("Could not {action} at {}: {error}", path.display()))
}
