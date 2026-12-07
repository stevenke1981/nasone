use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use super::NEXT_TEMP;

/// An isolated profile parent created by exactly one test.
pub(crate) struct Fixture {
    parent: PathBuf,
    path: PathBuf,
}

impl Fixture {
    pub(crate) fn new(label: &str) -> Self {
        let parent = fs::canonicalize(std::env::temp_dir()).unwrap();
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(
            "nasone-c201-{label}-{}-{sequence}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self { parent, path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Ok(resolved) = fs::canonicalize(&self.path)
            && resolved == self.path
            && resolved.parent() == Some(self.parent.as_path())
        {
            let _ = fs::remove_dir_all(resolved);
        }
    }
}
