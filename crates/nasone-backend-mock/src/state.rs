use std::collections::HashSet;
use std::io::{BufReader, Seek};
use std::path::Path;

use nasone_core::backend::{StateProbe, Txn, View};
use nasone_core::domain::{Revision, Share};
use nasone_core::error::NasError;
use serde::{Deserialize, Serialize};

use crate::files::{io_error, open_regular};

const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct State {
    schema_version: u32,
    pub(crate) revision: Revision,
    volumes: Vec<String>,
    shares: Vec<Share>,
}

#[derive(Deserialize)]
struct StateHeader {
    schema_version: u32,
}

pub(crate) enum LoadError {
    Missing,
    Corrupt(String),
    NewerVersion(u32),
    Backend(NasError),
}

impl LoadError {
    pub(crate) fn into_probe(self) -> StateProbe {
        match self {
            Self::Missing => StateProbe::Missing,
            Self::Corrupt(reason) => StateProbe::Corrupt { reason },
            Self::NewerVersion(found) => StateProbe::NewerVersion {
                found,
                supported: SCHEMA_VERSION,
            },
            Self::Backend(error) => StateProbe::Unsupported {
                reason: error.message,
            },
        }
    }

    pub(crate) fn into_error(self) -> NasError {
        match self {
            Self::Missing => NasError::not_initialized("Mock state has not been initialized."),
            Self::Corrupt(reason) => NasError::state_corrupt(reason),
            Self::NewerVersion(found) => NasError::state_version(format!(
                "State schema version {found} is newer than supported version {SCHEMA_VERSION}."
            ))
            .with_detail("found", found)
            .with_detail("supported", SCHEMA_VERSION),
            Self::Backend(error) => error,
        }
    }
}

impl State {
    pub(crate) fn seed(seed: &str) -> Result<Self, NasError> {
        let volumes = match seed {
            "empty" => Vec::new(),
            "home-4bay" => vec!["volume1".into()],
            _ => return Err(NasError::validation("Seed must be `empty` or `home-4bay`.")),
        };
        Ok(Self {
            schema_version: SCHEMA_VERSION,
            revision: 0,
            volumes,
            shares: Vec::new(),
        })
    }

    pub(crate) fn load(path: &Path) -> Result<Self, LoadError> {
        let file = open_regular(path, std::fs::File::options().read(true), false)
            .map_err(LoadError::Backend)?
            .ok_or(LoadError::Missing)?;
        let mut reader = BufReader::new(file);
        let header: StateHeader =
            serde_json::from_reader(&mut reader).map_err(|error| decode_error(path, error))?;
        if header.schema_version > SCHEMA_VERSION {
            return Err(LoadError::NewerVersion(header.schema_version));
        }
        if header.schema_version != SCHEMA_VERSION {
            return Err(LoadError::Corrupt(format!(
                "Unknown state schema version {} at {}.",
                header.schema_version,
                path.display()
            )));
        }
        // Read the version and body from the same handle, even if a writer
        // replaces the state path between the two reads.
        reader
            .rewind()
            .map_err(|error| LoadError::Backend(io_error("rewind the state file", path, &error)))?;
        let state: Self =
            serde_json::from_reader(reader).map_err(|error| decode_error(path, error))?;
        state.validate(path)?;
        Ok(state)
    }

    fn validate(&self, path: &Path) -> Result<(), LoadError> {
        let mut volumes = HashSet::new();
        if self
            .volumes
            .iter()
            .any(|volume| volume.is_empty() || !volumes.insert(volume))
        {
            return Err(LoadError::Corrupt(format!(
                "State at {} has an empty or duplicate volume name.",
                path.display()
            )));
        }
        let mut names = HashSet::new();
        for share in &self.shares {
            if !volumes.contains(&share.volume) || !names.insert(share.name.comparison_key()) {
                return Err(LoadError::Corrupt(format!(
                    "State at {} has a share with a missing volume or duplicate name.",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

impl View for State {
    fn revision(&self) -> Revision {
        self.revision
    }

    fn shares(&self) -> &[Share] {
        &self.shares
    }

    fn volume_exists(&self, name: &str) -> bool {
        self.volumes.iter().any(|volume| volume == name)
    }
}

impl Txn for State {
    fn create_share(&mut self, share: Share) -> Result<(), NasError> {
        if self.shares.iter().any(|existing| {
            existing
                .name
                .as_str()
                .eq_ignore_ascii_case(share.name.as_str())
        }) {
            return Err(NasError::already_exists(format!(
                "Share `{}` already exists.",
                share.name
            )));
        }
        if !self.volume_exists(&share.volume) {
            return Err(NasError::not_found(format!(
                "Volume `{}` does not exist.",
                share.volume
            )));
        }
        self.shares.push(share);
        Ok(())
    }
}

fn decode_error(path: &Path, error: serde_json::Error) -> LoadError {
    let message = format!("Could not read state at {}: {error}", path.display());
    if error.is_io() {
        LoadError::Backend(NasError::backend(message))
    } else {
        LoadError::Corrupt(message)
    }
}
