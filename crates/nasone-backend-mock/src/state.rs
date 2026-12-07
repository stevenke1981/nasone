use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, Seek};
use std::path::Path;

use nasone_core::backend::{StateProbe, Txn, View};
use nasone_core::domain::{Revision, Share};
use nasone_core::error::NasError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::files::{io_error, open_regular};

pub(crate) mod v2;
pub(crate) use v2::StateV2;

const V1_SCHEMA_VERSION: u32 = 1;
const V2_SCHEMA_VERSION: u32 = 2;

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

pub(crate) enum ProfileState {
    V1(State),
    V2(Box<StateV2>),
}

impl ProfileState {
    pub(crate) fn load(path: &Path) -> Result<Self, LoadError> {
        let (version, reader) = read_header(path)?;
        match version {
            V1_SCHEMA_VERSION => {
                let state: State = read_body(reader, path)?;
                state.validate(path)?;
                Ok(Self::V1(state))
            }
            V2_SCHEMA_VERSION => {
                let state: StateV2 = read_body(reader, path)?;
                state.validate(path)?;
                Ok(Self::V2(Box::new(state)))
            }
            found => Err(unsupported_version(path, found, V2_SCHEMA_VERSION)),
        }
    }

    pub(crate) fn revision(&self) -> Revision {
        match self {
            Self::V1(state) => state.revision,
            Self::V2(state) => state.revision,
        }
    }
}

pub(crate) enum LoadError {
    Missing,
    Corrupt(String),
    NewerVersion { found: u32, supported: u32 },
    Backend(NasError),
}

impl LoadError {
    pub(crate) fn into_probe(self) -> StateProbe {
        match self {
            Self::Missing => StateProbe::Missing,
            Self::Corrupt(reason) => StateProbe::Corrupt { reason },
            Self::NewerVersion { found, supported } => {
                StateProbe::NewerVersion { found, supported }
            }
            Self::Backend(error) => StateProbe::Unsupported {
                reason: error.message,
            },
        }
    }

    pub(crate) fn into_error(self) -> NasError {
        match self {
            Self::Missing => NasError::not_initialized("Mock state has not been initialized."),
            Self::Corrupt(reason) => NasError::state_corrupt(reason),
            Self::NewerVersion { found, supported } => NasError::state_version(format!(
                "State schema version {found} is newer than supported version {supported}."
            ))
            .with_detail("found", found)
            .with_detail("supported", supported),
            Self::Backend(error) => error,
        }
    }
}

impl State {
    pub(crate) fn seed(seed: &str) -> Result<Self, NasError> {
        Ok(Self {
            schema_version: V1_SCHEMA_VERSION,
            revision: 0,
            volumes: seed_volumes(seed)?,
            shares: Vec::new(),
        })
    }

    pub(crate) fn load(path: &Path) -> Result<Self, LoadError> {
        let (version, reader) = read_header(path)?;
        if version != V1_SCHEMA_VERSION {
            return Err(unsupported_version(path, version, V1_SCHEMA_VERSION));
        }
        let state: Self = read_body(reader, path)?;
        state.validate(path)?;
        Ok(state)
    }

    fn validate(&self, path: &Path) -> Result<(), LoadError> {
        let volumes = validated_volumes(path, &self.volumes)?;
        let mut names = HashSet::new();
        for share in &self.shares {
            if !volumes.contains(share.volume.as_str())
                || !names.insert(share.name.comparison_key())
            {
                return Err(LoadError::Corrupt(format!(
                    "State at {} has a share with a missing volume or duplicate name.",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

fn seed_volumes(seed: &str) -> Result<Vec<String>, NasError> {
    match seed {
        "empty" => Ok(Vec::new()),
        "home-4bay" => Ok(vec!["volume1".into()]),
        _ => Err(NasError::validation("Seed must be `empty` or `home-4bay`.")),
    }
}

fn validated_volumes<'a>(
    path: &Path,
    volumes: &'a [String],
) -> Result<HashSet<&'a str>, LoadError> {
    let mut names = HashSet::new();
    for volume in volumes {
        if volume.is_empty() || !names.insert(volume.as_str()) {
            return Err(LoadError::Corrupt(format!(
                "State at {} has an empty or duplicate volume name.",
                path.display()
            )));
        }
    }
    Ok(names)
}

fn read_header(path: &Path) -> Result<(u32, BufReader<File>), LoadError> {
    let file = open_regular(path, File::options().read(true), false)
        .map_err(LoadError::Backend)?
        .ok_or(LoadError::Missing)?;
    let mut reader = BufReader::new(file);
    let header: StateHeader =
        serde_json::from_reader(&mut reader).map_err(|error| decode_error(path, error))?;
    Ok((header.schema_version, reader))
}

fn read_body<T: DeserializeOwned>(
    mut reader: BufReader<File>,
    path: &Path,
) -> Result<T, LoadError> {
    // Decode the version and body from the same handle if another process
    // replaces the path between reads.
    reader
        .rewind()
        .map_err(|error| LoadError::Backend(io_error("rewind the state file", path, &error)))?;
    serde_json::from_reader(reader).map_err(|error| decode_error(path, error))
}

fn unsupported_version(path: &Path, found: u32, supported: u32) -> LoadError {
    if found > supported {
        LoadError::NewerVersion { found, supported }
    } else {
        LoadError::Corrupt(format!(
            "Unknown state schema version {found} at {}.",
            path.display()
        ))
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
