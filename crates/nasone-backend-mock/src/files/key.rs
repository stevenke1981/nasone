use std::path::Path;

use nasone_core::error::{NasError, reason};
use nasone_core::token::TokenKey;

pub(super) const KEY_FILE: &str = "token.key";
pub(super) const NEXT_KEY_FILE: &str = "token.key.next";

#[cfg(windows)]
#[path = "key/windows.rs"]
mod platform;

#[cfg(not(windows))]
mod platform {
    use super::{NasError, Path, TokenKey, platform_not_verified};

    pub(in crate::files) struct StagedKey;

    impl StagedKey {
        pub(crate) fn activate(self) -> Result<(), NasError> {
            Err(platform_not_verified())
        }

        pub(crate) fn discard(self) -> Result<(), NasError> {
            Err(platform_not_verified())
        }
    }

    pub(super) fn load(_path: &Path) -> Result<Option<TokenKey>, NasError> {
        Err(platform_not_verified())
    }

    pub(super) fn create_initial_key(_profile: &Path, _generation: u64) -> Result<(), NasError> {
        Err(platform_not_verified())
    }

    pub(super) fn stage_key(_profile: &Path, _generation: u64) -> Result<StagedKey, NasError> {
        Err(platform_not_verified())
    }

    pub(super) fn resume_staged_key(
        _profile: &Path,
        _expected_generation: u64,
    ) -> Result<Option<StagedKey>, NasError> {
        Err(platform_not_verified())
    }
}

pub(super) fn create_initial_key(profile: &Path, generation: u64) -> Result<(), NasError> {
    platform::create_initial_key(profile, generation)
}

pub(super) fn stage_key(profile: &Path, generation: u64) -> Result<platform::StagedKey, NasError> {
    platform::stage_key(profile, generation)
}

pub(super) fn resume_staged_key(
    profile: &Path,
    expected_generation: u64,
) -> Result<Option<platform::StagedKey>, NasError> {
    platform::resume_staged_key(profile, expected_generation)
}

/// Checks protection and reads the active key from the same open file.
/// Callers hold the selected profile's state lock through this operation.
pub(crate) fn read_token_key(
    profile: &Path,
    expected_generation: u64,
) -> Result<TokenKey, NasError> {
    let key = platform::load(&profile.join(KEY_FILE))?.ok_or_else(|| {
        NasError::precondition("The profile key is missing.")
            .with_reason(reason::KEY_MISSING)
            .with_hint("Run `nas key rotate` from a controlling terminal.")
    })?;
    if key.generation() != expected_generation {
        return Err(
            NasError::precondition("The key generation differs from the profile state.")
                .with_reason(reason::KEY_GENERATION_MISMATCH)
                .with_hint("Run `nas key rotate` from a controlling terminal."),
        );
    }
    Ok(key)
}

fn platform_not_verified() -> NasError {
    NasError::unsupported("Protected profile keys are verified only on Windows NTFS.")
        .with_reason(reason::PLATFORM_NOT_VERIFIED)
}

#[cfg(windows)]
fn key_unprotected(detail: impl std::fmt::Display) -> NasError {
    NasError::precondition(format!("The profile key is not protected: {detail}."))
        .with_reason(reason::KEY_UNPROTECTED)
        .with_hint("Check that the profile is on NTFS and run `nas key rotate` from a controlling terminal.")
}
