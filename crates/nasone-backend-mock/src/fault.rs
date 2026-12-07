use std::ffi::OsStr;
use std::sync::atomic::{AtomicU8, Ordering};

use nasone_core::error::NasError;

const VARIABLE: &str = "NASONE_MOCK_FAULT";
static FIRED: AtomicU8 = AtomicU8::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Point {
    StatePersist,
    AuditAppend,
    AuditFlush,
    RefusalAppend,
    KeyCreate,
    KeyRead,
    LockBusy,
}

impl Point {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "state_persist" => Self::StatePersist,
            "audit_append" => Self::AuditAppend,
            "audit_flush" => Self::AuditFlush,
            "refusal_append" => Self::RefusalAppend,
            "key_create" => Self::KeyCreate,
            "key_read" => Self::KeyRead,
            "lock_busy" => Self::LockBusy,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Self::StatePersist => "state_persist",
            Self::AuditAppend => "audit_append",
            Self::AuditFlush => "audit_flush",
            Self::RefusalAppend => "refusal_append",
            Self::KeyCreate => "key_create",
            Self::KeyRead => "key_read",
            Self::LockBusy => "lock_busy",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Faults(Option<(Point, bool)>);

impl Faults {
    pub(crate) fn from_env() -> Result<Self, NasError> {
        Self::parse(std::env::var_os(VARIABLE).as_deref())
    }

    pub(crate) fn parse(value: Option<&OsStr>) -> Result<Self, NasError> {
        let Some(value) = value else {
            return Ok(Self::default());
        };
        let parsed = value.to_str().and_then(|value| {
            let (name, once) = match value.strip_suffix(":once") {
                Some(name) => (name, true),
                None => (value, false),
            };
            Point::parse(name).map(|point| (point, once))
        });
        parsed.map(|point| Self(Some(point))).ok_or_else(|| {
            NasError::validation(
                "Invalid NASONE_MOCK_FAULT; use an ADR-002 fault point with optional :once.",
            )
            .with_reason("invalid_mock_fault")
        })
    }

    pub(crate) fn active(self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn check(self, point: Point) -> Result<(), NasError> {
        let Some((configured, once)) = self.0 else {
            return Ok(());
        };
        if configured != point {
            return Ok(());
        }
        let bit = 1u8 << (point as u8);
        if once && FIRED.fetch_or(bit, Ordering::Relaxed) & bit != 0 {
            return Ok(());
        }
        let message = format!("Mock fault injected at {}.", point.name());
        let error = if point == Point::LockBusy {
            NasError::busy(message)
        } else {
            NasError::backend(message)
        };
        Err(error.with_reason(point.name()))
    }
}
