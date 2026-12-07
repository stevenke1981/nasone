use std::ffi::OsStr;
use std::sync::atomic::{AtomicU8, Ordering};

use nasone_core::backend::JobKind;
use nasone_core::error::NasError;

const VARIABLE: &str = "NASONE_MOCK_FAULT";
const JOB_SECS_VARIABLE: &str = "NASONE_MOCK_JOB_SECS";
const MAX_JOB_SECS: u64 = 3600;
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
    JobFail,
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
            "job_fail" => Self::JobFail,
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
            Self::JobFail => "job_fail",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
enum JobDuration {
    #[default]
    Default,
    Override(u64),
    Invalid,
}

impl JobDuration {
    fn parse(value: Option<&OsStr>) -> Self {
        let Some(value) = value else {
            return Self::Default;
        };
        let seconds = value
            .to_str()
            .filter(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|value| value.parse::<u64>().ok())
            .filter(|&seconds| seconds <= MAX_JOB_SECS);
        seconds.map_or(Self::Invalid, Self::Override)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Faults {
    point: Option<(Point, bool)>,
    job_duration: JobDuration,
}

impl Faults {
    pub(crate) fn from_env() -> Result<Self, NasError> {
        let mut faults = Self::parse(std::env::var_os(VARIABLE).as_deref())?;
        faults.job_duration = JobDuration::parse(std::env::var_os(JOB_SECS_VARIABLE).as_deref());
        Ok(faults)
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
        parsed
            .map(|point| Self {
                point: Some(point),
                ..Self::default()
            })
            .ok_or_else(|| {
                NasError::validation(
                    "Invalid NASONE_MOCK_FAULT; use a documented fault point with optional :once.",
                )
                .with_reason("invalid_mock_fault")
            })
    }

    pub(crate) fn active(self) -> bool {
        self.point.is_some() || !matches!(self.job_duration, JobDuration::Default)
    }

    pub(crate) fn job_duration_secs(self, kind: JobKind) -> Result<u64, NasError> {
        match self.job_duration {
            JobDuration::Default => Ok(kind.default_duration_secs()),
            JobDuration::Override(seconds) => Ok(seconds),
            JobDuration::Invalid => Err(NasError::validation(
                "Invalid NASONE_MOCK_JOB_SECS; use a whole number from 0 to 3600.",
            )
            .with_reason("invalid_mock_job_secs")),
        }
    }

    pub(crate) fn check(self, point: Point) -> Result<(), NasError> {
        let Some((configured, once)) = self.point else {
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

#[cfg(test)]
mod tests {
    use nasone_core::domain::SmartTestKind;
    use nasone_core::error::ErrorCode;

    use super::*;

    #[test]
    fn duration_defaults_and_overrides_are_checked() {
        let defaults = Faults::default();
        assert!(!defaults.active());
        for (kind, seconds) in [
            (JobKind::SmartTest(SmartTestKind::Short), 5),
            (JobKind::SmartTest(SmartTestKind::Long), 60),
            (JobKind::PoolRepair, 120),
        ] {
            assert_eq!(defaults.job_duration_secs(kind), Ok(seconds));
        }

        let read_duration = |value| Faults {
            job_duration: JobDuration::parse(Some(OsStr::new(value))),
            ..Faults::default()
        };
        for (value, seconds) in [("0", 0), ("1", 1), ("3600", 3600)] {
            let faults = read_duration(value);
            assert!(faults.active());
            assert_eq!(faults.job_duration_secs(JobKind::PoolRepair), Ok(seconds));
        }

        for value in ["", "-1", "+1", "1.0", "1 ", "3601", "18446744073709551616"] {
            let faults = read_duration(value);
            assert!(faults.active());
            let error = faults.job_duration_secs(JobKind::PoolRepair).unwrap_err();
            assert_eq!(error.code, ErrorCode::Validation, "{value:?}");
            assert_eq!(error.reason(), Some("invalid_mock_job_secs"));
        }
    }

    #[test]
    fn job_failure_does_not_fire_at_other_fault_points() {
        let faults = Faults::parse(Some(OsStr::new("job_fail"))).unwrap();
        assert!(faults.active());
        assert_eq!(faults.check(Point::StatePersist), Ok(()));
        for _ in 0..2 {
            let error = faults.check(Point::JobFail).unwrap_err();
            assert_eq!(error.code, ErrorCode::Backend);
            assert_eq!(error.reason(), Some("job_fail"));
        }
        assert!(Faults::parse(Some(OsStr::new("job_fail:once"))).is_ok());
    }
}
