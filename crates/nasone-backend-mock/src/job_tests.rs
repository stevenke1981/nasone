use std::ffi::OsStr;
use std::fs;
use std::sync::Barrier;
use std::thread;

use nasone_core::audit::{AuditJob, JOB_FIELD, JobEvent};
use nasone_core::backend::{
    AuditRepair, AuditTailStatus, Backend, CommitKind, JobKind, JobSettlement, Txn, V3WriteAttempt,
    V3WriteDecision, V3WriteOutcome, WriteError,
};
use nasone_core::domain::{
    DiskHealth, Job, JobPhase, Name, Revision, Share, SmartTest, SmartTestKind, SmartTestResult,
    Uid,
};
use nasone_core::error::{ErrorCode, NasError, reason};
use nasone_core::invoke::{AUDIT_FILE, EffectiveTime, FixedClock, Via};
use nasone_core::token::Caller;
use serde_json::{Map, Value, json};

use crate::MockBackend;
use crate::fault::Faults;
use crate::files::{STATE_FILE, test_support::Fixture};

struct Case {
    root: Fixture,
    backend: MockBackend,
}

impl Case {
    fn new() -> Self {
        let root = Fixture::new("job");
        let backend = MockBackend::with_faults(
            root.path().join("state"),
            "default".into(),
            Faults::default(),
        );
        assert_eq!(backend.init_v3("home-4bay").unwrap(), 0);
        Self { root, backend }
    }

    fn fault(&self, point: &str) -> MockBackend {
        MockBackend::with_faults(
            self.root.path().join("state"),
            "default".into(),
            Faults::parse(Some(OsStr::new(point))).unwrap(),
        )
    }

    fn disk(&self, slot: u32) -> Uid {
        let mut uid = None;
        self.backend
            .read_v3(&mut |view| {
                uid = Some(view.disk(&format!("disk{slot}"))?.unwrap().uid);
                Ok(())
            })
            .unwrap();
        uid.unwrap()
    }

    fn job(&self, id: Uid) -> Option<Job> {
        let mut job = None;
        self.backend
            .read_v3(&mut |view| {
                job = view.job(id)?.cloned();
                Ok(())
            })
            .unwrap();
        job
    }

    fn claim(&self, resources: &[Uid]) -> Option<Uid> {
        let mut id = None;
        self.backend
            .read_v3(&mut |view| {
                id = view.claiming_job(resources)?.map(|job| job.id);
                Ok(())
            })
            .unwrap();
        id
    }

    fn last_test(&self, uid: Uid) -> Option<SmartTest> {
        let mut last_test = None;
        self.backend
            .read_v3(&mut |view| {
                last_test = view.disk_by_uid(uid)?.unwrap().last_test;
                Ok(())
            })
            .unwrap();
        last_test
    }

    fn files(&self) -> (Vec<u8>, Vec<u8>) {
        let profile = &self.backend.profile_dir;
        (
            fs::read(profile.join(STATE_FILE)).unwrap(),
            fs::read(profile.join(AUDIT_FILE)).unwrap(),
        )
    }

    fn tail(&self, status: AuditTailStatus, expected_revision: Revision) {
        self.backend
            .read_v3(&mut |view| {
                assert_eq!(view.audit_tail_status()?, status);
                assert_eq!(view.revision(), expected_revision);
                Ok(())
            })
            .unwrap();
    }

    fn events(&self) -> Vec<(Revision, AuditJob)> {
        self.files()
            .1
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice::<Value>(line).unwrap())
            .filter_map(|line| {
                let event = line.get(JOB_FIELD)?;
                assert_eq!(line["kind"], "commit");
                Some((
                    line["revision"].as_u64().unwrap(),
                    serde_json::from_value(event.clone()).unwrap(),
                ))
            })
            .collect()
    }
}

fn change(job: Option<AuditJob>) -> V3WriteDecision {
    let mut audit = Map::new();
    if let Some(job) = job {
        job.insert_into(&mut audit);
    }
    V3WriteDecision::Commit {
        kind: CommitKind::Change,
        audit,
    }
}

#[derive(Clone, Copy)]
enum Action {
    Settle,
    Cancel,
}

fn start(
    backend: &MockBackend,
    target: Uid,
    clock: u64,
    duration: Option<u64>,
) -> (Result<V3WriteOutcome, WriteError>, Option<Job>) {
    let mut started = None;
    let result = backend.write_v3(V3WriteAttempt::Commit(&mut |txn| {
        let now = effective(clock, txn)?;
        let id = txn.allocate_uid()?;
        let capability = if txn.disk_by_uid(target)?.is_some() {
            "storage.smart.test"
        } else {
            "fixture.job"
        };
        let job = Job {
            id,
            capability: capability.into(),
            input: json!({"disk": target, "kind": "short"}),
            target,
            claims: vec![target],
            phase: JobPhase::Running,
            started_at: now,
            duration_secs: match duration {
                Some(seconds) => seconds,
                None => txn.job_duration_secs(JobKind::SmartTest(SmartTestKind::Short))?,
            },
            started_by: Caller {
                via: Via::Cli,
                os_user: "operator".into(),
            },
            start_request_id: format!("request-{id}"),
            started_rev: txn.revision() + 1,
            approval: None,
            repair: None,
            finished_at: None,
            finished_rev: None,
            progress_pct: None,
            error: None,
        };
        txn.start_job(job.clone())?;
        txn.advance_time_floor(now)?;
        started = Some(job);
        Ok(change(Some(AuditJob {
            id,
            event: JobEvent::Started,
        })))
    }));
    (result, started)
}

fn effective(clock: u64, txn: &dyn Txn) -> Result<u64, NasError> {
    Ok(EffectiveTime::read(&FixedClock::from_unix_ms(clock * 1000), txn)?.now_eff)
}

fn activate(case: &Case, target: Uid, clock: u64, seconds: u64) -> Job {
    let (outcome, job) = start(&case.backend, target, clock, Some(seconds));
    let job = job.unwrap();
    assert!(
        matches!(outcome, Ok(V3WriteOutcome::Committed(revision)) if revision == job.started_rev),
        "{outcome:?}"
    );
    job
}

fn transition(
    backend: &MockBackend,
    id: Uid,
    clock: u64,
    action: Action,
) -> (Result<V3WriteOutcome, WriteError>, Option<Job>) {
    let mut finished = None;
    let result = backend.write_v3(V3WriteAttempt::Commit(&mut |txn| {
        let now = effective(clock, txn)?;
        let job = txn
            .job(id)?
            .ok_or_else(|| NasError::not_found("Job is absent."))?;
        let target = job.target;
        let observation = job.observe(now)?;
        let (phase, event, error) = match action {
            Action::Settle if job.phase.is_terminal() => {
                finished = Some(job.clone());
                return Ok(V3WriteDecision::Unchanged);
            }
            Action::Settle if !observation.due => {
                return Err(NasError::precondition("Job is running.")
                    .with_reason(reason::JOB_RUNNING)
                    .with_detail("eta_secs", observation.eta_secs));
            }
            Action::Settle => match txn.job_settlement(id)? {
                JobSettlement::Succeeded => (JobPhase::Succeeded, JobEvent::Succeeded, None),
                JobSettlement::Failed(error) => (JobPhase::Failed, JobEvent::Failed, Some(error)),
            },
            Action::Cancel if job.phase == JobPhase::Cancelled => {
                finished = Some(job.clone());
                return Ok(V3WriteDecision::Unchanged);
            }
            Action::Cancel if job.phase.is_terminal() || observation.due => {
                return Err(NasError::precondition("Job is due or finished.")
                    .with_reason(reason::JOB_FINISHED));
            }
            Action::Cancel => (JobPhase::Cancelled, JobEvent::Cancelled, None),
        };
        if let Some(mut disk) = txn.disk_by_uid(target)?.cloned() {
            let result = match phase {
                JobPhase::Succeeded => SmartTestResult::Passed,
                JobPhase::Failed => {
                    disk.health = DiskHealth::Failing;
                    SmartTestResult::Failed
                }
                JobPhase::Cancelled => SmartTestResult::Aborted,
                JobPhase::Running => unreachable!("a transition produces a terminal phase"),
            };
            disk.last_test = Some(SmartTest {
                kind: SmartTestKind::Short,
                result,
                finished_at: now,
            });
            txn.update_disk(disk)?;
        }
        finished = Some(txn.finish_job(id, phase, now, error)?);
        txn.advance_time_floor(now)?;
        Ok(change(Some(AuditJob { id, event })))
    }));
    (result, finished)
}

fn uncommitted(result: Result<V3WriteOutcome, WriteError>, code: ErrorCode, why: Option<&str>) {
    let Err(WriteError::Uncommitted(error)) = result else {
        panic!("Expected uncommitted {code:?}, got {result:?}");
    };
    assert_eq!(error.code, code, "{error:?}");
    assert_eq!(error.reason(), why);
}

fn partial(result: Result<V3WriteOutcome, WriteError>, expected_revision: Revision, point: &str) {
    let Err(WriteError::Committed { revision, source }) = result else {
        panic!("Expected a committed error, got {result:?}");
    };
    assert_eq!(revision, expected_revision);
    assert!(!source.retryable);
    assert_eq!(source.reason(), Some(point));
}

#[test]
fn job_deadline_cancellation_and_noop_preserve_bytes() {
    let case = Case::new();
    let disk = case.disk(1);
    let job = activate(&case, disk, 100, 5);
    assert_eq!(case.claim(&[disk]), Some(job.id));
    let initial = case.files();
    uncommitted(
        transition(&case.backend, job.id, 104, Action::Settle).0,
        ErrorCode::Precondition,
        Some(reason::JOB_RUNNING),
    );
    assert_eq!(case.files(), initial);
    let barrier = Barrier::new(2);
    let settle_at_deadline = || {
        barrier.wait();
        transition(&case.backend, job.id, 105, Action::Settle)
    };
    let [first, second] = thread::scope(|scope| {
        let one = scope.spawn(settle_at_deadline);
        let two = scope.spawn(settle_at_deadline);
        [one.join().unwrap(), two.join().unwrap()]
    });
    match (first.0, second.0) {
        (Ok(V3WriteOutcome::Committed(2)), Ok(V3WriteOutcome::Unchanged(2)))
        | (Ok(V3WriteOutcome::Unchanged(2)), Ok(V3WriteOutcome::Committed(2))) => {}
        outcomes => panic!("Expected one settlement, got {outcomes:?}"),
    }
    assert_eq!(first.1, second.1);
    let finished = first.1.unwrap();
    assert_eq!(finished.phase, JobPhase::Succeeded);
    assert_eq!(finished.finished_rev, Some(2));
    assert_eq!(finished.finished_at, Some(105));
    assert_eq!(finished.progress_pct, Some(100));
    assert_eq!(case.job(job.id), Some(finished));
    assert_eq!(
        case.last_test(disk).unwrap().result,
        SmartTestResult::Passed
    );
    assert_eq!(case.claim(&[disk]), None);

    let same_second = activate(&case, disk, 104, 0);
    assert_eq!(same_second.started_at, 105);
    let before = case.files();
    uncommitted(
        transition(&case.backend, same_second.id, 105, Action::Cancel).0,
        ErrorCode::Precondition,
        Some(reason::JOB_FINISHED),
    );
    assert_eq!(case.files(), before);
    assert!(matches!(
        transition(&case.backend, same_second.id, 105, Action::Settle).0,
        Ok(V3WriteOutcome::Committed(4))
    ));

    let cancelled = activate(&case, disk, 105, 10);
    let (outcome, finished) = transition(&case.backend, cancelled.id, 108, Action::Cancel);
    assert!(matches!(outcome, Ok(V3WriteOutcome::Committed(6))));
    let finished = finished.unwrap();
    assert_eq!(finished.phase, JobPhase::Cancelled);
    assert_eq!(finished.progress_pct, Some(30));
    assert_eq!(finished.claims, vec![disk]);
    let before = case.files();
    for action in [Action::Cancel, Action::Settle] {
        let (outcome, job) = transition(&case.backend, cancelled.id, 200, action);
        assert!(matches!(outcome, Ok(V3WriteOutcome::Unchanged(6))));
        assert_eq!(job.as_ref(), Some(&finished));
        assert_eq!(case.files(), before);
    }
    case.tail(AuditTailStatus::Valid, 6);
    assert_eq!(case.events().len(), 6);
}

#[test]
fn job_faults_preserve_the_state_commit_and_replay_boundary() {
    for point in ["state_persist", "audit_append", "audit_flush"] {
        for action in [Action::Settle, Action::Cancel] {
            let case = Case::new();
            let disk = case.disk(1);
            let seconds = if matches!(action, Action::Settle) {
                0
            } else {
                10
            };
            let fault = case.fault(point);
            let before = case.files();
            let (result, staged) = start(&fault, disk, 100, Some(seconds));
            let staged = staged.unwrap();
            let job = if point == "state_persist" {
                uncommitted(result, ErrorCode::Backend, Some(point));
                assert_eq!(case.files(), before);
                assert_eq!(case.claim(&[disk]), None);
                assert_eq!(case.job(staged.id), None);
                let retried = activate(&case, disk, 100, seconds);
                assert_eq!(retried.id, staged.id);
                retried
            } else {
                partial(result, 1, point);
                assert_eq!(case.job(staged.id), Some(staged.clone()));
                assert_eq!(case.claim(&[disk]), Some(staged.id));
                staged
            };
            let fault = case.fault(point);
            let before_finish = case.files();
            let (result, finished) = transition(&fault, job.id, 100, action);
            let finished = finished.unwrap();
            if point == "state_persist" {
                uncommitted(result, ErrorCode::Backend, Some(point));
                assert_eq!(case.files(), before_finish);
                assert_eq!(case.job(job.id), Some(job.clone()));
                assert_eq!(case.claim(&[disk]), Some(job.id));
                assert_eq!(case.last_test(disk), None);
                assert!(matches!(
                    transition(&case.backend, job.id, 100, action).0,
                    Ok(V3WriteOutcome::Committed(2)),
                ));
            } else {
                partial(result, 2, point);
                let before_retry = case.files();
                let (result, retried) = transition(&case.backend, job.id, 200, action);
                assert!(matches!(result, Ok(V3WriteOutcome::Unchanged(2))));
                assert_eq!(retried.as_ref(), Some(&finished));
                assert_eq!(case.files(), before_retry);
                if point == "audit_append" {
                    assert_eq!(before_retry.1, before.1);
                    case.tail(AuditTailStatus::Pending, 2);
                    // A third failed commit still leaves the previous two owed rows alone.
                    uncommitted(
                        start(&case.fault("state_persist"), disk, 100, Some(0)).0,
                        ErrorCode::Backend,
                        Some("state_persist"),
                    );
                    assert_eq!(case.files(), before_retry);
                    if matches!(action, Action::Cancel) {
                        assert!(matches!(
                            case.backend.repair_audit_v3().unwrap(),
                            AuditRepair::Repaired { .. }
                        ));
                        assert_eq!(case.files().0, before_retry.0);
                    } else {
                        activate(&case, disk, 101, 0);
                    }
                }
                assert_eq!(
                    case.backend.repair_audit_v3().unwrap(),
                    AuditRepair::Unchanged
                );
            }
            assert_eq!(case.job(job.id), Some(finished));
            assert_eq!(
                case.last_test(disk).unwrap().result,
                if matches!(action, Action::Settle) {
                    SmartTestResult::Passed
                } else {
                    SmartTestResult::Aborted
                }
            );
            assert_ne!(case.claim(&[disk]), Some(job.id));
            let matching_events: Vec<_> = case
                .events()
                .into_iter()
                .filter(|(_, event)| event.id == job.id)
                .collect();
            assert_eq!(
                matching_events,
                [
                    (
                        1,
                        AuditJob {
                            id: job.id,
                            event: JobEvent::Started
                        }
                    ),
                    (
                        2,
                        AuditJob {
                            id: job.id,
                            event: if matches!(action, Action::Settle) {
                                JobEvent::Succeeded
                            } else {
                                JobEvent::Cancelled
                            }
                        }
                    ),
                ]
            );
        }
    }
}

#[test]
fn job_claims_are_exclusive_on_the_lock_and_retained_as_history() {
    let case = Case::new();
    let disk = case.disk(1);
    let barrier = Barrier::new(2);
    let run = || {
        barrier.wait();
        start(&case.backend, disk, 100, Some(0))
    };
    let results = thread::scope(|scope| {
        let first = scope.spawn(run);
        let second = scope.spawn(run);
        [first.join().unwrap(), second.join().unwrap()]
    });
    let holder = case.claim(&[disk]).unwrap();
    assert_eq!(
        results
            .iter()
            .filter(|(result, _)| matches!(result, Ok(V3WriteOutcome::Committed(1))))
            .count(),
        1
    );
    let error = results
        .into_iter()
        .find_map(|(result, _)| result.err())
        .unwrap();
    let WriteError::Uncommitted(error) = error else {
        panic!("Expected an uncommitted conflict");
    };
    assert_eq!(error.code, ErrorCode::Conflict);
    assert_eq!(error.reason(), Some(reason::RESOURCE_BUSY));
    assert_eq!(error.details["job_id"], holder);
    let second_disk = case.disk(2);
    let second = activate(&case, second_disk, 100, 0);
    assert_eq!(case.claim(&[second_disk, disk]), Some(holder));
    let (_, finished) = transition(&case.backend, holder, 100, Action::Settle);
    assert_eq!(finished.unwrap().claims, vec![disk]);
    assert_eq!(case.claim(&[second_disk, disk]), Some(second.id));
    assert_eq!(case.claim(&[disk]), None);

    // The mock backend accepts any existing resource UID as a claim. Removing
    // this test fixture's resource exercises loading a historical dangling UID.
    let mut share = None;
    case.backend
        .write_v3(V3WriteAttempt::Commit(&mut |txn| {
            share = Some(
                txn.create_share_v2(Share {
                    name: Name::new("JobHistory").unwrap(),
                    volume: "volume1".into(),
                    description: None,
                })?
                .uid,
            );
            Ok(change(None))
        }))
        .unwrap();
    let share = share.unwrap();
    let job = activate(&case, share, 100, 0);
    assert!(matches!(
        transition(&case.backend, job.id, 100, Action::Settle).0,
        Ok(V3WriteOutcome::Committed(_))
    ));
    case.backend
        .write_v3(V3WriteAttempt::Commit(&mut |txn| {
            txn.delete_share(share)?;
            Ok(change(None))
        }))
        .unwrap();
    assert_eq!(case.job(job.id).unwrap().claims, vec![share]);
    assert_eq!(case.claim(&[share]), None);
}

#[test]
fn job_retention_uses_finished_revision_at_the_same_instant() {
    let case = Case::new();
    let disk = case.disk(1);
    let lower = activate(&case, disk, 100, 0);
    let higher = activate(&case, case.disk(2), 100, 0);
    let running = activate(&case, case.disk(3), 100, 0);
    assert!(lower.id < higher.id && higher.id < running.id);
    for id in [higher.id, lower.id] {
        let (result, finished) = transition(&case.backend, id, 100, Action::Settle);
        assert!(matches!(result, Ok(V3WriteOutcome::Committed(_))));
        assert_eq!(finished.unwrap().finished_at, Some(100));
    }

    for _ in 0..255 {
        let job = activate(&case, disk, 100, 0);
        assert!(matches!(
            transition(&case.backend, job.id, 100, Action::Settle).0,
            Ok(V3WriteOutcome::Committed(_))
        ));
    }
    case.backend
        .read_v3(&mut |view| {
            assert_eq!(view.jobs()?.len(), 257);
            assert_eq!(
                view.jobs()?
                    .iter()
                    .filter(|job| job.phase.is_terminal())
                    .count(),
                256
            );
            assert_eq!(view.job(higher.id)?, None);
            assert_eq!(view.job(lower.id)?.unwrap().finished_rev, Some(5));
            assert_eq!(view.job(running.id)?, Some(&running));
            assert_eq!(view.claiming_job(&[running.target])?, Some(&running));
            Ok(())
        })
        .unwrap();
    uncommitted(
        transition(&case.backend, higher.id, 100, Action::Settle).0,
        ErrorCode::NotFound,
        None,
    );
    case.tail(AuditTailStatus::Valid, 515);
    assert_eq!(case.events().len(), 515);
}

#[test]
fn job_fail_once_is_consumed_only_by_a_real_settlement() {
    const CHILD: &str = "NASONE_TEST_C302_JOB_ONCE";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "job_tests::job_fail_once_is_consumed_only_by_a_real_settlement",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("NASONE_MOCK_FAULT", "job_fail:once")
            .env("NASONE_MOCK_JOB_SECS", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        return;
    }

    let case = Case::new();
    let fault = MockBackend::new(case.root.path().join("state"), "default").unwrap();
    assert!(fault.fault_injection_active());
    let disk = case.disk(1);
    let (result, job) = start(&fault, disk, 100, None);
    assert!(matches!(result, Ok(V3WriteOutcome::Committed(1))));
    let job = job.unwrap();
    assert_eq!(job.duration_secs, 1);
    let before = case.files();
    assert!(matches!(
        fault.write_v3(V3WriteAttempt::DryRun(&mut |view| {
            assert!(view.job(job.id)?.unwrap().observe(101)?.due);
            Ok(())
        })),
        Ok(V3WriteOutcome::Planned(1)),
    ));
    uncommitted(
        transition(&fault, job.id, 100, Action::Settle).0,
        ErrorCode::Precondition,
        Some(reason::JOB_RUNNING),
    );
    assert_eq!(case.files(), before);
    let (result, failed) = transition(&fault, job.id, 101, Action::Settle);
    assert!(matches!(result, Ok(V3WriteOutcome::Committed(2))));
    let failed = failed.unwrap();
    assert_eq!(failed.phase, JobPhase::Failed);
    assert_eq!(failed.progress_pct, Some(99));
    assert_eq!(failed.error.unwrap().reason(), Some("job_fail"));
    let second = activate(&case, disk, 101, 0);
    let reopened = MockBackend::new(case.root.path().join("state"), "default").unwrap();
    let (result, succeeded) = transition(&reopened, second.id, 101, Action::Settle);
    assert!(matches!(result, Ok(V3WriteOutcome::Committed(4))));
    assert_eq!(succeeded.unwrap().phase, JobPhase::Succeeded);
    assert_eq!(case.events()[1].1.event, JobEvent::Failed);
    assert_eq!(case.events()[3].1.event, JobEvent::Succeeded);
}

#[test]
fn job_audit_metadata_must_match_the_staged_transition() {
    let case = Case::new();
    let disk = case.disk(1);
    let initial = case.files();
    let first = case.backend.write_v3(V3WriteAttempt::Commit(&mut |txn| {
        Ok(change(Some(AuditJob {
            id: txn.allocate_uid()?,
            event: JobEvent::Started,
        })))
    }));
    assert!(matches!(first, Err(WriteError::Uncommitted(_))));
    assert_eq!(case.files(), initial);

    let job = activate(&case, disk, 100, 0);
    let before = case.files();
    for audit in [
        None,
        Some(AuditJob {
            id: job.id + 1,
            event: JobEvent::Succeeded,
        }),
        Some(AuditJob {
            id: job.id,
            event: JobEvent::Started,
        }),
    ] {
        let result = case.backend.write_v3(V3WriteAttempt::Commit(&mut |txn| {
            txn.finish_job(job.id, JobPhase::Succeeded, 100, None)?;
            Ok(change(audit))
        }));
        assert!(matches!(result, Err(WriteError::Uncommitted(_))));
        assert_eq!(case.files(), before);
        assert_eq!(case.claim(&[disk]), Some(job.id));
    }
    let wrong_time = case.backend.write_v3(V3WriteAttempt::Commit(&mut |txn| {
        txn.finish_job(job.id, JobPhase::Succeeded, 101, None)?;
        Ok(change(Some(AuditJob {
            id: job.id,
            event: JobEvent::Succeeded,
        })))
    }));
    assert!(matches!(wrong_time, Err(WriteError::Uncommitted(_))));
    assert_eq!(case.files(), before);
    assert!(matches!(
        transition(&case.backend, job.id, 100, Action::Settle).0,
        Ok(V3WriteOutcome::Committed(2))
    ));
    assert_eq!(case.events().len(), 2);
}
