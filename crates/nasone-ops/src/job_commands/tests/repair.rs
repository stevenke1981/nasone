use nasone_core::canon::{Fact, SealedBasis, seal_basis};
use nasone_core::domain::{AclAccess, JobRepair, Name, PoolStatus, Principal, Raid, VolumeFs};
use nasone_core::invoke::{Approval, ApprovalSource};
use nasone_core::token::{self, TokenPayload};

use super::super::pool_repair::{CAPABILITY, RepairPool, RepairPoolInput};
use super::*;

const POOL: Uid = 12;
const FAILED: Uid = DISK_UID + 3;
const REPLACEMENT: Uid = 13;
const MEDIA: Uid = 14;
const ARCHIVE: Uid = 15;
const REPAIR_ID: Uid = 100;
const SIZE: u64 = 8_000_000;

fn fixture() -> TestTxn {
    let mut disks: Vec<_> = (DISK_UID..=FAILED).map(disk).collect();
    for member in &mut disks {
        member.pool = Some(POOL);
    }
    let failed = disks.last_mut().unwrap();
    failed.status = DiskStatus::Failed;
    failed.health = DiskHealth::Failing;
    failed.size_bytes = 6_000_000;
    let mut replacement = disk(REPLACEMENT);
    replacement.pool = None;
    replacement.status = DiskStatus::Unused;
    replacement.size_bytes = 7_000_000;
    let mut external = disk(19);
    external.pool = Some(20);
    disks.extend([replacement, external]);

    TestTxn {
        disks,
        pools: vec![
            Pool {
                uid: POOL,
                name: Name::new("Pool-A").unwrap(),
                raid: Raid::Raid10,
                disks: vec![DISK_UID + 2, FAILED, DISK_UID, DISK_UID + 1],
                status: PoolStatus::Degraded,
                size_bytes: SIZE,
            },
            Pool {
                uid: 20,
                name: Name::new("External").unwrap(),
                raid: Raid::Basic,
                disks: vec![19],
                status: PoolStatus::Healthy,
                size_bytes: 4_000_000,
            },
        ],
        volumes: [
            (ARCHIVE, "Archive", POOL),
            (MEDIA, "Media", POOL),
            (21, "Other", 20),
        ]
        .map(|(uid, name, pool)| Volume {
            uid,
            name: Name::new(name).unwrap(),
            pool,
            fs: VolumeFs::Btrfs,
            size_bytes: 2_000_000,
            used_bytes: 500_000,
        })
        .to_vec(),
        shares_v2: [
            (23, "Photos", "mEdIA"),
            (22, "Backups", "Archive"),
            (24, "Catalog", "Other"),
        ]
        .map(|(uid, name, volume)| ShareV2 {
            uid,
            name: Name::new(name).unwrap(),
            volume: volume.into(),
            description: Some("share description".into()),
        })
        .to_vec(),
        users: vec![User {
            uid: 25,
            name: Name::new("reader").unwrap(),
            description: Some("test account".into()),
            password_set: false,
            password_changed_at: None,
        }],
        acl: vec![AclEntry {
            principal: Principal::User(25),
            access: AclAccess::Ro,
        }],
        next_uid: REPAIR_ID,
        ..TestTxn::default()
    }
}

fn input() -> RepairPoolInput {
    serde_json::from_value(repair_args()).unwrap()
}

fn repair_args() -> Value {
    json!({"name": "pOoL-a", "disk": "disk6"})
}

fn changed_disk(state: &mut TestTxn, uid: Uid) -> &mut Disk {
    state.disks.iter_mut().find(|disk| disk.uid == uid).unwrap()
}

fn profile() -> Profile {
    Profile {
        max_risk: Risk::Destructive,
        ..Profile::builtin_default()
    }
}

fn repair_invoker(backend: &Arc<InvokerBackend>, now: u64, risk: Risk) -> LocalInvoker {
    let mut registry = Registry::new();
    register(&mut registry).unwrap();
    registry.register_write(RepairPool).unwrap();
    LocalInvoker::new(
        Arc::new(registry),
        backend.clone(),
        ResolvedProfile {
            profile: profile(),
            config_error: None,
        },
    )
    .with_clock(Arc::new(FixedClock::from_unix_ms(now * 1000)))
    .with_max_risk(risk)
    .with_os_user("authenticated-user")
}

fn repair_request() -> InvokeRequest {
    InvokeRequest::new(
        CAPABILITY,
        repair_args(),
        Actor::new(ActorKind::Human, "display-name", Via::Cli),
    )
}

fn preview(invoker: &LocalInvoker) -> (Plan, String, TokenPayload) {
    let reply = invoker.invoke(repair_request().with_dry_run(Some(true)));
    assert!(reply.ok, "{reply:?}");
    let plan = reply.plan.unwrap();
    let token = plan.confirmation.unwrap().token;
    let signed = token::verify(&test_key(), &token).unwrap();
    (plan.plan, token, signed)
}

fn redeem(invoker: &LocalInvoker, token: &str) -> Envelope {
    invoker.invoke(
        repair_request()
            .with_confirm_token(token.to_owned())
            .with_approval(Approval::terminal("approver")),
    )
}

fn expect_error(response: Envelope, code: ErrorCode, why: Option<&str>) -> NasError {
    assert!(!response.ok, "{response:?}");
    let error = response.error.unwrap();
    assert_eq!((error.code, error.reason()), (code, why), "{error:?}");
    error
}

fn persisted(state: &TestTxn) -> Value {
    json!({
        "disks": state.disks, "pools": state.pools, "volumes": state.volumes,
        "shares": state.shares_v2, "acl": state.acl, "users": state.users,
        "jobs": state.jobs, "revision": state.revision, "next_uid": state.next_uid,
        "time_floor": state.floor, "nonces": state.consumed_nonces, "approvals": state.approvals,
    })
}

fn sealed(state: &TestTxn) -> SealedBasis {
    let clock = FixedClock::from_unix_ms(START * 1000);
    let profile = profile();
    let basis = RepairPool
        .basis(&context(&clock, &profile), state, &input())
        .unwrap();
    seal_basis(CAPABILITY, &basis, RepairPool::FACT_KEYS).unwrap()
}

fn values<'a>(facts: &'a [Fact], key: &str) -> Vec<&'a str> {
    facts
        .iter()
        .filter(|fact| fact.k == key)
        .map(|fact| fact.v.as_str())
        .collect()
}

#[test]
fn approval_facts_cover_the_basis_and_keep_raid_and_uid_order() {
    let mut state = fixture();
    let last_test = SmartTest {
        kind: SmartTestKind::Long,
        result: SmartTestResult::Passed,
        finished_at: 90,
    };
    changed_disk(&mut state, DISK_UID).last_test = Some(last_test);
    changed_disk(&mut state, REPLACEMENT).last_test = Some(last_test);
    let expected = sealed(&state);
    let backend = test_backend(state.clone());
    let invoker = repair_invoker(&backend, START, Risk::Destructive);
    let (plan, _, signed) = preview(&invoker);
    assert_eq!(plan.data_loss, DataLoss::Certain);
    assert!(!plan.reversible);
    assert_eq!(plan.steps[0].target, ResourceRef::new("pool", "Pool-A"));
    assert_eq!(signed.fp, plan.fingerprint);
    assert_eq!(signed.fp, expected.fingerprint);
    assert_eq!(signed.summary.facts, expected.facts);
    let facts = &signed.summary.facts;
    assert_eq!(
        values(facts, "target.disks.raid_slot"),
        ["0", "1", "2", "3"]
    );
    assert_eq!(
        values(facts, "target.disks.id"),
        ["disk3", "disk4", "disk1", "disk2"]
    );
    assert_eq!(values(facts, "dependents.disks.slot"), ["3", "4", "1", "2"]);
    assert_eq!(values(facts, "dependents.disks.last_test"), ["(none)"; 3]);
    assert_eq!(
        values(facts, "dependents.disks.last_test.result"),
        ["passed"]
    );
    assert_eq!(values(facts, "dependents.failed.slot"), ["1"]);
    assert_eq!(
        values(facts, "dependents.volumes.name"),
        ["Media", "Archive"]
    );
    assert_eq!(
        values(facts, "dependents.shares.name"),
        ["Backups", "Photos"]
    );
    assert_eq!(
        values(facts, "dependents.shares.volume"),
        ["Archive", "Media"]
    );
    assert_eq!(
        values(facts, "dependents.replacement.last_test.finished_at"),
        ["90"]
    );
    assert_eq!(values(facts, "semantics.wiped"), ["disk6"]);
    assert_eq!(values(facts, "semantics.duration_secs"), ["5"]);
    let outcomes = values(facts, "semantics.outcomes");
    assert_eq!(outcomes.len(), 3);
    assert!(outcomes[0].contains("healthy") && outcomes[0].contains("degraded"));
    for outcome in &outcomes[1..] {
        assert!(
            outcome.contains("degraded")
                && outcome.contains("unused")
                && outcome.contains("permanently erased"),
            "{outcome}"
        );
    }
    assert_eq!(values(facts, "semantics.capacity_unchanged"), ["true"]);
    assert_eq!(
        facts.last().unwrap(),
        &Fact::new("semantics.wiped", "disk6")
    );
    assert!(!facts.iter().any(|fact| fact.k.ends_with(".uid")));
    assert_eq!(persisted(&backend.state.lock().unwrap()), persisted(&state));
    assert!(backend.audit.lock().unwrap().is_empty());

    state.disks.reverse();
    state.volumes.reverse();
    state.shares_v2.reverse();
    assert_eq!(sealed(&state), expected);

    state.volumes.retain(|volume| volume.pool != POOL);
    state.shares_v2.retain(|share| share.volume == "Other");
    changed_disk(&mut state, REPLACEMENT).last_test = None;
    let empty = sealed(&state).facts;
    assert_eq!(values(&empty, "dependents.volumes"), ["(none)"]);
    assert_eq!(values(&empty, "dependents.shares"), ["(none)"]);
    assert_eq!(
        values(&empty, "dependents.replacement.last_test"),
        ["(none)"]
    );
}

#[test]
fn redemption_compares_the_displayed_repair_dependencies() {
    type Mutation = fn(&mut TestTxn);
    let edits: &[(&str, Mutation)] = &[
        ("raid", |state| state.pools[0].raid = Raid::Raid6),
        ("raid position", |state| state.pools[0].disks.swap(0, 1)),
        ("fixed capacity", |state| state.pools[0].size_bytes -= 1),
        ("official pool spelling", |state| {
            state.pools[0].name = Name::new("POOL-A").unwrap()
        }),
        ("member id", |state| {
            changed_disk(state, DISK_UID).id = "disk99".into()
        }),
        ("recreated member", |state| {
            changed_disk(state, DISK_UID).uid = 29;
            state.pools[0].disks[2] = 29;
        }),
        ("member physical bay", |state| {
            changed_disk(state, DISK_UID).slot = 99
        }),
        ("member model", |state| {
            changed_disk(state, DISK_UID).model = "Different".into()
        }),
        ("member serial", |state| {
            changed_disk(state, DISK_UID).serial = "Different".into()
        }),
        ("member bytes", |state| {
            changed_disk(state, FAILED).size_bytes += 1
        }),
        ("member health", |state| {
            changed_disk(state, DISK_UID).health = DiskHealth::Failing
        }),
        ("member status", |state| {
            changed_disk(state, DISK_UID + 1).status = DiskStatus::Failed
        }),
        ("member last test", |state| {
            changed_disk(state, DISK_UID).last_test = Some(SmartTest {
                kind: SmartTestKind::Short,
                result: SmartTestResult::Passed,
                finished_at: START,
            });
        }),
        ("replacement serial", |state| {
            changed_disk(state, REPLACEMENT).serial = "Different".into()
        }),
        ("replacement model", |state| {
            changed_disk(state, REPLACEMENT).model = "Different".into()
        }),
        ("replacement physical bay", |state| {
            changed_disk(state, REPLACEMENT).slot = 99
        }),
        ("replacement health", |state| {
            changed_disk(state, REPLACEMENT).health = DiskHealth::Healthy
        }),
        ("recreated replacement", |state| {
            changed_disk(state, REPLACEMENT).uid = 29
        }),
        ("replacement bytes", |state| {
            changed_disk(state, REPLACEMENT).size_bytes += 1
        }),
        ("replacement test", |state| {
            changed_disk(state, REPLACEMENT).last_test = Some(SmartTest {
                kind: SmartTestKind::Long,
                result: SmartTestResult::Aborted,
                finished_at: START,
            });
        }),
        ("new share", |state| {
            state.shares_v2.push(ShareV2 {
                uid: 26,
                name: Name::new("New").unwrap(),
                volume: "Media".into(),
                description: None,
            });
        }),
        ("deleted share", |state| {
            state.shares_v2.retain(|share| share.uid != 23)
        }),
        ("moved share", |state| {
            state.shares_v2[0].volume = "Archive".into()
        }),
        ("renamed share", |state| {
            state.shares_v2[0].name = Name::new("Pictures").unwrap();
        }),
        ("recreated share", |state| state.shares_v2[0].uid = 26),
        ("official volume spelling", |state| {
            state.volumes[0].name = Name::new("ARCHIVE").unwrap();
        }),
        ("recreated volume", |state| state.volumes[0].uid = 27),
        ("recreated pool and volumes", |state| {
            state.pools[0].uid = 28;
            for disk in &mut state.disks {
                if disk.pool == Some(POOL) {
                    disk.pool = Some(28);
                }
            }
            for volume in &mut state.volumes {
                if volume.pool == POOL {
                    volume.pool = 28;
                    volume.uid += 40;
                }
            }
        }),
        ("duration", |state| state.duration += 1),
    ];
    for &(label, edit) in edits {
        let backend = test_backend(fixture());
        let invoker = repair_invoker(&backend, START, Risk::Destructive);
        let (_, token, _) = preview(&invoker);
        edit(&mut backend.state.lock().unwrap());
        let before = persisted(&backend.state.lock().unwrap());
        let reply = redeem(&invoker, &token);
        assert_eq!(
            reply
                .error
                .as_ref()
                .map(|error| (error.code, error.reason())),
            Some((ErrorCode::PlanStale, Some(reason::STATE_CHANGED))),
            "{label}: {reply:?}"
        );
        assert_eq!(persisted(&backend.state.lock().unwrap()), before, "{label}");
    }
}

#[test]
fn redemption_remains_valid_after_changes_outside_the_displayed_dependencies() {
    let backend = test_backend(fixture());
    let (_, token, signed) = preview(&repair_invoker(&backend, START, Risk::Destructive));
    let at = START + 1;
    {
        let mut state = backend.state.lock().unwrap();
        state.revision += 1;
        state.floor = at;
        state.users[0].description = None;
        state.shares_v2[0].description = None;
        state.shares_v2[0].volume = "Media".into();
        state.acl[0].access = AclAccess::Deny;
        changed_disk(&mut state, DISK_UID).smart.power_on_hours += 1;
        state.pools[1].name = Name::new("External-Renamed").unwrap();
        state.volumes[2].fs = VolumeFs::Ext4;
        state.shares_v2.push(ShareV2 {
            uid: 26,
            name: Name::new("Unrelated").unwrap(),
            volume: "OTHER".into(),
            description: None,
        });
        let mut unrelated = started(&mut TestTxn::default());
        unrelated.id = 40;
        unrelated.target = 19;
        unrelated.claims = vec![19];
        unrelated.input = json!({"disk": "disk12", "kind": "long"});
        state.jobs.push(unrelated);
        assert_eq!(sealed(&state).fingerprint, signed.fp);
    }
    let job = returned_job(redeem(
        &repair_invoker(&backend, at, Risk::Destructive),
        &token,
    ));
    assert_eq!(job.id, REPAIR_ID);
    assert_eq!(job.started_at, at);
    assert_eq!(job.started_rev, REVISION + 2);
}

#[test]
fn busy_candidate_leaves_token_redeemable_if_the_smart_result_is_unchanged() {
    for same_smart_result in [false, true] {
        let mut state = fixture();
        state.duration = 0;
        if same_smart_result {
            changed_disk(&mut state, REPLACEMENT).last_test = Some(SmartTest {
                kind: SmartTestKind::Short,
                result: SmartTestResult::Passed,
                finished_at: START,
            });
        }
        let backend = test_backend(state);
        let invoker = repair_invoker(&backend, START, Risk::Destructive);
        let (_, token, signed) = preview(&invoker);
        let blocker = returned_job(invoker.invoke(InvokeRequest::new(
            "storage.smart.test",
            json!({"disk":"disk6","kind":"short"}),
            Actor::new(ActorKind::Human, "display-name", Via::Cli),
        )));

        let before = persisted(&backend.state.lock().unwrap());
        let error = expect_error(
            redeem(&invoker, &token),
            ErrorCode::Conflict,
            Some(reason::RESOURCE_BUSY),
        );
        assert_eq!(error.details["job_id"], blocker.id);
        assert_eq!(persisted(&backend.state.lock().unwrap()), before);
        assert_eq!(backend.audit.lock().unwrap().len(), 1);

        let settled = returned_job(invoke_job(&invoker, "job.settle", blocker.id, false));
        assert_eq!(settled.phase, JobPhase::Succeeded);
        let result = redeem(&invoker, &token);
        if same_smart_result {
            assert_eq!(returned_job(result).phase, JobPhase::Running);
            let state = backend.state.lock().unwrap();
            assert_eq!(state.consumed_nonces[0].nonce, signed.nonce);
        } else {
            expect_error(result, ErrorCode::PlanStale, Some(reason::STATE_CHANGED));
            assert!(backend.state.lock().unwrap().consumed_nonces.is_empty());
        }
    }
}

#[test]
fn preview_refuses_to_issue_a_token_that_would_drop_facts() {
    let mut state = fixture();
    state.shares_v2.extend((30..90).map(|uid| ShareV2 {
        uid,
        name: Name::new(format!("media-share-{uid}")).unwrap(),
        volume: "Media".into(),
        description: None,
    }));
    let backend = test_backend(state.clone());
    let invoker = repair_invoker(&backend, START, Risk::Destructive);
    let reply = invoker.invoke(repair_request().with_dry_run(Some(true)));
    assert!(reply.plan.is_none());
    expect_error(reply, ErrorCode::Unsupported, Some(reason::PLAN_TOO_LARGE));
    assert_eq!(persisted(&backend.state.lock().unwrap()), persisted(&state));
    assert!(backend.audit.lock().unwrap().is_empty());
}

#[test]
fn plan_and_apply_share_preconditions_and_busy_priority() {
    let clock = FixedClock::from_unix_ms(START * 1000);
    let profile = profile();
    let cx = context(&clock, &profile);
    let check = |state: &mut TestTxn, input_json: Value, code: ErrorCode, why: Option<&str>| {
        let input: RepairPoolInput = serde_json::from_value(input_json).unwrap();
        let before = persisted(state);
        let planned = RepairPool.plan(&cx, state, &input).unwrap_err();
        let applied = RepairPool.apply(&cx, state, input).unwrap_err();
        assert_eq!(applied, planned);
        assert_eq!((applied.code, applied.reason()), (code, why), "{applied:?}");
        assert_eq!(persisted(state), before);
        applied
    };

    let mut state = fixture();
    state.pools[0].status = PoolStatus::Healthy;
    changed_disk(&mut state, FAILED).status = DiskStatus::InPool;
    // A member's SMART health is still failing on a healthy pool.
    check(
        &mut state,
        repair_args(),
        ErrorCode::Precondition,
        Some(reason::POOL_NOT_DEGRADED),
    );
    for uid in [
        POOL,
        DISK_UID,
        DISK_UID + 1,
        DISK_UID + 2,
        FAILED,
        REPLACEMENT,
        MEDIA,
        ARCHIVE,
    ] {
        let mut holder = started(&mut TestTxn::default());
        holder.id = 40;
        holder.target = uid;
        holder.claims = vec![uid];
        state.jobs = vec![holder];

        let error = check(
            &mut state,
            repair_args(),
            ErrorCode::Conflict,
            Some(reason::RESOURCE_BUSY),
        );
        assert_eq!(error.details["job_id"], 40);
        check(
            &mut state,
            json!({"name": "missing", "disk": "disk6"}),
            ErrorCode::NotFound,
            None,
        );
        check(
            &mut state,
            json!({"name": "Pool-A", "disk": "missing"}),
            ErrorCode::NotFound,
            None,
        );
    }
    let mut lower = state.jobs[0].clone();
    lower.id = 39;
    lower.target = REPLACEMENT;
    lower.claims = vec![REPLACEMENT];
    state.jobs.push(lower);
    let error = check(
        &mut state,
        repair_args(),
        ErrorCode::Conflict,
        Some(reason::RESOURCE_BUSY),
    );
    assert_eq!(error.details["job_id"], 39);

    let mut state = fixture();
    check(
        &mut state,
        json!({"name": "Pool-A", "disk": "disk1"}),
        ErrorCode::Precondition,
        Some(reason::DISK_NOT_UNUSED),
    );
    changed_disk(&mut state, REPLACEMENT).health = DiskHealth::Failing;
    check(
        &mut state,
        repair_args(),
        ErrorCode::Precondition,
        Some(reason::DISK_UNHEALTHY),
    );
    let replacement = changed_disk(&mut state, REPLACEMENT);
    replacement.health = DiskHealth::Warning;
    replacement.size_bytes = 3_999_999;
    let error = check(
        &mut state,
        repair_args(),
        ErrorCode::Precondition,
        Some(reason::DISK_TOO_SMALL),
    );
    assert_eq!(error.details["min_size_bytes"], 4_000_000);
    let replacement = changed_disk(&mut state, REPLACEMENT);
    replacement.size_bytes += 1;
    let plan = RepairPool.plan(&cx, &state, &input()).unwrap();
    assert_eq!(plan.data_loss, DataLoss::Certain);
    assert!(plan.fingerprint.is_empty());
    assert_eq!(
        RepairPool
            .apply(&cx, &mut state, input())
            .unwrap()
            .job
            .repair
            .unwrap()
            .replacement_size_bytes,
        4_000_000
    );
}

#[test]
fn ledger_approval_and_start_effects_commit_together() {
    let state = fixture();
    let backend = test_backend(state.clone());
    let invoker = repair_invoker(&backend, START, Risk::Destructive);
    let (_, token, signed) = preview(&invoker);
    let request = repair_request().with_confirm_token(token.clone());
    {
        let mut current = backend.state.lock().unwrap();
        current.approvals.push(ApprovalRecord {
            nonce: signed.nonce.clone(),
            token_digest: token::token_digest(&token),
            kg: signed.kg,
            approved_at: START,
            approved_by: "ledger-reviewer".into(),
            exp: signed.exp,
        });
        current.reject_pool_update = true;
    }
    let before = persisted(&backend.state.lock().unwrap());
    expect_error(invoker.invoke(request.clone()), ErrorCode::Internal, None);
    assert_eq!(persisted(&backend.state.lock().unwrap()), before);
    assert!(backend.audit.lock().unwrap().is_empty());
    backend.state.lock().unwrap().reject_pool_update = false;

    let reply = invoker.invoke(request.clone());
    let request_id = reply.request_id.clone();
    let job = returned_job(reply);
    assert_eq!(job.phase, JobPhase::Running);
    assert_eq!(job.started_at, START);
    assert_eq!(job.started_rev, REVISION + 1);
    assert_eq!(job.start_request_id, request_id);
    assert_eq!(job.started_by.os_user, "authenticated-user");
    assert_eq!(job.started_by.via, Via::Cli);
    assert_eq!(job.duration_secs, state.duration);
    assert_eq!(job.input, repair_args());
    let approval = job.approval.as_ref().unwrap();
    assert_eq!(
        (approval.source, approval.by.as_str()),
        (ApprovalSource::Ledger, "ledger-reviewer")
    );
    assert_eq!(
        job.claims,
        [
            DISK_UID,
            DISK_UID + 1,
            DISK_UID + 2,
            FAILED,
            POOL,
            REPLACEMENT,
            MEDIA,
            ARCHIVE
        ]
    );
    assert_eq!(
        job.repair,
        Some(JobRepair {
            pool: POOL,
            slot: 1,
            failed_disk: FAILED,
            replacement: REPLACEMENT,
            pool_size_bytes: SIZE,
            replacement_size_bytes: 7_000_000,
        })
    );

    let current = backend.state.lock().unwrap();
    assert_eq!(current.pools[0].status, PoolStatus::Repairing);
    assert_eq!(current.pools[0].size_bytes, SIZE);
    assert_eq!(
        current.pools[0].disks,
        [DISK_UID + 2, REPLACEMENT, DISK_UID, DISK_UID + 1]
    );
    let failed = current.disk_by_uid(FAILED).unwrap().unwrap();
    assert_eq!((failed.status, failed.pool), (DiskStatus::Failed, None));
    let replacement = current.disk_by_uid(REPLACEMENT).unwrap().unwrap();
    assert_eq!(
        (replacement.status, replacement.pool),
        (DiskStatus::Rebuilding, Some(POOL))
    );
    assert_eq!(current.volumes, state.volumes);
    assert_eq!(current.shares_v2, state.shares_v2);
    assert_eq!(current.acl, state.acl);
    assert_eq!(current.consumed_nonces[0].nonce, signed.nonce);
    assert!(current.approvals.is_empty());
    assert_eq!(current.jobs, [job]);
    let after_start = persisted(&current);
    drop(current);
    assert_eq!(
        backend.audit.lock().unwrap()[0]["job"],
        json!({"id": REPAIR_ID, "event": "started"})
    );
    assert_eq!(
        backend.audit.lock().unwrap()[0]["approval"],
        json!({"source": "ledger", "by": "ledger-reviewer"})
    );

    expect_error(
        invoker.invoke(request),
        ErrorCode::PlanInvalid,
        Some(reason::REPLAYED),
    );
    assert_eq!(persisted(&backend.state.lock().unwrap()), after_start);
    assert_eq!(backend.audit.lock().unwrap().len(), 2);
}

#[test]
fn success_keeps_the_replacement_in_the_lowest_failed_raid_slot() {
    let mut state = fixture();
    // Both mirrors have a failed member. The second fault has an earlier
    // physical bay than the member in RAID slot 1.
    changed_disk(&mut state, DISK_UID + 1).status = DiskStatus::Failed;
    let backend = test_backend(state.clone());
    let invoker = repair_invoker(&backend, START, Risk::Destructive);
    let (_, token, _) = preview(&invoker);
    let job = returned_job(redeem(&invoker, &token));
    assert_eq!(job.repair.unwrap().slot, 1);
    assert_eq!(job.repair.unwrap().failed_disk, FAILED);

    let writer = repair_invoker(&backend, START + state.duration, Risk::Write);
    let preview = invoke_job(&writer, "job.settle", job.id, true);
    assert!(preview.ok, "{preview:?}");
    let first_step = &preview.plan.unwrap().plan.steps[0];
    assert!(first_step.description.contains("On success"));
    assert!(first_step.description.contains("On failure"));
    assert_eq!(backend.state.lock().unwrap().settlement_calls, 0);
    let settled = returned_job(invoke_job(&writer, "job.settle", job.id, false));
    assert_eq!(settled.phase, JobPhase::Succeeded);
    assert_eq!(settled.repair, job.repair);

    let current = backend.state.lock().unwrap();
    assert_eq!(current.pools[0].status, PoolStatus::Degraded);
    assert_eq!(
        current.pools[0].disks,
        [DISK_UID + 2, REPLACEMENT, DISK_UID, DISK_UID + 1]
    );
    assert_eq!(current.pools[0].size_bytes, SIZE);
    assert_eq!(
        current.disk_by_uid(REPLACEMENT).unwrap().unwrap().status,
        DiskStatus::InPool
    );
    assert!(current.claiming_job(&job.claims).unwrap().is_none());
    assert_eq!(current.settlement_calls, 1);
}

#[test]
fn failed_and_cancelled_repairs_restore_membership_and_allow_a_new_repair() {
    for phase in [JobPhase::Failed, JobPhase::Cancelled] {
        let original = fixture();
        let backend = test_backend(original.clone());
        let initiator = repair_invoker(&backend, START, Risk::Destructive);
        let (_, token, _) = preview(&initiator);
        let job = returned_job(redeem(&initiator, &token));
        let (action, event, finished_at) = if phase == JobPhase::Failed {
            backend.state.lock().unwrap().outcome = Some(JobSettlement::Failed(
                NasError::internal("Simulated repair failed."),
            ));
            ("job.settle", "failed", START + original.duration)
        } else {
            let writer = repair_invoker(&backend, START + 1, Risk::Write);
            let before = persisted(&backend.state.lock().unwrap());
            expect_error(
                invoke_job(&writer, "job.cancel", job.id, false),
                ErrorCode::PermissionDenied,
                Some(reason::JOB_ORIGIN_NOT_PERMITTED),
            );
            assert_eq!(persisted(&backend.state.lock().unwrap()), before);
            assert_eq!(backend.audit.lock().unwrap().len(), 1);
            ("job.cancel", "cancelled", START + 1)
        };
        let finisher = repair_invoker(&backend, finished_at, Risk::Destructive);
        let finished = returned_job(invoke_job(&finisher, action, job.id, false));
        assert_eq!(finished.phase, phase);
        assert_eq!(finished.error.is_some(), phase == JobPhase::Failed);
        assert_eq!(finished.repair, job.repair);
        assert_eq!(finished.finished_at, Some(finished_at));
        assert_eq!(finished.finished_rev, Some(REVISION + 2));
        let after = {
            let current = backend.state.lock().unwrap();
            assert_eq!(current.pools, original.pools);
            assert_eq!(current.disks, original.disks);
            assert_eq!(current.volumes, original.volumes);
            assert_eq!(current.shares_v2, original.shares_v2);
            assert_eq!(current.acl, original.acl);
            assert!(current.claiming_job(&job.claims).unwrap().is_none());
            assert_eq!(
                current.settlement_calls,
                usize::from(phase == JobPhase::Failed)
            );
            persisted(&current)
        };
        assert_eq!(
            backend.audit.lock().unwrap()[1]["job"],
            json!({"id": job.id, "event": event})
        );
        let repeated = returned_job(invoke_job(&finisher, action, job.id, false));
        assert_eq!(repeated, finished);
        assert_eq!(persisted(&backend.state.lock().unwrap()), after);
        assert_eq!(backend.audit.lock().unwrap().len(), 2);

        backend.state.lock().unwrap().outcome = Some(JobSettlement::Succeeded);
        let (_, token, _) = preview(&finisher);
        let retry = returned_job(redeem(&finisher, &token));
        assert_ne!(retry.id, job.id);
        assert_eq!(retry.repair, job.repair);
        let writer = repair_invoker(&backend, finished_at + original.duration, Risk::Write);
        let settled = returned_job(invoke_job(&writer, "job.settle", retry.id, false));
        let current = backend.state.lock().unwrap();
        assert_eq!(settled.phase, JobPhase::Succeeded);
        assert_eq!(current.pools[0].status, PoolStatus::Healthy);
        assert_eq!(current.pools[0].size_bytes, SIZE);
        assert_eq!(current.volumes, original.volumes);
        assert_eq!(current.shares_v2, original.shares_v2);
        assert_eq!(current.acl, original.acl);
        assert_eq!(current.jobs[0], finished);
    }
}
