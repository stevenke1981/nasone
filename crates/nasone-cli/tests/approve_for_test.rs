//! L2-06: the test approver (`cargo xtask approve-for-test`, ADR-002 §9).
//! Every refusal precondition, and a successful approval against the
//! in-memory v2 fake (kind `memv2`, which the tests allow instead of `mock`;
//! the shipped example allows only `mock`).

mod support;

#[path = "support/approver.rs"]
mod approver;

use std::path::{Path, PathBuf};

use approver::{Context, Refusal, Request, approve};
use support::Harness;

fn issue(h: &Harness) -> String {
    let o = h.run(&["share", "delete", "media", "--dry-run", "--json"]);
    assert_eq!(o.code, 0, "{}", o.stdout);
    o.json()["plan"]["confirmation"]["token"]
        .as_str()
        .expect("token")
        .to_owned()
}

fn ctx<'a>(root: Option<&'a std::ffi::OsStr>, temp: &'a Path, kind: &'a str) -> Context<'a> {
    Context {
        test_root: root,
        temp_dir: temp,
        allowed_backend: kind,
    }
}

fn req<'a>(h: &'a Harness, token: &'a str) -> Request<'a> {
    Request {
        state_dir: &h.state_dir,
        profile: None,
        token,
    }
}

#[test]
fn approves_a_token_with_the_scripted_terminal() {
    let h = Harness::v2("apv-ok");
    let token = issue(&h);
    let temp = std::env::temp_dir();
    let root = h.state_dir.clone();
    let c = ctx(Some(root.as_os_str()), &temp, "memv2");
    let o = approve(h.v2.as_ref().unwrap(), &c, &req(&h, &token)).expect("approved");
    assert_eq!(o.code, 0, "{} {}", o.stdout, o.stderr);
    assert!(o.transcript.contains("Type the name `media`"), "{o:?}");
    assert!(
        o.transcript.contains(
            "approve (anything else cancels): media
"
        ),
        "{o:?}"
    );
    let kinds: Vec<String> = h
        .mem()
        .audit_lines()
        .iter()
        .map(|l| l["kind"].as_str().unwrap_or("").to_owned())
        .collect();
    assert_eq!(kinds.last().map(String::as_str), Some("approval"));
    // The approved token now redeems without any terminal.
    let r = h.run(&["share", "delete", "media", "--confirm-token", &token]);
    assert_eq!(r.code, 0, "{}", r.stdout);
    assert!(h.mem().state().shares.is_empty());
}

#[test]
fn a_bad_token_is_a_normal_cli_failure_not_a_refusal() {
    let h = Harness::v2("apv-bad");
    let temp = std::env::temp_dir();
    let root = h.state_dir.clone();
    let c = ctx(Some(root.as_os_str()), &temp, "memv2");
    let before = h.mem().files();
    let o = approve(h.v2.as_ref().unwrap(), &c, &req(&h, "nt1.garbage")).expect("ran");
    assert_eq!(o.code, 6, "{}", o.stderr);
    assert_eq!(h.mem().files(), before);
}

/// Runs a refused approval and proves nothing changed and no prompt ran.
fn refused(h: &Harness, c: &Context<'_>, token: &str) -> Refusal {
    let before = (h.mem().files(), h.snapshot());
    let e = approve(h.v2.as_ref().unwrap(), c, &req(h, token)).expect_err("must refuse");
    assert_eq!((h.mem().files(), h.snapshot()), before, "refusal is inert");
    e
}

#[test]
fn refuses_a_backend_that_is_not_the_mock() {
    let h = Harness::v2("apv-kind");
    let token = issue(&h);
    let temp = std::env::temp_dir();
    let root = h.state_dir.clone();
    // The real tool allows only "mock"; the fake reports "memv2".
    let c = ctx(Some(root.as_os_str()), &temp, "mock");
    assert_eq!(
        refused(&h, &c, &token),
        Refusal::NotMockBackend("memv2".into())
    );
    assert!(
        h.mem()
            .state()
            .shares
            .iter()
            .any(|s| s.name.to_string() == "media")
    );
}

#[test]
fn refuses_without_nasone_test_root() {
    let h = Harness::v2("apv-noroot");
    let token = issue(&h);
    let temp = std::env::temp_dir();
    let c = ctx(None, &temp, "memv2");
    assert_eq!(refused(&h, &c, &token), Refusal::TestRootUnset);
    let c = ctx(Some(std::ffi::OsStr::new("")), &temp, "memv2");
    assert_eq!(refused(&h, &c, &token), Refusal::TestRootUnset);
}

#[test]
fn refuses_a_state_dir_that_does_not_exist() {
    let h = Harness::v2("apv-missing");
    let token = issue(&h);
    let temp = std::env::temp_dir();
    let ghost = h.root().join("ghost");
    let c = ctx(Some(ghost.as_os_str()), &temp, "memv2");
    let r = Request {
        state_dir: &ghost,
        profile: None,
        token: &token,
    };
    let e = approve(h.v2.as_ref().unwrap(), &c, &r).expect_err("refuse");
    assert_eq!(e, Refusal::StateDirMissing(ghost.clone()));
    assert!(!ghost.exists(), "the approver creates nothing");
}

#[test]
fn refuses_a_state_dir_outside_the_system_temp_dir() {
    let h = Harness::v2("apv-outside");
    let token = issue(&h);
    // Even with NASONE_TEST_ROOT equal to the state dir, a "system temp dir"
    // that does not contain it means the state dir is outside.
    let elsewhere = std::env::current_dir().expect("cwd");
    let root = h.state_dir.clone();
    let c = ctx(Some(root.as_os_str()), &elsewhere, "memv2");
    assert!(matches!(
        refused(&h, &c, &token),
        Refusal::OutsideTempDir { .. }
    ));
    // The temp dir itself is not "inside" itself.
    let temp = std::env::temp_dir();
    let c = ctx(Some(temp.as_os_str()), &temp, "memv2");
    let r = Request {
        state_dir: &temp,
        profile: None,
        token: &token,
    };
    let e = approve(h.v2.as_ref().unwrap(), &c, &r).expect_err("refuse");
    assert!(matches!(e, Refusal::OutsideTempDir { .. }), "{e}");
}

#[test]
fn refuses_when_the_state_dir_is_not_nasone_test_root() {
    let h = Harness::v2("apv-other");
    let token = issue(&h);
    let temp = std::env::temp_dir();
    // The parent of the state dir, another temp dir, and a sibling.
    let others: Vec<PathBuf> = vec![h.root(), temp.clone(), h.root().join("elsewhere")];
    for other in others {
        let c = ctx(Some(other.as_os_str()), &temp, "memv2");
        let e = refused(&h, &c, &token);
        assert!(matches!(e, Refusal::NotTestRoot { .. }), "{other:?}: {e}");
    }
}

#[test]
fn dotdot_and_case_do_not_defeat_the_equality_check() {
    let h = Harness::v2("apv-dots");
    let token = issue(&h);
    let temp = std::env::temp_dir();
    // `<root>/state/../state` is the same directory as NASONE_TEST_ROOT.
    let dotted = h.state_dir.join("..").join("state");
    let root = h.state_dir.clone();
    let c = ctx(Some(root.as_os_str()), &temp, "memv2");
    let r = Request {
        state_dir: &dotted,
        profile: None,
        token: &token,
    };
    let o = approve(h.v2.as_ref().unwrap(), &c, &r).expect("same dir");
    assert_eq!(o.code, 0, "{}", o.stderr);
    // `<root>/state/..` is the parent: not the test root.
    let parent = h.state_dir.join("..");
    let c = ctx(Some(root.as_os_str()), &temp, "memv2");
    let r = Request {
        state_dir: &parent,
        profile: None,
        token: &token,
    };
    let e = approve(h.v2.as_ref().unwrap(), &c, &r).expect_err("refuse");
    assert!(matches!(e, Refusal::NotTestRoot { .. }), "{e}");
}
