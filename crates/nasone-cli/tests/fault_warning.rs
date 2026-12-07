//! ADR-002 §9: after the backend was opened and reports fault injection
//! (`Backend::fault_injection_active`, faked here), every envelope carries
//! `W_FAULT_INJECTION_ACTIVE`; parse errors, which occur before any backend
//! exists, do not.

mod support;

use support::Harness;

fn codes(env: &serde_json::Value) -> Vec<String> {
    env["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .map(|w| w["code"].as_str().unwrap_or("").to_owned())
        .collect()
}

#[test]
fn success_and_failure_envelopes_carry_the_warning_once() {
    let mut h = Harness::v2("fw-on");
    h.fault_injection = true;
    let ok = h.run(&["share", "list", "--json"]);
    assert_eq!(ok.code, 0, "{}", ok.stdout);
    let n = codes(&ok.json())
        .iter()
        .filter(|c| *c == "W_FAULT_INJECTION_ACTIVE")
        .count();
    assert_eq!(n, 1, "{}", ok.stdout);
    let bad = h.run(&["share", "delete", "nope", "--json"]);
    assert_ne!(bad.code, 0);
    assert!(codes(&bad.json()).contains(&"W_FAULT_INJECTION_ACTIVE".to_owned()));
}

#[test]
fn parse_errors_before_the_backend_exists_do_not_carry_it() {
    let mut h = Harness::v2("fw-usage");
    h.fault_injection = true;
    let o = h.run(&["no-such-command", "--json"]);
    assert_ne!(o.code, 0);
    assert!(!codes(&o.json()).contains(&"W_FAULT_INJECTION_ACTIVE".to_owned()));
}

#[test]
fn inactive_backends_add_nothing() {
    let h = Harness::v2("fw-off");
    let ok = h.run(&["share", "list", "--json"]);
    assert!(!codes(&ok.json()).contains(&"W_FAULT_INJECTION_ACTIVE".to_owned()));
}
