//! Profiles loaded from a real `<state_dir>/config.toml` on disk through
//! `load_profiles_config` + `resolve_profile` (ADR-001 §5.1).

use std::fs;
use std::path::{Path, PathBuf};

use nasone_core::error::ErrorCode;
use nasone_core::policy::{
    PolicyRequest, Profile, config_path, evaluate, load_profiles_config, resolve_profile,
};
use nasone_core::registry::Risk;

/// Temp state dir removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!(
            "nasone-profiles-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write_config(&self, text: &str) {
        fs::write(config_path(self.path()), text).expect("write config.toml");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SUPPORTED: &[&str] = &["system.info", "share.list", "share.create"];

fn allowed(profile: &Profile, degraded: bool, id: &str, risk: Risk) -> Result<(), ErrorCode> {
    evaluate(&PolicyRequest {
        capability: id,
        risk,
        profile,
        config_degraded: degraded,
        backend_supported: SUPPORTED,
        process_max_risk: Risk::Write,
    })
    .into_result()
    .map_err(|e| e.code)
}

#[test]
fn missing_config_uses_builtin_default() {
    let dir = TempDir::new("missing");
    let r = resolve_profile("default", load_profiles_config(dir.path())).expect("default");
    assert_eq!(r.profile, Profile::builtin_default());
    assert!(r.config_error.is_none());
    // nothing was created
    assert!(!config_path(dir.path()).exists());
    assert_eq!(fs::read_dir(dir.path()).map(|d| d.count()).ok(), Some(0));
}

#[test]
fn valid_config_loads_profiles() {
    let dir = TempDir::new("valid");
    dir.write_config(concat!(
        "[profiles.default]\n",
        "max_risk = \"read\"\n",
        "\n",
        "[profiles.ops]\n",
        "max_risk = \"write\"\n",
    ));
    let r = resolve_profile("default", load_profiles_config(dir.path())).expect("default");
    assert!(r.config_error.is_none());
    assert_eq!(r.profile.max_risk, Risk::Read);
    assert_eq!(
        allowed(&r.profile, false, "share.create", Risk::Write),
        Err(ErrorCode::PermissionDenied)
    );
    let r = resolve_profile("OPS", load_profiles_config(dir.path())).expect("ops");
    assert_eq!(r.profile.name, "ops");
    assert_eq!(
        allowed(&r.profile, false, "share.create", Risk::Write),
        Ok(())
    );
    let e = resolve_profile("nobody", load_profiles_config(dir.path())).expect_err("undefined");
    assert_eq!(e.code, ErrorCode::Config);
}

#[test]
fn allow_deny_profile_from_config() {
    let dir = TempDir::new("allowdeny");
    dir.write_config(concat!(
        "[profiles.shares]\n",
        "allow = [\"share.*\", \"system.info\"]\n",
        "deny = [\"share.create\"]\n",
    ));
    let r = resolve_profile("shares", load_profiles_config(dir.path())).expect("shares");
    assert!(r.config_error.is_none());
    let p = &r.profile;
    assert_eq!(p.max_risk, Risk::Write);
    assert_eq!(allowed(p, false, "share.list", Risk::Read), Ok(()));
    assert_eq!(allowed(p, false, "system.info", Risk::Read), Ok(()));
    // deny wins over the matching allow glob
    assert_eq!(
        allowed(p, false, "share.create", Risk::Write),
        Err(ErrorCode::PermissionDenied)
    );
    // not matched by any allow glob
    assert_eq!(
        allowed(p, false, "doctor.run", Risk::Read),
        Err(ErrorCode::PermissionDenied)
    );
}

#[test]
fn corrupt_config_falls_back_to_read_only() {
    for (tag, text) in [
        ("syntax", "[profiles.default\nmax_risk = \"write\"\n"),
        ("badrisk", "[profiles.default]\nmax_risk = \"root\"\n"),
        ("unknownkey", "[profiles.default]\nmax_rsk = \"write\"\n"),
        ("badname", "[profiles.CON]\n"),
        ("badglob", "[profiles.default]\nallow = [\"Share/*\"]\n"),
    ] {
        let dir = TempDir::new(tag);
        dir.write_config(text);
        let before = fs::read(config_path(dir.path())).expect("read");
        let r = resolve_profile("default", load_profiles_config(dir.path())).expect("fallback");
        let err = r.config_error.clone().expect("config error");
        assert_eq!(err.code, ErrorCode::Config, "{tag}");
        assert_eq!(r.profile.max_risk, Risk::Read, "{tag}");
        assert_eq!(r.profile.name, "default", "{tag}");
        // reads are allowed, writes get E_CONFIG
        assert_eq!(
            allowed(&r.profile, true, "share.list", Risk::Read),
            Ok(()),
            "{tag}"
        );
        assert_eq!(
            allowed(&r.profile, true, "share.create", Risk::Write),
            Err(ErrorCode::Config),
            "{tag}"
        );
        // the config file is left byte-for-byte unchanged
        assert_eq!(
            fs::read(config_path(dir.path())).ok(),
            Some(before),
            "{tag}"
        );
    }
}

#[test]
fn syntax_error_reports_location() {
    let dir = TempDir::new("location");
    dir.write_config("[profiles.default]\nmax_risk = \"write\"\nallow = [\n");
    let e = load_profiles_config(dir.path()).expect_err("syntax error");
    assert_eq!(e.code, ErrorCode::Config);
    assert!(e.details["line"].as_u64().is_some(), "{e:?}");
    assert!(e.details["column"].as_u64().is_some(), "{e:?}");
}
