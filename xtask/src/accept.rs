//! `cargo xtask accept` (ADR-002 §9, ADR-003 L3-05): build `nas` and
//! `nas-mcp` with `--locked`, then hand their paths to the cross-process
//! acceptance tests in `NASONE_ACC_NAS` / `NASONE_ACC_NAS_MCP`, run them and
//! report. A missing path is a failure: the tests never build a binary
//! themselves.
//!
//! The old writers come from git: the batch-1 `nas` ([`BATCH1_COMMIT`],
//! H17 and J12's v1 profiles) and the batch-2 `nas` plus its test approver
//! ([`BATCH2_COMMIT`], J12/J13's v2 profiles) are built from `git archive`
//! into one per-run directory under the system temp dir (one shared target
//! dir) and removed afterwards.
//!
//! Environment: every test run starts without the mock's simulation
//! controls (`NASONE_MOCK_JOB_SECS`, `NASONE_MOCK_FAULT`) and without the
//! profile selectors of the caller's shell; a test passes a control to the
//! one child that needs it.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

pub const USAGE: &str =
    "usage: cargo xtask accept [--release] [-- <test-binary args, e.g. a name filter>]";

/// Parsed command line.
#[derive(Debug, PartialEq, Eq)]
pub struct Options {
    pub release: bool,
    pub filter: Vec<String>,
}

pub fn parse(args: &[String]) -> Result<Options, String> {
    let mut release = false;
    let mut filter = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--release" => release = true,
            "--" => {
                filter.extend(it.by_ref().cloned());
            }
            other => return Err(format!("unknown argument `{other}`")),
        }
    }
    Ok(Options { release, filter })
}

/// The `"executable":"<path>"` of one `cargo build --message-format=json`
/// line, with JSON escapes of `\\` and `\"` undone.
fn executable_of(line: &str) -> Option<PathBuf> {
    if !line.contains("\"compiler-artifact\"") {
        return None;
    }
    let key = "\"executable\":\"";
    let start = line.find(key)? + key.len();
    let mut out = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(PathBuf::from(out)),
            '\\' => match chars.next()? {
                'u' => return None,
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

/// Picks the `nas` and `nas-mcp` paths out of cargo's JSON build output.
pub fn find_binaries(json_lines: &str) -> (Option<PathBuf>, Option<PathBuf>) {
    let (mut nas, mut mcp) = (None, None);
    for p in json_lines.lines().filter_map(executable_of) {
        match p.file_stem().and_then(|s| s.to_str()) {
            Some("nas") => nas = Some(p),
            Some("nas-mcp") => mcp = Some(p),
            _ => {}
        }
    }
    (nas, mcp)
}

fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
}

fn build(root: &Path, release: bool) -> Result<(PathBuf, PathBuf), String> {
    let mut cmd = cargo();
    cmd.current_dir(root)
        .args(["build", "--locked", "-p", "nasone-cli", "-p", "nasone-mcp"])
        .args(["--bins", "--example", "approve_for_test"])
        .args(["--message-format=json-render-diagnostics"]);
    if release {
        cmd.arg("--release");
    }
    let out = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("cannot run cargo build: {e}"))?;
    if !out.status.success() {
        return Err(format!("cargo build --locked failed ({})", out.status));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    match find_binaries(&text) {
        (Some(nas), Some(mcp)) if nas.is_file() && mcp.is_file() => Ok((nas, mcp)),
        (nas, mcp) => Err(format!(
            "the build did not report both binaries (nas: {nas:?}, nas-mcp: {mcp:?})"
        )),
    }
}

/// One test run: `(label, package, test targets)`.
const SUITES: &[(&str, &str, &[&str])] = &[
    ("CLI acceptance (G1-G11)", "nasone-cli", &["acceptance"]),
    (
        "M2-1 gates H1-H15, H17, H18, H20, H24",
        "nasone-cli",
        &["h_tokens", "h_state", "h_audit", "h_compat", "h_terminal"],
    ),
    (
        "M2-2 gates H6 rerun, H16, H19, H21 (real nas-mcp), H22 (n/a: no resources), H23, H24 (M2-2 capabilities)",
        "nasone-cli",
        &["h_access", "h_secret", "h_elicit", "h_surface", "h_skills"],
    ),
    (
        "MCP stdio (G5, G9) and harness self-tests",
        "nasone-mcp",
        &["stdio_g5", "harness_g5"],
    ),
    (
        "M3-1 gates J1, J5, J8a, J11a, J12 (v2 from the mock), J13/J14 doctor (no repair), Job env controls",
        "nasone-cli",
        &["m31", "l302_e2e"],
    ),
    (
        "M3-1 gates J3a, J4, J7a, J12 tokens/key/broken (old writers), J18 (X3-01a)",
        "nasone-cli",
        &["x301a"],
    ),
    (
        "M3-1/M3-2 MCP: J11a/J11b staged tools/list (M3-1 20/27/29/33, M3-2 20/28/34/38), J15 Job start responsiveness (real nas-mcp)",
        "nasone-mcp",
        &["l303_tools", "l303_real", "l303_jobs"],
    ),
    (
        "M3-2 gates J2, J3b, J6, J7b, J8b, J9, J10 (ConPTY, nas approve, elicitation), J11b, J14, J15 (repair), J18 (X3-01b)",
        "nasone-cli",
        &["x301b", "l302_pty"],
    ),
];

/// The first-batch commit whose `nas` is H17's and J12's v1 writer.
pub const BATCH1_COMMIT: &str = "c653f3e";

/// The second-batch commit whose `nas` and `approve_for_test` write J12's
/// and J13's v2 profiles.
pub const BATCH2_COMMIT: &str = "2ccfc3f";

/// Variables a test run never inherits (see the module docs).
pub const CLEARED_ENV: &[&str] = &[
    "NASONE_MOCK_JOB_SECS",
    "NASONE_MOCK_FAULT",
    "NASONE_STATE_DIR",
    "NASONE_PROFILE",
    "NASONE_YES",
];

/// A per-run scratch directory, created exclusively and removed on drop
/// (success, failure, early return or panic). Only the path this run created
/// is ever deleted.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create() -> Result<ScratchDir, String> {
        let base = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for attempt in 0..32u32 {
            let dir = base.join(format!(
                "nasone-accept-old-{}-{nanos:x}-{attempt}",
                std::process::id()
            ));
            // `create_dir` fails when the path exists, so we never adopt (or
            // later delete) a directory that belongs to someone else.
            match std::fs::create_dir(&dir) {
                Ok(()) => return Ok(ScratchDir(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
            }
        }
        Err("cannot create a unique accept scratch directory".into())
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The executables of one old commit, copied out of the shared target dir.
#[derive(Debug, PartialEq, Eq)]
pub struct OldBuild {
    pub nas: PathBuf,
    pub approver: Option<PathBuf>,
}

/// Builds `nas` (and with `approver`, the `approve_for_test` example) of
/// `commit` from `git archive` in `scratch`: sources in `src-<label>`, the
/// target dir `target` shared by every old build, the executables copied to
/// `bin-<label>` (the next build overwrites `target`).
fn build_old(
    root: &Path,
    scratch: &Path,
    commit: &str,
    label: &str,
    approver: bool,
) -> Result<OldBuild, String> {
    let src = scratch.join(format!("src-{label}"));
    std::fs::create_dir_all(&src).map_err(|e| format!("cannot create {}: {e}", src.display()))?;
    let tar = scratch.join(format!("{label}.tar"));
    let ok = |s: std::io::Result<std::process::ExitStatus>| s.map(|s| s.success()).unwrap_or(false);
    if !ok(Command::new("git")
        .current_dir(root)
        .args(["archive", "--format=tar", "-o"])
        .arg(&tar)
        .arg(commit)
        .status())
    {
        return Err(format!("git archive {commit} failed"));
    }
    if !ok(Command::new("tar")
        .arg("-xf")
        .arg(&tar)
        .arg("-C")
        .arg(&src)
        .status())
    {
        return Err(format!("tar -x of the {label} source failed"));
    }
    let target = scratch.join("target");
    let mut build = cargo();
    build
        .current_dir(&src)
        .args(["build", "--locked", "-p", "nasone-cli", "--bin", "nas"]);
    if approver {
        build.args(["--example", "approve_for_test"]);
    }
    for k in CLEARED_ENV {
        build.env_remove(k);
    }
    if !ok(build
        .env_remove("CARGO_TARGET_DIR")
        .arg("--target-dir")
        .arg(&target)
        .status())
    {
        return Err(format!("building the {label} nas ({commit}) failed"));
    }
    let bin = scratch.join(format!("bin-{label}"));
    std::fs::create_dir_all(&bin).map_err(|e| format!("cannot create {}: {e}", bin.display()))?;
    let copy = |from: PathBuf| -> Result<PathBuf, String> {
        let to = bin.join(from.file_name().unwrap_or_default());
        std::fs::copy(&from, &to)
            .map_err(|e| format!("no {label} binary at {}: {e}", from.display()))?;
        Ok(to)
    };
    let exe = |name: &str| format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let debug = target.join("debug");
    Ok(OldBuild {
        nas: copy(debug.join(exe("nas")))?,
        approver: if approver {
            Some(copy(debug.join("examples").join(exe("approve_for_test")))?)
        } else {
            None
        },
    })
}

/// The old writers every accept run needs.
pub struct OldWriters {
    pub batch1: OldBuild,
    pub batch2: OldBuild,
}

impl OldWriters {
    /// The variables that hand the old writers to the tests.
    pub fn env(&self) -> Vec<(&'static str, &Path)> {
        let mut v = vec![
            ("NASONE_ACC_B1_NAS", self.batch1.nas.as_path()),
            ("NASONE_ACC_B2_NAS", self.batch2.nas.as_path()),
        ];
        if let Some(a) = &self.batch2.approver {
            v.push(("NASONE_ACC_B2_APPROVER", a.as_path()));
        }
        v
    }
}

fn build_old_writers(root: &Path) -> Result<(ScratchDir, OldWriters), String> {
    let guard = ScratchDir::create()?;
    let batch1 = build_old(root, &guard.0, BATCH1_COMMIT, "batch1", false)?;
    let batch2 = build_old(root, &guard.0, BATCH2_COMMIT, "batch2", true)?;
    Ok((guard, OldWriters { batch1, batch2 }))
}

pub fn run(root: &Path, opts: &Options) -> ExitCode {
    let (guard, old) = match build_old_writers(root) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("xtask accept: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = run_with(root, opts, &old);
    // Removes the old sources, target dir and binaries of this run only.
    drop(guard);
    code
}

/// One `cargo test` of the acceptance tests with the binaries handed over
/// and the inherited environment cleared.
fn test_command(root: &Path, opts: &Options, package: &str, bins: &[(&str, &Path)]) -> Command {
    let mut cmd = cargo();
    cmd.current_dir(root)
        .args(["test", "--locked", "-p", package]);
    if opts.release {
        cmd.arg("--release");
    }
    for k in CLEARED_ENV {
        cmd.env_remove(k);
    }
    for (k, v) in bins {
        cmd.env(k, v);
    }
    cmd
}

fn run_with(root: &Path, opts: &Options, old: &OldWriters) -> ExitCode {
    let (nas, mcp) = match build(root, opts.release) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xtask accept: {e}");
            return ExitCode::FAILURE;
        }
    };
    // The test approver is an example of nasone-cli, built next to `nas`.
    let approver = nas
        .parent()
        .unwrap_or(root)
        .join("examples")
        .join(format!("approve_for_test{}", std::env::consts::EXE_SUFFIX));
    if !approver.is_file() {
        eprintln!("xtask accept: no approver at {}", approver.display());
        return ExitCode::FAILURE;
    }
    println!("approver = {}", approver.display());
    println!("nas      = {}", nas.display());
    println!("nas-mcp  = {}", mcp.display());
    println!("batch-1  = {} ({BATCH1_COMMIT})", old.batch1.nas.display());
    println!("batch-2  = {} ({BATCH2_COMMIT})", old.batch2.nas.display());
    let mut bins: Vec<(&str, &Path)> = vec![
        ("NASONE_ACC_NAS", nas.as_path()),
        ("NASONE_ACC_NAS_MCP", mcp.as_path()),
        ("NASONE_ACC_APPROVER", approver.as_path()),
    ];
    bins.extend(old.env());
    let mut report = Vec::new();
    for (label, package, targets) in SUITES {
        let mut cmd = test_command(root, opts, package, &bins);
        for t in *targets {
            cmd.args(["--test", t]);
        }
        if !opts.filter.is_empty() {
            cmd.arg("--").args(&opts.filter);
        }
        println!(
            "\n== {label}: cargo test -p {package} {}",
            targets.join(" ")
        );
        let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
        report.push((*label, ok));
    }
    // The tests that need an old writer (ignored elsewhere): H17 with the
    // batch-1 nas, J12/J13 with the batch-1 and batch-2 nas (X3-01a: the
    // old writer before / after the migrate commit on fresh fixtures, double
    // migrate, the v1 fault matrix, the v2 reanchor). Every such test has
    // `batch` in its name (checked by `x301a.rs`).
    let mut cmd = test_command(root, opts, "nasone-cli", &bins);
    cmd.args(["--test", "h_audit", "--test", "m31", "--test", "x301a"])
        .args(["--", "--ignored", "batch"]);
    println!(
        "\n== old writers (H17 batch-1, J12/J13 batch-1 and batch-2, X3-01a J12 ordering, faults, reanchor): --ignored batch"
    );
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    report.push((
        "H17, J12, J13 with the batch-1 and batch-2 nas as writers vs candidate",
        ok,
    ));
    println!("\naccept report");
    for (label, ok) in &report {
        println!("  {}  {label}", if *ok { "PASS" } else { "FAIL" });
    }
    if report.iter().all(|(_, ok)| *ok) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse(&a(&[])),
            Ok(Options {
                release: false,
                filter: vec![]
            })
        );
        assert_eq!(
            parse(&a(&["--release", "--", "g3", "g4"])),
            Ok(Options {
                release: true,
                filter: a(&["g3", "g4"])
            })
        );
        assert!(parse(&a(&["--nope"])).is_err());
    }

    #[test]
    fn binaries_come_from_the_json_artifacts() {
        let lines = concat!(
            r#"{"reason":"compiler-artifact","target":{"name":"nas"},"executable":"C:\\t\\debug\\nas.exe"}"#,
            "\n",
            r#"{"reason":"compiler-artifact","target":{"name":"nasone-cli"},"executable":null}"#,
            "\n",
            r#"{"reason":"compiler-artifact","executable":"C:\\t\\debug\\nas-mcp.exe"}"#,
            "\n",
            r#"{"reason":"build-finished","success":true}"#,
        );
        let (nas, mcp) = find_binaries(lines);
        assert_eq!(nas, Some(PathBuf::from(r"C:\t\debug\nas.exe")));
        assert_eq!(mcp, Some(PathBuf::from(r"C:\t\debug\nas-mcp.exe")));
        assert_eq!(
            find_binaries(r#"{"reason":"build-finished"}"#),
            (None, None)
        );
    }
}
