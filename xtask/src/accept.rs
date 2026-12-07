//! `cargo xtask accept` (ADR-002 §9): build `nas` and `nas-mcp` with
//! `--locked`, then hand their paths to the cross-process acceptance tests in
//! `NASONE_ACC_NAS` / `NASONE_ACC_NAS_MCP`, run them and report. A missing
//! path is a failure: the tests never build a binary themselves.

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
];

/// The first-batch commit whose `nas` is H17's v1 writer.
const BATCH1_COMMIT: &str = "c653f3e";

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
                "nasone-accept-b1-{}-{nanos:x}-{attempt}",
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

/// Builds the batch-1 `nas` from `BATCH1_COMMIT` in this run's own scratch
/// directory under the system temp dir. Returns the guard (dropping it
/// deletes the directory) and the executable.
fn build_batch1(root: &Path) -> Result<(ScratchDir, PathBuf), String> {
    let guard = ScratchDir::create()?;
    let cache = guard.0.clone();
    let src = cache.join("src");
    std::fs::create_dir_all(&src).map_err(|e| format!("cannot create {}: {e}", src.display()))?;
    let tar = cache.join("src.tar");
    let ok = |s: std::io::Result<std::process::ExitStatus>| s.map(|s| s.success()).unwrap_or(false);
    if !ok(Command::new("git")
        .current_dir(root)
        .args(["archive", "--format=tar", "-o"])
        .arg(&tar)
        .arg(BATCH1_COMMIT)
        .status())
    {
        return Err(format!("git archive {BATCH1_COMMIT} failed"));
    }
    if !ok(Command::new("tar")
        .arg("-xf")
        .arg(&tar)
        .arg("-C")
        .arg(&src)
        .status())
    {
        return Err("tar -x of the batch-1 source failed".into());
    }
    let target = cache.join("target");
    if !ok(cargo()
        .current_dir(&src)
        .args(["build", "--locked", "-p", "nasone-cli", "--bin", "nas"])
        .arg("--target-dir")
        .arg(&target)
        .status())
    {
        return Err(format!("building batch-1 nas ({BATCH1_COMMIT}) failed"));
    }
    let exe = target
        .join("debug")
        .join(format!("nas{}", std::env::consts::EXE_SUFFIX));
    if exe.is_file() {
        Ok((guard, exe))
    } else {
        Err(format!("no batch-1 binary at {}", exe.display()))
    }
}

pub fn run(root: &Path, opts: &Options) -> ExitCode {
    let b1 = match build_batch1(root) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("xtask accept: {e}");
            return ExitCode::FAILURE;
        }
    };
    // `b1.0` is dropped (and its directory removed) when `run` returns or
    // unwinds.
    run_with(root, opts, &b1.1)
}

fn run_with(root: &Path, opts: &Options, b1: &Path) -> ExitCode {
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
    println!("batch-1  = {} ({BATCH1_COMMIT})", b1.display());
    let mut report = Vec::new();
    for (label, package, targets) in SUITES {
        let mut cmd = cargo();
        cmd.current_dir(root)
            .args(["test", "--locked", "-p", package]);
        if opts.release {
            cmd.arg("--release");
        }
        for t in *targets {
            cmd.args(["--test", t]);
        }
        if !opts.filter.is_empty() {
            cmd.arg("--").args(&opts.filter);
        }
        cmd.env("NASONE_ACC_NAS", &nas)
            .env("NASONE_ACC_NAS_MCP", &mcp)
            .env("NASONE_ACC_APPROVER", &approver)
            .env("NASONE_ACC_B1_NAS", b1);
        println!(
            "\n== {label}: cargo test -p {package} {}",
            targets.join(" ")
        );
        let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
        report.push((*label, ok));
    }
    // H17 with the first-batch binary as the writer (ignored elsewhere).
    let mut cmd = cargo();
    cmd.current_dir(root)
        .args(["test", "--locked", "-p", "nasone-cli", "--test", "h_audit"]);
    if opts.release {
        cmd.arg("--release");
    }
    cmd.args(["--", "--ignored", "batch1"])
        .env("NASONE_ACC_NAS", &nas)
        .env("NASONE_ACC_NAS_MCP", &mcp)
        .env("NASONE_ACC_APPROVER", &approver)
        .env("NASONE_ACC_B1_NAS", b1);
    println!("\n== H17 with the batch-1 nas as writer: --ignored batch1");
    let ok = cmd.status().map(|s| s.success()).unwrap_or(false);
    report.push(("H17 first-batch writer vs candidate migrate", ok));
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
