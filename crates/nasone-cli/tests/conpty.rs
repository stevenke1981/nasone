//! L2-02 / H11: the controlled-terminal confirmation driven through a real
//! Windows pseudo console (ConPTY), and the "no controlled terminal" case
//! (`DETACHED_PROCESS`), with real processes (ADR-002 §4.5(a), L2-00 Q2).
//!
//! The child is this test binary re-executed with `NAS_L202_CHILD` set: it
//! runs `nasone_cli::run` with the real terminal opener and the real
//! `is_terminal` answers of its own std handles, over the in-memory v2
//! backend (state lives in the child), and writes a JSON report of the
//! outcome to the file named by `NAS_L202_REPORT`.
//!
//! Handle layouts under the pseudo console (`STARTF_USESTDHANDLES`): a pipe
//! for a redirected stream, a NULL handle for a stream that should be the
//! console. With NULL the child's stream is attached to the pseudo console
//! and `is_terminal()` is true, so "stderr is a terminal" is driven
//! automatically too (the L2-00 spike only had the redirected layout).
#![cfg(windows)]

mod support;

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::Value;

const CHILD_ENV: &str = "NAS_L202_CHILD";
const ARGS_ENV: &str = "NAS_L202_ARGS";
const REPORT_ENV: &str = "NAS_L202_REPORT";
const MODE_ENV: &str = "NAS_L202_MODE";

/// The child side. A no-op unless re-executed by a test below.
#[test]
fn conpty_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let args: Vec<String> = std::env::var(ARGS_ENV)
        .unwrap_or_default()
        .split('\u{1f}')
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
        .collect();
    let compose = support::v2::world();
    let env = |k: &str| std::env::var_os(k);
    let run = |argv: Vec<String>, stdin: &mut dyn Read| {
        use std::io::IsTerminal;
        let mut rt = nasone_cli::Runtime {
            env: &env,
            stdout_is_terminal: std::io::stdout().is_terminal(),
            stderr_is_terminal: std::io::stderr().is_terminal(),
            stdin,
            compose: &compose,
            terminal: &nasone_cli::terminal::open_controlled,
        };
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let argv = std::iter::once("nas".to_owned()).chain(argv);
        let code = nasone_cli::run(argv, &mut rt, &mut out, &mut err);
        (code, out, err)
    };
    let mut args = args;
    if std::env::var(MODE_ENV).as_deref() == Ok("approve") {
        // Issue a token in this process (the backend lives here), then
        // approve it at the controlled terminal.
        let mut none: &[u8] = &[];
        let (_, out, _) = run(
            ["share", "delete", "media", "--dry-run", "--json"]
                .map(str::to_owned)
                .to_vec(),
            &mut none,
        );
        let env: Value = serde_json::from_slice(&out).expect("dry-run envelope");
        let token = env["plan"]["confirmation"]["token"]
            .as_str()
            .expect("token")
            .to_owned();
        args = vec!["approve".to_owned(), token];
    }
    let mut stdin = std::io::stdin();
    let (code, out, err) = run(args, &mut stdin);
    let _ = std::io::stdout().write_all(&out);
    let _ = std::io::stderr().write_all(&err);
    let state = compose.mem.state();
    let report = serde_json::json!({
        "code": code,
        "stdout": String::from_utf8_lossy(&out),
        "stderr": String::from_utf8_lossy(&err),
        "shares": state.shares.iter().map(|s| s.name.to_string()).collect::<Vec<_>>(),
        "approvals": state.approvals.len(),
        "audit": compose.mem.audit_lines(),
    });
    if let Some(path) = std::env::var_os(REPORT_ENV) {
        let _ = std::fs::write(path, report.to_string());
    }
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}

mod ffi {
    //! The few kernel32 functions needed to run a child under a pseudo
    //! console. std has no ConPTY API and the workspace adds no crate for
    //! tests, so they are declared here (as in the L2-00 spike). Every
    //! `unsafe` block passes valid, live pointers and owned handles only.
    #![allow(unsafe_code, non_snake_case, clippy::upper_case_acronyms)]

    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::FromRawHandle;
    use std::ptr::{null, null_mut};

    pub type HANDLE = *mut c_void;

    #[repr(C)]
    pub struct COORD {
        pub x: i16,
        pub y: i16,
    }
    #[repr(C)]
    pub struct SECURITY_ATTRIBUTES {
        pub n: u32,
        pub desc: *mut c_void,
        pub inherit: i32,
    }
    #[repr(C)]
    pub struct STARTUPINFOW {
        pub cb: u32,
        pub reserved: *mut u16,
        pub desktop: *mut u16,
        pub title: *mut u16,
        pub nums: [u32; 7],
        pub flags: u32,
        pub show: u16,
        pub cb2: u16,
        pub reserved2: *mut u8,
        pub h_in: HANDLE,
        pub h_out: HANDLE,
        pub h_err: HANDLE,
    }
    #[repr(C)]
    pub struct STARTUPINFOEXW {
        pub si: STARTUPINFOW,
        pub attrs: *mut c_void,
    }
    #[repr(C)]
    pub struct PROCESS_INFORMATION {
        pub process: HANDLE,
        pub thread: HANDLE,
        pub pid: u32,
        pub tid: u32,
    }

    unsafe extern "system" {
        fn CreatePipe(
            r: *mut HANDLE,
            w: *mut HANDLE,
            sa: *const SECURITY_ATTRIBUTES,
            sz: u32,
        ) -> i32;
        fn SetHandleInformation(h: HANDLE, mask: u32, flags: u32) -> i32;
        fn CreatePseudoConsole(
            sz: COORD,
            hin: HANDLE,
            hout: HANDLE,
            fl: u32,
            out: *mut HANDLE,
        ) -> i32;
        fn ClosePseudoConsole(h: HANDLE);
        fn InitializeProcThreadAttributeList(
            l: *mut c_void,
            n: u32,
            fl: u32,
            sz: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            l: *mut c_void,
            fl: u32,
            attr: usize,
            v: *const c_void,
            sz: usize,
            prev: *mut c_void,
            ret: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(l: *mut c_void);
        fn CreateProcessW(
            app: *const u16,
            cmd: *mut u16,
            pa: *const c_void,
            ta: *const c_void,
            inherit: i32,
            flags: u32,
            env: *const c_void,
            cwd: *const u16,
            si: *const STARTUPINFOEXW,
            pi: *mut PROCESS_INFORMATION,
        ) -> i32;
        fn WaitForSingleObject(h: HANDLE, ms: u32) -> u32;
        fn GetExitCodeProcess(h: HANDLE, code: *mut u32) -> i32;
        fn TerminateProcess(h: HANDLE, code: u32) -> i32;
        fn CloseHandle(h: HANDLE) -> i32;
    }

    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const PSEUDOCONSOLE_ATTR: usize = 0x0002_0016;
    const STARTF_USESTDHANDLES: u32 = 0x100;
    const HANDLE_FLAG_INHERIT: u32 = 1;

    /// An anonymous pipe `(read, write)`; `inherit` marks both ends
    /// inheritable.
    fn pipe(inherit: bool) -> (HANDLE, HANDLE) {
        let sa = SECURITY_ATTRIBUTES {
            n: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            desc: null_mut(),
            inherit: i32::from(inherit),
        };
        let (mut r, mut w) = (null_mut(), null_mut());
        // SAFETY: `r`, `w` and `sa` are valid for the call.
        let ok = unsafe { CreatePipe(&mut r, &mut w, &sa, 0) };
        assert_ne!(ok, 0, "CreatePipe: {}", std::io::Error::last_os_error());
        (r, w)
    }

    /// Takes ownership of `h` as a `File`.
    fn file(h: HANDLE) -> File {
        // SAFETY: `h` is a pipe handle just created by `pipe` and owned by
        // nobody else; the File closes it once.
        unsafe { File::from_raw_handle(h) }
    }

    /// Which std streams of the child are pipes (the others are the
    /// pseudo console).
    #[derive(Clone, Copy)]
    pub struct Layout {
        pub stdin_pipe: bool,
        pub stdout_pipe: bool,
        pub stderr_pipe: bool,
    }

    /// A child running under a pseudo console.
    pub struct Pty {
        hpc: HANDLE,
        process: HANDLE,
        thread: HANDLE,
        /// Keystrokes to the pseudo console.
        pub keys: Option<File>,
        /// Everything the pseudo console renders (VT text).
        pub screen: Option<File>,
        /// The child's stdin pipe, if redirected.
        pub stdin: Option<File>,
        /// The child's stdout pipe, if redirected.
        pub stdout: Option<File>,
        /// The child's stderr pipe, if redirected.
        pub stderr: Option<File>,
    }

    impl Pty {
        /// Starts `cmdline` with environment `env` (`KEY=VALUE` entries).
        pub fn spawn(cmdline: &str, env: &[String], layout: Layout) -> Pty {
            let (pty_in_r, pty_in_w) = pipe(false);
            let (pty_out_r, pty_out_w) = pipe(false);
            let mut hpc: HANDLE = null_mut();
            // SAFETY: the two pipe handles are valid; `hpc` receives the
            // pseudo console handle.
            let hr = unsafe {
                CreatePseudoConsole(COORD { x: 200, y: 50 }, pty_in_r, pty_out_w, 0, &mut hpc)
            };
            assert_eq!(hr, 0, "CreatePseudoConsole hr={hr:#x}");
            let mut size = 0usize;
            // SAFETY: a size query with a null list is the documented use.
            unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
            let mut attrs = vec![0u8; size];
            let list = attrs.as_mut_ptr().cast::<c_void>();
            // SAFETY: `list` points to `size` writable bytes; `hpc` stays
            // alive until after CreateProcessW.
            unsafe {
                assert_ne!(InitializeProcThreadAttributeList(list, 1, 0, &mut size), 0);
                assert_ne!(
                    UpdateProcThreadAttribute(
                        list,
                        0,
                        PSEUDOCONSOLE_ATTR,
                        hpc,
                        std::mem::size_of::<HANDLE>(),
                        null_mut(),
                        null_mut(),
                    ),
                    0
                );
            }
            // Child ends inheritable, parent ends not.
            let mut child_ends = Vec::new();
            let mut stream = |redirect: bool, child_reads: bool| -> (HANDLE, Option<File>) {
                if !redirect {
                    return (null_mut(), None);
                }
                let (r, w) = pipe(true);
                let (child, parent) = if child_reads { (r, w) } else { (w, r) };
                // SAFETY: `parent` is a valid handle from `pipe`.
                unsafe { SetHandleInformation(parent, HANDLE_FLAG_INHERIT, 0) };
                child_ends.push(child);
                (child, Some(file(parent)))
            };
            let (h_in, stdin) = stream(layout.stdin_pipe, true);
            let (h_out, stdout) = stream(layout.stdout_pipe, false);
            let (h_err, stderr) = stream(layout.stderr_pipe, false);
            // SAFETY: zero is a valid bit pattern for these plain C structs.
            let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
            si.si.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            si.attrs = list;
            // NULL std handles: the child attaches them to the pseudo console.
            si.si.flags = STARTF_USESTDHANDLES;
            si.si.h_in = h_in;
            si.si.h_out = h_out;
            si.si.h_err = h_err;
            let mut block: Vec<u16> = Vec::new();
            for e in env {
                block.extend(e.encode_utf16());
                block.push(0);
            }
            block.push(0);
            let mut cmd: Vec<u16> = cmdline.encode_utf16().chain([0]).collect();
            // SAFETY: zero is a valid bit pattern for PROCESS_INFORMATION.
            let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: `cmd` and `block` are NUL-terminated UTF-16 buffers
            // that outlive the call; `si` and `pi` are valid.
            let ok = unsafe {
                CreateProcessW(
                    null(),
                    cmd.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                    block.as_ptr().cast(),
                    null(),
                    &si,
                    &mut pi,
                )
            };
            let spawn_error = std::io::Error::last_os_error();
            // SAFETY: the list was initialized above and is no longer used;
            // the child-side handles were duplicated into the child.
            unsafe {
                DeleteProcThreadAttributeList(list);
                CloseHandle(pty_in_r);
                CloseHandle(pty_out_w);
                for h in child_ends {
                    CloseHandle(h);
                }
            }
            assert_ne!(ok, 0, "CreateProcessW: {spawn_error}");
            Pty {
                hpc,
                process: pi.process,
                thread: pi.thread,
                keys: Some(file(pty_in_w)),
                screen: Some(file(pty_out_r)),
                stdin,
                stdout,
                stderr,
            }
        }

        /// Waits for the exit code (`None` on timeout: the child is killed).
        pub fn wait(&mut self, ms: u32) -> Option<u32> {
            // SAFETY: `process` is the live process handle from CreateProcessW.
            let w = unsafe { WaitForSingleObject(self.process, ms) };
            if w != 0 {
                // SAFETY: as above.
                unsafe { TerminateProcess(self.process, 99) };
                return None;
            }
            let mut code = 0u32;
            // SAFETY: as above; `code` is valid.
            unsafe { GetExitCodeProcess(self.process, &mut code) };
            Some(code)
        }
    }

    impl Drop for Pty {
        fn drop(&mut self) {
            self.keys.take();
            // SAFETY: the handles are owned by this struct and closed once;
            // closing the pseudo console also ends its output pipe.
            unsafe {
                CloseHandle(self.process);
                CloseHandle(self.thread);
                ClosePseudoConsole(self.hpc);
            }
        }
    }
}

use ffi::{Layout, Pty};

/// Collects a stream on a thread.
fn collect(f: Option<std::fs::File>) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    if let Some(mut f) = f {
        std::thread::spawn(move || {
            let mut b = [0u8; 4096];
            while let Ok(n) = f.read(&mut b) {
                if n == 0 || tx.send(b[..n].to_vec()).is_err() {
                    break;
                }
            }
        });
    }
    rx
}

struct Child {
    code: Option<u32>,
    screen: String,
    stdout: String,
    report: Value,
}

struct Scenario<'a> {
    args: &'a [&'a str],
    layout: Layout,
    stdin: &'a [u8],
    /// Typed at the prompt (with Enter) once it appears.
    answer: Option<&'a str>,
    mode: Option<&'a str>,
}

const PROMPT: &str = "Type the name";

fn state_dir(tag: &str) -> PathBuf {
    let dir = support::temp_root(&format!("conpty-{tag}"));
    std::fs::create_dir_all(&dir).expect("mkdir");
    std::fs::write(dir.join("config.toml"), support::v2::ADMIN_CONFIG).expect("config");
    dir
}

fn child_env(state: &Path, report: &Path, args: &[&str], mode: Option<&str>) -> Vec<String> {
    let mut env: Vec<String> = std::env::vars()
        .filter(|(k, _)| !k.starts_with("NAS"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    env.push(format!("{CHILD_ENV}=1"));
    env.push(format!("{ARGS_ENV}={}", args.join("\u{1f}")));
    env.push(format!("{REPORT_ENV}={}", report.display()));
    env.push(format!("NASONE_STATE_DIR={}", state.display()));
    if let Some(m) = mode {
        env.push(format!("{MODE_ENV}={m}"));
    }
    env
}

fn run(tag: &str, s: &Scenario<'_>) -> Child {
    let state = state_dir(tag);
    let report = state.join("report.json");
    let exe = std::env::current_exe().expect("exe");
    let cmdline = format!(
        "\"{}\" --exact conpty_child --nocapture --test-threads=1",
        exe.display()
    );
    let mut pty = Pty::spawn(
        &cmdline,
        &child_env(&state, &report, s.args, s.mode),
        s.layout,
    );
    let screen_rx = collect(pty.screen.take());
    let stdout_rx = collect(pty.stdout.take());
    let _stderr_rx = collect(pty.stderr.take());
    if let Some(mut stdin) = pty.stdin.take() {
        stdin.write_all(s.stdin).expect("stdin");
    }
    let mut screen = String::new();
    if let Some(answer) = s.answer {
        let end = Instant::now() + Duration::from_secs(30);
        while !screen.contains(PROMPT) && Instant::now() < end {
            if let Ok(b) = screen_rx.recv_timeout(Duration::from_millis(100)) {
                screen.push_str(&String::from_utf8_lossy(&b));
            }
        }
        if screen.contains(PROMPT) {
            let keys = pty.keys.as_mut().expect("keys");
            keys.write_all(format!("{answer}\r").as_bytes())
                .expect("type");
            keys.flush().expect("flush");
        }
    }
    let code = pty.wait(60_000);
    std::thread::sleep(Duration::from_millis(300));
    while let Ok(b) = screen_rx.try_recv() {
        screen.push_str(&String::from_utf8_lossy(&b));
    }
    drop(pty);
    let mut stdout = String::new();
    while let Ok(b) = stdout_rx.recv_timeout(Duration::from_millis(500)) {
        stdout.push_str(&String::from_utf8_lossy(&b));
    }
    let report = std::fs::read_to_string(&report)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let _ = std::fs::remove_dir_all(&state);
    Child {
        code,
        screen,
        stdout,
        report,
    }
}

const STDIN_ONLY: Layout = Layout {
    stdin_pipe: true,
    stdout_pipe: false,
    stderr_pipe: false,
};

fn kinds(report: &Value) -> Vec<String> {
    report["audit"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|l| l["kind"].as_str().unwrap_or("").to_owned())
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn conpty_correct_name_runs_and_wrong_name_refuses() {
    // stdin redirected (empty), stdout and stderr on the console.
    let c = run(
        "ok",
        &Scenario {
            args: &["share", "delete", "media"],
            layout: STDIN_ONLY,
            stdin: b"",
            answer: Some("media"),
            mode: None,
        },
    );
    assert!(
        c.screen.contains(PROMPT),
        "prompt on the console: {:?}",
        c.screen
    );
    assert!(c.screen.contains("delete share media"), "{:?}", c.screen);
    assert_eq!(c.code, Some(0), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["shares"], serde_json::json!([]));
    let audit = c.report["audit"].as_array().expect("audit");
    assert_eq!(audit.last().unwrap()["approval"]["source"], "terminal");

    let c = run(
        "wrong",
        &Scenario {
            args: &["share", "delete", "media"],
            layout: STDIN_ONLY,
            stdin: b"",
            answer: Some("wrong"),
            mode: None,
        },
    );
    assert!(c.screen.contains(PROMPT), "{:?}", c.screen);
    assert_eq!(c.code, Some(6), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["shares"], serde_json::json!(["media"]));
    assert_eq!(kinds(&c.report), ["chain_start", "refusal"]);
    assert!(
        c.report["stderr"]
            .as_str()
            .unwrap_or("")
            .contains("E_CONFIRMATION_REQUIRED")
    );
}

#[test]
fn conpty_answers_in_stdin_are_never_read_and_secret_stdin_combines() {
    // The secret arrives on stdin, the confirmation on the console.
    let c = run(
        "secret",
        &Scenario {
            args: &["account", "password", "set", "admin", "--password-stdin"],
            layout: STDIN_ONLY,
            stdin: b"pw-1\n",
            answer: Some("admin"),
            mode: None,
        },
    );
    assert!(c.screen.contains(PROMPT), "{:?}", c.screen);
    assert_eq!(c.code, Some(0), "{:?} {}", c.screen, c.report);
    assert!(!c.screen.contains("pw-1"), "secret never echoed");
    let shares = c.report["shares"].to_string();
    assert!(shares.contains("pw-admin"), "{shares}");

    // The right name piped into stdin and a wrong one typed: refused.
    let c = run(
        "stdin-answer",
        &Scenario {
            args: &["share", "delete", "media"],
            layout: STDIN_ONLY,
            stdin: b"media\n",
            answer: Some("no"),
            mode: None,
        },
    );
    assert_eq!(c.code, Some(6), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["shares"], serde_json::json!(["media"]));
}

#[test]
fn conpty_no_prompt_when_stdout_or_stderr_is_redirected_or_json() {
    for (tag, layout, extra) in [
        (
            "stdout-pipe",
            Layout {
                stdin_pipe: true,
                stdout_pipe: true,
                stderr_pipe: false,
            },
            None,
        ),
        (
            "stderr-pipe",
            Layout {
                stdin_pipe: true,
                stdout_pipe: false,
                stderr_pipe: true,
            },
            None,
        ),
        ("json", STDIN_ONLY, Some("--json")),
    ] {
        let mut args = vec!["share", "delete", "media"];
        args.extend(extra);
        let c = run(
            tag,
            &Scenario {
                args: &args,
                layout,
                stdin: b"media\n",
                answer: None,
                mode: None,
            },
        );
        assert!(!c.screen.contains(PROMPT), "{tag}: {:?}", c.screen);
        assert_eq!(c.code, Some(6), "{tag}: {}", c.report);
        assert_eq!(c.report["shares"], serde_json::json!(["media"]), "{tag}");
        let said = format!(
            "{}{}",
            c.report["stdout"].as_str().unwrap_or(""),
            c.report["stderr"].as_str().unwrap_or("")
        );
        assert!(said.contains("token_missing"), "{tag}: {said}");
        if tag == "stdout-pipe" {
            assert!(c.stdout.contains("token_missing"), "{tag}: {}", c.stdout);
        }
    }
}

#[test]
fn conpty_approve_prompts_on_the_console() {
    let c = run(
        "approve",
        &Scenario {
            args: &[],
            layout: STDIN_ONLY,
            stdin: b"",
            answer: Some("media"),
            mode: Some("approve"),
        },
    );
    assert!(
        c.screen.contains("Type the name `media` to approve"),
        "{:?}",
        c.screen
    );
    assert_eq!(c.code, Some(0), "{:?} {}", c.screen, c.report);
    assert_eq!(c.report["approvals"], 1);
    assert_eq!(kinds(&c.report), ["chain_start", "approval"]);
}

/// `DETACHED_PROCESS` with piped stdio: no console at all, so the
/// controlled terminal cannot be opened (L2-00 Q2).
fn detached(tag: &str, args: &[&str], mode: Option<&str>) -> (i32, Value) {
    use std::os::windows::process::CommandExt;
    let state = state_dir(tag);
    let report = state.join("report.json");
    let mut cmd = std::process::Command::new(std::env::current_exe().expect("exe"));
    cmd.args(["--exact", "conpty_child", "--nocapture", "--test-threads=1"])
        .creation_flags(0x0000_0008)
        .env(CHILD_ENV, "1")
        .env(ARGS_ENV, args.join("\u{1f}"))
        .env(REPORT_ENV, &report)
        .env("NASONE_STATE_DIR", &state)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(m) = mode {
        cmd.env(MODE_ENV, m);
    }
    let mut child = cmd.spawn().expect("spawn");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"media\n")
        .expect("write");
    let out = child.wait_with_output().expect("wait");
    let report: Value = std::fs::read_to_string(&report)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or(Value::Null);
    let _ = std::fs::remove_dir_all(&state);
    (out.status.code().unwrap_or(-1), report)
}

fn envelope(report: &Value) -> Value {
    report["stdout"]
        .as_str()
        .and_then(|s| s.lines().last())
        .and_then(|l| serde_json::from_str(l).ok())
        .unwrap_or(Value::Null)
}

#[test]
fn detached_process_has_no_controlled_terminal() {
    let (code, report) = detached("detached-delete", &["share", "delete", "media"], None);
    assert_eq!(code, 6, "{report}");
    assert_eq!(
        envelope(&report)["error"]["details"]["reason"],
        "token_missing"
    );
    assert_eq!(report["shares"], serde_json::json!(["media"]));

    let (code, report) = detached("detached-approve", &[], Some("approve"));
    assert_eq!(code, 6, "{report}");
    let env = envelope(&report);
    assert_eq!(env["error"]["code"], "E_CONFIRMATION_REQUIRED");
    assert_eq!(
        env["error"]["details"]["terminal"],
        "no_controlled_terminal"
    );
    assert_eq!(report["approvals"], 0);
}
