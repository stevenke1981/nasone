//! The REAL `nas` binary under a Windows pseudo console (ConPTY), for the
//! controlled-terminal gates (H11, and the terminal-only commands `nas key
//! rotate` / `nas audit reanchor`). Built on the same kernel32 shim as
//! `conpty.rs` (which drives the in-process library instead).
//!
//! A std handle that is a pipe is "redirected"; a NULL handle attaches the
//! stream to the pseudo console, so `is_terminal()` is true for it
//! (docs/design/L2-02-terminal-confirmation.md).
#![cfg(windows)]
#![allow(dead_code)]

use std::io::{Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use super::nas_exe;

#[path = "../support/conpty_ffi.rs"]
pub mod ffi;

pub use ffi::Layout;

/// stdin piped, stdout and stderr on the console: the interactive case.
pub const STDIN_PIPE: Layout = Layout {
    stdin_pipe: true,
    stdout_pipe: false,
    stderr_pipe: false,
};
/// stdin and stdout piped (a script), stderr on the console.
pub const STDOUT_PIPE: Layout = Layout {
    stdin_pipe: true,
    stdout_pipe: true,
    stderr_pipe: false,
};
/// stdin and stderr piped, stdout on the console.
pub const STDERR_PIPE: Layout = Layout {
    stdin_pipe: true,
    stdout_pipe: false,
    stderr_pipe: true,
};

/// What one console run produced.
pub struct Console {
    /// Exit code (`None`: killed on timeout).
    pub code: Option<u32>,
    /// Everything the pseudo console rendered (VT text).
    pub screen: String,
    /// Bytes of a redirected stdout.
    pub stdout: String,
    /// Bytes of a redirected stderr.
    pub stderr: String,
}

impl Console {
    pub fn prompted(&self) -> bool {
        self.screen.contains(PROMPT)
    }
}

/// The start of every confirmation prompt (`Type the name ...`, `Type the
/// profile name ...`).
pub const PROMPT: &str = "Type the ";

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

fn quote(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '"', '\t']) {
        return a.to_owned();
    }
    format!("\"{}\"", a.replace('"', "\\\""))
}

/// Runs `nas --state-dir <state> <args>` under a pseudo console. `stdin` is
/// written to the stdin pipe (when the layout has one). `answer` is typed
/// (plus Enter) when the confirmation prompt appears; `None` types nothing
/// (the prompt, if any, then waits until the child is killed or exits).
pub fn run_nas(
    state: &Path,
    args: &[&str],
    layout: Layout,
    stdin: &[u8],
    answer: Option<&str>,
    env: &[(&str, &str)],
) -> Console {
    run_nas_cols(state, args, layout, stdin, answer, env, 200)
}

/// [`run_nas`] under a pseudo console `cols` columns wide.
pub fn run_nas_cols(
    state: &Path,
    args: &[&str],
    layout: Layout,
    stdin: &[u8],
    answer: Option<&str>,
    env: &[(&str, &str)],
    cols: i16,
) -> Console {
    let mut cmdline = format!(
        "{} --state-dir {}",
        quote(&nas_exe().display().to_string()),
        quote(&state.display().to_string())
    );
    for a in args {
        cmdline.push(' ');
        cmdline.push_str(&quote(a));
    }
    let mut env_block: Vec<String> = std::env::vars()
        .filter(|(k, _)| !k.starts_with("NASONE_"))
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    env_block.extend(env.iter().map(|(k, v)| format!("{k}={v}")));
    let mut pty = ffi::Pty::spawn_cols(&cmdline, &env_block, layout, cols);
    let screen_rx = collect(pty.screen.take());
    let stdout_rx = collect(pty.stdout.take());
    let stderr_rx = collect(pty.stderr.take());
    if let Some(mut s) = pty.stdin.take() {
        let _ = s.write_all(stdin);
    }
    let mut screen = String::new();
    if let Some(answer) = answer {
        let end = Instant::now() + Duration::from_secs(30);
        while !screen.contains(PROMPT) && Instant::now() < end {
            if let Ok(b) = screen_rx.recv_timeout(Duration::from_millis(100)) {
                screen.push_str(&String::from_utf8_lossy(&b));
            }
        }
        if screen.contains(PROMPT) {
            let keys = pty.keys.as_mut().expect("keys");
            keys.write_all(format!("{answer}\r").as_bytes())
                .expect("type the answer");
            keys.flush().expect("flush");
        }
    }
    let code = pty.wait(60_000);
    std::thread::sleep(Duration::from_millis(300));
    while let Ok(b) = screen_rx.try_recv() {
        screen.push_str(&String::from_utf8_lossy(&b));
    }
    drop(pty);
    let drain = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        let mut s = String::new();
        while let Ok(b) = rx.recv_timeout(Duration::from_millis(500)) {
            s.push_str(&String::from_utf8_lossy(&b));
        }
        s
    };
    Console {
        code,
        screen,
        stdout: drain(stdout_rx),
        stderr: drain(stderr_rx),
    }
}

/// The one JSON envelope on a redirected stdout.
pub fn envelope(c: &Console) -> serde_json::Value {
    serde_json::from_str(c.stdout.trim()).unwrap_or_else(|e| {
        panic!(
            "stdout is not an envelope ({e}): {:?} / screen {:?}",
            c.stdout, c.screen
        )
    })
}

/// A run with NO console at all (`DETACHED_PROCESS`): all three std handles
/// are pipes. Returns the process output.
pub fn run_detached(state: &Path, args: &[&str]) -> std::process::Output {
    use std::os::windows::process::CommandExt;
    const DETACHED_PROCESS: u32 = 0x0000_0008;
    std::process::Command::new(nas_exe())
        .arg("--state-dir")
        .arg(state)
        .args(args)
        .env_remove("NASONE_PROFILE")
        .env_remove("NASONE_STATE_DIR")
        .creation_flags(DETACHED_PROCESS)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("spawn detached nas")
}
