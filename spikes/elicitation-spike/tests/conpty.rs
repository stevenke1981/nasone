//! L2-00 Q2 (H11): can a process reach the controlled console independently of
//! redirected stdio, and can a test drive it? Raw kernel32 FFI only (no new crate).
#![cfg(windows)]
#![allow(non_snake_case, clippy::upper_case_acronyms)]

use std::ffi::c_void;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::io::FromRawHandle;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::time::{Duration, Instant};

type HANDLE = *mut c_void;
#[repr(C)]
struct COORD {
    x: i16,
    y: i16,
}
#[repr(C)]
struct SECURITY_ATTRIBUTES {
    n: u32,
    desc: *mut c_void,
    inherit: i32,
}
#[repr(C)]
struct STARTUPINFOW {
    cb: u32,
    reserved: *mut u16,
    desktop: *mut u16,
    title: *mut u16,
    nums: [u32; 7],
    flags: u32,
    show: u16,
    cb2: u16,
    reserved2: *mut u8,
    h_in: HANDLE,
    h_out: HANDLE,
    h_err: HANDLE,
}
#[repr(C)]
struct STARTUPINFOEXW {
    si: STARTUPINFOW,
    attrs: *mut c_void,
}
#[repr(C)]
struct PROCESS_INFORMATION {
    process: HANDLE,
    thread: HANDLE,
    pid: u32,
    tid: u32,
}

extern "system" {
    fn CreatePipe(r: *mut HANDLE, w: *mut HANDLE, sa: *const SECURITY_ATTRIBUTES, sz: u32) -> i32;
    fn SetHandleInformation(h: HANDLE, mask: u32, flags: u32) -> i32;
    fn CreatePseudoConsole(sz: COORD, hin: HANDLE, hout: HANDLE, fl: u32, out: *mut HANDLE) -> i32;
    fn ClosePseudoConsole(h: HANDLE);
    fn InitializeProcThreadAttributeList(l: *mut c_void, n: u32, fl: u32, sz: *mut usize) -> i32;
    fn UpdateProcThreadAttribute(
        l: *mut c_void,
        fl: u32,
        attr: usize,
        v: *const c_void,
        sz: usize,
        prev: *mut c_void,
        ret: *mut usize,
    ) -> i32;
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
    fn CloseHandle(h: HANDLE) -> i32;
}

const PROBE: &str = env!("CARGO_BIN_EXE_term-probe");
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
const PSEUDOCONSOLE_ATTR: usize = 0x0002_0016;
const STARTF_USESTDHANDLES: u32 = 0x100;

fn pipe(inherit: bool) -> (HANDLE, HANDLE) {
    let sa = SECURITY_ATTRIBUTES {
        n: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        desc: null_mut(),
        inherit: inherit as i32,
    };
    let (mut r, mut w) = (null_mut(), null_mut());
    assert_ne!(unsafe { CreatePipe(&mut r, &mut w, &sa, 0) }, 0);
    (r, w)
}

fn file(h: HANDLE) -> File {
    unsafe { File::from_raw_handle(h) }
}

fn drain(mut f: File) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut b = [0u8; 4096];
        while let Ok(n) = f.read(&mut b) {
            if n == 0 || tx.send(b[..n].to_vec()).is_err() {
                break;
            }
        }
    });
    rx
}

/// Launch the probe under a ConPTY; `redirect` = stdin/stdout/stderr are pipes (H11 case).
/// (`redirect = false` is only used to show the contrast: the child then inherits this
/// test process's own std handles, not the pty, so it is not asserted.)
/// Returns (probe stdout text, pty transcript, exit code).
fn run_under_conpty(redirect: bool, answer: &str) -> (String, String, u32) {
    unsafe {
        let (pty_in_r, pty_in_w) = pipe(false);
        let (pty_out_r, pty_out_w) = pipe(false);
        let mut hpc: HANDLE = null_mut();
        let hr = CreatePseudoConsole(COORD { x: 120, y: 30 }, pty_in_r, pty_out_w, 0, &mut hpc);
        assert_eq!(hr, 0, "CreatePseudoConsole hr={hr:#x}");
        let mut sz = 0usize;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut sz);
        let mut buf = vec![0u8; sz];
        let list = buf.as_mut_ptr() as *mut c_void;
        assert_ne!(InitializeProcThreadAttributeList(list, 1, 0, &mut sz), 0);
        assert_ne!(
            UpdateProcThreadAttribute(
                list,
                0,
                PSEUDOCONSOLE_ATTR,
                hpc,
                std::mem::size_of::<HANDLE>(),
                null_mut(),
                null_mut()
            ),
            0
        );
        // child-side stdio pipes (inheritable); parent ends made non-inheritable
        let (in_r, in_w) = pipe(true);
        let (out_r, out_w) = pipe(true);
        SetHandleInformation(in_w, 1, 0);
        SetHandleInformation(out_r, 1, 0);
        let mut si: STARTUPINFOEXW = std::mem::zeroed();
        si.si.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.attrs = list;
        if redirect {
            si.si.flags = STARTF_USESTDHANDLES;
            si.si.h_in = in_r;
            si.si.h_out = out_w;
            si.si.h_err = out_w;
        }
        let mut cmd: Vec<u16> = format!("\"{PROBE}\"\0").encode_utf16().collect();
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessW(
            null(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT,
            null(),
            null(),
            &si,
            &mut pi,
        );
        assert_ne!(ok, 0, "CreateProcessW: {}", std::io::Error::last_os_error());
        CloseHandle(pty_in_r);
        CloseHandle(pty_out_w);
        CloseHandle(in_r);
        CloseHandle(out_w);
        let pty_rx = drain(file(pty_out_r));
        let mut pty_in = file(pty_in_w);
        let mut stdin_w = file(in_w);
        let probe_rx = drain(file(out_r));
        if redirect {
            stdin_w.write_all(b"secret\n").unwrap();
        }
        drop(stdin_w);
        // wait for the prompt to appear on the pseudo console, like a human would
        let mut transcript = String::new();
        let end = Instant::now() + Duration::from_secs(10);
        while !transcript.contains("Type name to confirm") && Instant::now() < end {
            if let Ok(b) = pty_rx.recv_timeout(Duration::from_millis(100)) {
                transcript.push_str(&String::from_utf8_lossy(&b));
            }
        }
        if transcript.contains("Type name to confirm") {
            pty_in.write_all(answer.as_bytes()).unwrap();
            pty_in.flush().unwrap();
        }
        let w = WaitForSingleObject(pi.process, 10_000);
        let mut code = 0u32;
        GetExitCodeProcess(pi.process, &mut code);
        let mut out = String::new();
        while let Ok(b) = probe_rx.recv_timeout(Duration::from_millis(500)) {
            out.push_str(&String::from_utf8_lossy(&b));
        }
        while let Ok(b) = pty_rx.try_recv() {
            transcript.push_str(&String::from_utf8_lossy(&b));
        }
        if w != 0 {
            code = 9999;
        }
        CloseHandle(pi.process);
        CloseHandle(pi.thread);
        drop(pty_in);
        ClosePseudoConsole(hpc);
        (out, transcript, code)
    }
}

#[test]
fn conpty_drives_controlled_console_with_redirected_stdio() {
    let (out, pty, code) = run_under_conpty(true, "media\r");
    eprintln!("[redirected] probe stdout:\n{out}\npty transcript: {pty:?}\nexit={code}");
    assert_eq!(code, 0);
    assert!(out.contains("OPEN_OK"));
    assert!(out.contains("CONIN_LINE=\"media\""), "{out}");
    assert!(
        out.contains("STDIN_DATA=\"secret\""),
        "stdin stays independent: {out}"
    );
    assert!(out.contains("TTY in=false out=false"), "{out}");
    assert!(
        pty.contains("Type name to confirm"),
        "prompt reached the pty: {pty:?}"
    );
    // wrong answer is observable too (-> E_CONFIRMATION_REQUIRED path)
    let (out2, _, _) = run_under_conpty(true, "wrong\r");
    assert!(out2.contains("CONIN_LINE=\"wrong\""), "{out2}");
}

/// No console attached (DETACHED_PROCESS, all stdio piped): CONIN$/CONOUT$ cannot be
/// opened, which is exactly the "controlled terminal unavailable" condition.
#[test]
fn detached_process_has_no_controlled_console() {
    let mut c = Command::new(PROBE)
        .creation_flags(0x0000_0008)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(c.stdin.take());
    let mut s = String::new();
    c.stdout.take().unwrap().read_to_string(&mut s).unwrap();
    let st = c.wait().unwrap();
    eprintln!("[detached] {s} exit={st:?}");
    assert_eq!(st.code(), Some(4));
    assert!(s.contains("OPEN_FAIL"), "{s}");
}
