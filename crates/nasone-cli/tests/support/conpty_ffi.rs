//! The few kernel32 functions needed to run a child under a pseudo console
//! (ConPTY). std has no ConPTY API and the workspace adds no crate for
//! tests, so they are declared here (as in the L2-00 spike). Shared by
//! `conpty.rs` and the acceptance harness (`acc/pty.rs`). Every `unsafe`
//! block passes valid, live pointers and owned handles only.
#![allow(unsafe_code, non_snake_case, clippy::upper_case_acronyms, dead_code)]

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
        Pty::spawn_cols(cmdline, env, layout, 200)
    }

    /// As [`Pty::spawn`] with a pseudo console `cols` columns wide.
    pub fn spawn_cols(cmdline: &str, env: &[String], layout: Layout, cols: i16) -> Pty {
        let (pty_in_r, pty_in_w) = pipe(false);
        let (pty_out_r, pty_out_w) = pipe(false);
        let mut hpc: HANDLE = null_mut();
        // SAFETY: the two pipe handles are valid; `hpc` receives the
        // pseudo console handle.
        let hr = unsafe {
            CreatePseudoConsole(COORD { x: cols, y: 50 }, pty_in_r, pty_out_w, 0, &mut hpc)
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
