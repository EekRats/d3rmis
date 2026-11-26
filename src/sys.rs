//! The only module allowed to use `unsafe`: thin wrappers over Linux syscalls.
#![allow(unsafe_code)]

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

/// Set by SIGINT/SIGTERM/SIGHUP. Long-running loops poll it and unwind
/// cleanly so Drop guards can wipe secrets and remove partial output.
pub static INTERRUPTED: AtomicBool = AtomicBool::new(false);

pub fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::SeqCst)
}

extern "C" fn on_signal(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}

/// Best effort: no core dumps, no ptrace attach by same-uid processes,
/// private permissions on anything we create.
pub fn harden_process() {
    let zero = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: plain syscalls with valid arguments.
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::umask(0o077);
    }
}

/// Install handlers *without* SA_RESTART so a blocking terminal read
/// returns EINTR and the passphrase prompt can be aborted.
pub fn install_signal_handlers() {
    // SAFETY: the handler only touches an atomic, which is async-signal-safe.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;
        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

/// Terminate immediately via `_exit(2)`: no atexit handlers, no C library
/// teardown. Used by GUI front ends on a signal, where `process::exit` can
/// race graphics drivers' destructors against a live render thread.
pub fn exit_now(code: i32) -> ! {
    // SAFETY: _exit never returns and is async-signal-safe.
    unsafe { libc::_exit(code) }
}

/// Lock pages so they are never written to swap. Returns false if the
/// RLIMIT_MEMLOCK budget is exhausted (the buffer still works, unlocked).
pub fn mlock(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return false;
    }
    // SAFETY: pointer/length come from a live slice.
    unsafe { libc::mlock(buf.as_ptr().cast(), buf.len()) == 0 }
}

pub fn munlock(buf: &[u8]) {
    if !buf.is_empty() {
        // SAFETY: pointer/length come from a live slice.
        unsafe {
            libc::munlock(buf.as_ptr().cast(), buf.len());
        }
    }
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Atomic rename that fails with AlreadyExists instead of replacing `to`.
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    let (f, t) = (cstr(from)?, cstr(to)?);
    // SAFETY: valid NUL-terminated paths.
    let r = unsafe {
        libc::renameat2(libc::AT_FDCWD, f.as_ptr(), libc::AT_FDCWD, t.as_ptr(), libc::RENAME_NOREPLACE)
    };
    if r == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}

/// The controlling terminal with echo disabled; restored on drop.
pub struct Tty {
    file: File,
    saved: libc::termios,
}

impl Tty {
    pub fn open_noecho() -> io::Result<Tty> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOCTTY)
            .open("/dev/tty")?;
        let fd = file.as_raw_fd();
        // SAFETY: fd is open for the lifetime of `file`; termios is plain data.
        unsafe {
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) != 0 {
                return Err(io::Error::last_os_error());
            }
            let saved = t;
            t.c_lflag &= !(libc::ECHO | libc::ECHOE | libc::ECHOK);
            t.c_lflag |= libc::ECHONL;
            if libc::tcsetattr(fd, libc::TCSAFLUSH, &t) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Tty { file, saved })
        }
    }

    /// Read one byte. EINTR caused by our signal handler surfaces as
    /// `ErrorKind::Interrupted`; spurious EINTR is retried.
    pub fn read_byte(&mut self) -> io::Result<Option<u8>> {
        let mut b = 0u8;
        loop {
            // SAFETY: reading one byte into a valid stack location.
            let r = unsafe { libc::read(self.file.as_raw_fd(), (&raw mut b).cast(), 1) };
            match r {
                1 => return Ok(Some(b)),
                0 => return Ok(None),
                _ => {
                    let e = io::Error::last_os_error();
                    if e.kind() == io::ErrorKind::Interrupted && !interrupted() {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }

    pub fn file(&mut self) -> &mut File {
        &mut self.file
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        // SAFETY: restoring the attributes we saved from this same fd.
        unsafe {
            libc::tcsetattr(self.file.as_raw_fd(), libc::TCSAFLUSH, &self.saved);
        }
    }
}
