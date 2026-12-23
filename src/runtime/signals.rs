use std::io;
use std::mem::{size_of, MaybeUninit};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicI32, Ordering};

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;

use crate::models::ecs::LifecycleActor;
use crate::runtime::sensors::ShutdownTrigger;

const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

static SIGNAL_PIPE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

#[repr(C)]
#[derive(Clone, Copy)]
struct RawSignalInfo {
    signo: libc::c_int,
    code: libc::c_int,
    pid: libc::pid_t,
    uid: libc::uid_t,
}

#[cfg(target_os = "linux")]
unsafe fn errno_ptr() -> *mut libc::c_int {
    // SAFETY: `__errno_location` returns a valid thread-local pointer to errno.
    unsafe { libc::__errno_location() }
}

#[cfg(not(target_os = "linux"))]
unsafe fn errno_ptr() -> *mut libc::c_int {
    // SAFETY: `__error` returns a valid thread-local pointer to errno.
    unsafe { libc::__error() }
}

#[cfg(target_os = "linux")]
unsafe fn extract_siginfo(info: *mut libc::siginfo_t) -> (libc::c_int, libc::pid_t, libc::uid_t) {
    // SAFETY: caller checked `info` is non-null and provided by the kernel SA_SIGINFO delivery.
    unsafe { ((*info).si_code, (*info).si_pid(), (*info).si_uid()) }
}

#[cfg(not(target_os = "linux"))]
unsafe fn extract_siginfo(info: *mut libc::siginfo_t) -> (libc::c_int, libc::pid_t, libc::uid_t) {
    // SAFETY: caller checked `info` is non-null and provided by the kernel SA_SIGINFO delivery.
    unsafe { ((*info).si_code, (*info).si_pid, (*info).si_uid) }
}

extern "C" fn handle_shutdown_signal(
    signo: libc::c_int,
    info: *mut libc::siginfo_t,
    _ucontext: *mut libc::c_void,
) {
    let fd = SIGNAL_PIPE_WRITE_FD.load(Ordering::Acquire);
    if fd < 0 {
        return;
    }

    let (code, pid, uid) = if info.is_null() {
        (0, 0, 0)
    } else {
        // SAFETY: `info` is non-null and comes from the kernel's SA_SIGINFO signal frame.
        unsafe { extract_siginfo(info) }
    };

    let payload = RawSignalInfo {
        signo,
        code,
        pid,
        uid,
    };

    // SAFETY: reading and restoring thread-local errno and calling `write` on a
    // non-blocking pipe fd are async-signal-safe per POSIX.
    unsafe {
        let err_ptr = errno_ptr();
        let saved_errno = *err_ptr;
        let _ = libc::write(
            fd,
            (&raw const payload).cast::<libc::c_void>(),
            size_of::<RawSignalInfo>(),
        );
        *err_ptr = saved_errno;
    }
}

fn configure_pipe_fd(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is a live file descriptor returned by `pipe(2)`.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is valid and `FD_CLOEXEC` is a valid F_SETFD flag.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is valid.
    let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is valid and `O_NONBLOCK` is a valid F_SETFL flag.
    if unsafe { libc::fcntl(fd, libc::F_SETFL, status | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn signal_name(signo: libc::c_int) -> &'static str {
    match signo {
        libc::SIGINT => "SIGINT",
        libc::SIGTERM => "SIGTERM",
        libc::SIGHUP => "SIGHUP",
        _ => "UNKNOWN",
    }
}

fn resolve_actor(raw: RawSignalInfo) -> Option<LifecycleActor> {
    if raw.pid <= 0 {
        return None;
    }
    // On Linux, user-space signal senders (`kill`, `tkill`, `tgkill`, `sigqueue`,
    // `pidfd_send_signal`) carry `si_code <= 0`, whereas kernel-generated signals
    // like `SI_KERNEL` (0x80) carry positive codes and no meaningful sender PID.
    #[cfg(target_os = "linux")]
    if raw.code > 0 {
        return None;
    }

    let pid = u32::try_from(raw.pid).ok()?;
    let uid = raw.uid;

    #[cfg(target_os = "linux")]
    let (executable, logon_id) = match crate::utils::query_process_details(pid) {
        Some(details) => (
            details.image,
            details
                .login_uid
                .filter(|id| *id != u32::MAX)
                .map(|id| id.to_string()),
        ),
        None => (None, None),
    };

    #[cfg(target_os = "macos")]
    let (executable, logon_id) = (crate::utils::process_image_path(pid), None);

    let user = crate::utils::lookup_username_by_uid(uid).or_else(|| Some(uid.to_string()));

    Some(LifecycleActor {
        pid: Some(u64::from(pid)),
        executable,
        user,
        uid: Some(uid.to_string()),
        logon_id,
    })
}

/// Register shutdown signals with `SA_SIGINFO` before announcing that the
/// runtime is ready, so stop alerts can identify the sending process and user.
pub(crate) struct ShutdownSignals {
    reader: AsyncFd<OwnedFd>,
    _writer: OwnedFd,
    write_raw: RawFd,
    previous: Vec<(libc::c_int, libc::sigaction)>,
}

impl ShutdownSignals {
    pub(crate) fn new() -> io::Result<Self> {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array for `pipe(2)`.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe(2)` succeeded and returned two newly opened owned descriptors.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: see above.
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        configure_pipe_fd(read_fd.as_raw_fd())?;
        configure_pipe_fd(write_fd.as_raw_fd())?;

        let write_raw = write_fd.as_raw_fd();
        SIGNAL_PIPE_WRITE_FD.store(write_raw, Ordering::Release);

        let mut previous = Vec::with_capacity(SIGNALS.len());
        for signo in SIGNALS {
            let mut action = MaybeUninit::<libc::sigaction>::zeroed();
            // SAFETY: initializing a `libc::sigaction` struct with `sigemptyset`
            // and registering an async-signal-safe `SA_SIGINFO` handler.
            let installed = unsafe {
                let ptr = action.as_mut_ptr();
                libc::sigemptyset(&raw mut (*ptr).sa_mask);
                (*ptr).sa_flags = libc::SA_SIGINFO | libc::SA_RESTART;
                (*ptr).sa_sigaction = handle_shutdown_signal as *const () as usize;
                let mut old = MaybeUninit::<libc::sigaction>::zeroed();
                if libc::sigaction(signo, ptr, old.as_mut_ptr()) != 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(old.assume_init())
                }
            };
            match installed {
                Ok(old) => previous.push((signo, old)),
                Err(err) => {
                    for (prev_signo, prev_action) in previous {
                        // SAFETY: restoring previously returned `sigaction` on rollback.
                        unsafe {
                            let _ = libc::sigaction(
                                prev_signo,
                                &raw const prev_action,
                                std::ptr::null_mut(),
                            );
                        }
                    }
                    let _ = SIGNAL_PIPE_WRITE_FD.compare_exchange(
                        write_raw,
                        -1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                    return Err(err);
                }
            }
        }

        // SAFETY: `read_fd` is an owned file descriptor that remains open and
        // unchanged for the entire lifetime of `AsyncFd`.
        let reader = unsafe { AsyncFd::register_with_interest(read_fd, Interest::READABLE)? };
        Ok(Self {
            reader,
            _writer: write_fd,
            write_raw,
            previous,
        })
    }

    pub(crate) async fn recv(&mut self) -> Option<ShutdownTrigger> {
        let mut buf = [0u8; size_of::<RawSignalInfo>()];
        let mut filled = 0usize;
        while filled < buf.len() {
            let mut guard = self.reader.readable().await.ok()?;
            let result = guard.try_io(|inner| {
                // SAFETY: `inner.as_raw_fd()` is our live pipe read descriptor and
                // `buf[filled..]` is a valid writable slice.
                let n = unsafe {
                    libc::read(
                        inner.as_raw_fd(),
                        buf[filled..].as_mut_ptr().cast::<libc::c_void>(),
                        buf.len() - filled,
                    )
                };
                if n < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(n as usize)
                }
            });
            match result {
                Ok(Ok(0)) => return None,
                Ok(Ok(n)) => filled += n,
                Ok(Err(_)) => return None,
                Err(_would_block) => continue,
            }
        }

        // SAFETY: `RawSignalInfo` is `#[repr(C)]` plain integers and `buf` was
        // filled with exact `size_of::<RawSignalInfo>()` bytes from the pipe.
        let raw = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast::<RawSignalInfo>()) };
        Some(ShutdownTrigger {
            label: signal_name(raw.signo).to_string(),
            stopped_by: resolve_actor(raw),
        })
    }

    /// Wait for the first shutdown signal, as the runners expect.
    pub(crate) fn wait(mut self) -> crate::runtime::sensors::ShutdownFuture {
        Box::pin(async move { self.recv().await })
    }
}

impl Drop for ShutdownSignals {
    fn drop(&mut self) {
        let _ = SIGNAL_PIPE_WRITE_FD.compare_exchange(
            self.write_raw,
            -1,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        for (signo, prev) in &self.previous {
            // SAFETY: restoring the exact `sigaction` saved when installing our handler.
            unsafe {
                let _ = libc::sigaction(*signo, prev, std::ptr::null_mut());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn captures_signal_sender_pid_and_user() {
        let mut signals = ShutdownSignals::new().expect("install signal handlers");
        let self_pid = std::process::id();
        // SAFETY: sending SIGTERM to our own process while our handler is installed.
        let rc = unsafe { libc::kill(self_pid as libc::pid_t, libc::SIGTERM) };
        assert_eq!(rc, 0);

        let trigger = tokio::time::timeout(std::time::Duration::from_secs(2), signals.recv())
            .await
            .expect("signal delivered in time")
            .expect("signal trigger present");

        assert_eq!(trigger.label, "SIGTERM");
        let actor = trigger.stopped_by.expect("sender identity captured");
        assert_eq!(actor.pid, Some(u64::from(self_pid)));
        assert!(actor.user.is_some());
        assert!(actor.uid.is_some());
        assert!(actor.executable.is_some());
    }
}
