//! Live check of process access events; run through tests/ebpf_live_tests.sh.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::ffi::CString;
use std::io;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use rustinel::models::{EventCategory, EventFields};
use rustinel::normalizer::Normalizer;
use rustinel::sensor::linux::ebpf::EbpfSensor;
use rustinel::sensor::Sensor;
use rustinel::state::HostState;

/// Kills the target even when an assertion fails.
struct Target(Child);

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Reach into `target` in every way that is reported, and into `other` in one
/// that is not.
///
/// # Safety
///
/// Runs in a forked child: only raw system calls, no allocation, no unwinding.
unsafe fn access(target: libc::pid_t, mem: &CString, stack: &CString, other_stack: &CString) {
    let mut byte = 0u8;
    let local = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    // Not mapped in the target. The kernel checks the access first, so the
    // copy fails and the event is still there.
    let remote = libc::iovec {
        iov_base: std::ptr::without_provenance_mut(8),
        iov_len: 1,
    };
    // SAFETY: the vectors describe one valid local byte, and both paths are
    // NUL-terminated.
    unsafe {
        // `stack` first, while the thread has noted nothing.
        let fd = libc::open(stack.as_ptr(), libc::O_RDONLY);
        libc::read(fd, (&mut byte as *mut u8).cast(), 1);
        for _ in 0..50 {
            libc::process_vm_readv(target, &local, 1, &remote, 1, 0);
        }
        // An empty region in front must not hide the address of the real one.
        let decoy = libc::iovec {
            iov_base: std::ptr::without_provenance_mut(16),
            iov_len: 0,
        };
        let remotes = [decoy, remote];
        libc::process_vm_writev(target, &local, 1, remotes.as_ptr(), 2, 0);
        libc::open(mem.as_ptr(), libc::O_RDONLY);
        libc::open(mem.as_ptr(), libc::O_RDWR);
        let pidfd = libc::syscall(libc::SYS_pidfd_open, target, 0);
        libc::syscall(libc::SYS_pidfd_getfd, pidfd, 0, 0);
        // A kernel thread has no memory, so this open fails before the access
        // check. It must not lend its name to the read that follows.
        libc::open(c"/proc/2/mem".as_ptr(), libc::O_RDONLY);
        let fd = libc::open(other_stack.as_ptr(), libc::O_RDONLY);
        libc::read(fd, (&mut byte as *mut u8).cast(), 1);
        let child = libc::fork();
        if child == 0 {
            libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0);
            libc::_exit(0);
        }
        libc::waitpid(child, std::ptr::null_mut(), 0);
        libc::ptrace(libc::PTRACE_SEIZE, target, 0, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_process_access_names_the_operation_once() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
    let host = Arc::new(HostState::default());
    let sensor = EbpfSensor::with_host_state(Arc::clone(&host));
    let normalizer = Normalizer::new(host);
    let (tx, mut events) = tokio::sync::mpsc::channel(65_536);
    sensor.start(tx).unwrap();

    let target = Target(Command::new("sleep").arg("60").spawn().unwrap());
    let target_pid = target.0.id();
    let image = std::fs::read_link(format!("/proc/{target_pid}/exe")).unwrap();
    let mem = CString::new(format!("/proc/{target_pid}/mem")).unwrap();
    let stack = CString::new(format!("/proc/{target_pid}/stack")).unwrap();

    let other = Target(Command::new("sleep").arg("60").spawn().unwrap());
    let other_stack = CString::new(format!("/proc/{}/stack", other.0.id())).unwrap();

    // The sensor's own accesses are not reported, so another process makes them.
    // SAFETY: the child only makes raw system calls and exits.
    let source = unsafe { libc::fork() };
    assert!(source >= 0, "fork: {}", io::Error::last_os_error());
    if source == 0 {
        // SAFETY: this is the forked child, and `_exit` runs no destructors.
        unsafe {
            access(target_pid as libc::pid_t, &mem, &stack, &other_stack);
            libc::_exit(0);
        }
    }

    let mut seen = BTreeMap::<String, usize>::new();
    // `ptrace_seize` is the last access; events of one process stay in order.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !seen.contains_key("ptrace_seize") {
            let raw = events.recv().await.expect("sensor stopped");
            // Process events feed the cache that resolves the images.
            let Some(event) = normalizer.normalize(&raw) else {
                continue;
            };
            if event.category != EventCategory::ProcessAccess || raw.pid != Some(source as u32) {
                continue;
            }
            let access = event.get_field("DesiredAccess").unwrap_or("unnamed");
            // That one's target is the child the source forked.
            if access != "ptrace_traceme" {
                assert_eq!(
                    event.get_field("TargetProcessId"),
                    Some(target_pid.to_string().as_str()),
                    "{access}"
                );
                assert_eq!(event.get_field("TargetImage"), image.to_str());
            }
            assert_eq!(event.get_field("SourceUser"), Some("root"));
            assert_eq!(event.get_field("AccessOutcome"), Some("success"));
            let EventFields::ProcessAccess(fields) = &event.fields else {
                panic!("{:?}", event.fields);
            };
            let range = (
                fields.target_address.as_deref(),
                fields.requested_bytes,
                fields.region_count,
            );
            let expected = match access {
                "process_vm_readv" => (Some("0x8"), Some(1), Some(1)),
                "process_vm_writev" => (Some("0x8"), Some(1), Some(2)),
                _ => (None, None, None),
            };
            assert_eq!(range, expected, "{access}");
            *seen.entry(access.to_string()).or_default() += 1;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing accesses, saw {seen:?}"));
    sensor.shutdown();
    let mut status = 0;
    // SAFETY: `source` is this process's child and `status` a valid pointer.
    let reaped = unsafe { libc::waitpid(source, &mut status, 0) };
    assert_eq!(reaped, source, "waitpid: {}", io::Error::last_os_error());

    // Each once: fifty reads are one event, and `stack` is none.
    let expected = [
        "pidfd_getfd",
        "proc_mem_read",
        "proc_mem_write",
        "process_vm_readv",
        "process_vm_writev",
        "ptrace_seize",
        "ptrace_traceme",
    ];
    assert_eq!(
        seen,
        expected.map(|access| (access.to_string(), 1)).into(),
        "each access is reported once"
    );
}

/// An unprivileged process tries to reach into one that belongs to root. The
/// kernel refuses it by user ID, before it asks any security module.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_refused_process_access_is_reported_once() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
    let host = Arc::new(HostState::default());
    let sensor = EbpfSensor::with_host_state(Arc::clone(&host));
    let normalizer = Normalizer::new(host);
    let (tx, mut events) = tokio::sync::mpsc::channel(65_536);
    sensor.start(tx).unwrap();

    let target = Target(Command::new("sleep").arg("60").spawn().unwrap());
    let target_pid = target.0.id();
    let maps = CString::new(format!("/proc/{target_pid}/maps")).unwrap();

    // SAFETY: the child only makes raw system calls and exits.
    let source = unsafe { libc::fork() };
    assert!(source >= 0, "fork: {}", io::Error::last_os_error());
    if source == 0 {
        // SAFETY: this is the forked child, and `_exit` runs no destructors.
        unsafe { libc::_exit(refused(target_pid as libc::pid_t, &maps)) };
    }

    let mut seen = BTreeMap::<String, usize>::new();
    // `process_vm_writev` is the last attempt.
    tokio::time::timeout(Duration::from_secs(10), async {
        while !seen.contains_key("process_vm_writev") {
            let raw = events.recv().await.expect("sensor stopped");
            let Some(event) = normalizer.normalize(&raw) else {
                continue;
            };
            if event.category != EventCategory::ProcessAccess || raw.pid != Some(source as u32) {
                continue;
            }
            let access = event.get_field("DesiredAccess").unwrap_or("unnamed");
            assert_eq!(
                event.get_field("TargetProcessId"),
                Some(target_pid.to_string().as_str()),
                "{access}"
            );
            assert_eq!(event.get_field("AccessOutcome"), Some("failure"));
            assert_eq!(event.get_field("ReturnCode"), Some("1"), "{access}");
            assert_ne!(event.get_field("SourceUser"), Some("root"), "{access}");
            *seen.entry(access.to_string()).or_default() += 1;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("missing attempts, saw {seen:?}"));
    sensor.shutdown();
    let mut status = 0;
    // SAFETY: `source` is this process's child and `status` a valid pointer.
    let reaped = unsafe { libc::waitpid(source, &mut status, 0) };
    assert_eq!(reaped, source, "waitpid: {}", io::Error::last_os_error());
    assert_eq!(status, 0, "the kernel allowed an access, or setup failed");

    // Each once, and the read-mode check of `maps` not at all.
    let expected = [
        "pidfd_getfd",
        "process_vm_readv",
        "process_vm_writev",
        "ptrace_attach",
        "ptrace_seize",
    ];
    assert_eq!(
        seen,
        expected.map(|access| (access.to_string(), 1)).into(),
        "each refused access is reported once"
    );
}

/// Become `nobody` and try every way into `target`. Returns 0 when the kernel
/// refused them all.
///
/// # Safety
///
/// Runs in a forked child: only raw system calls, no allocation, no unwinding.
unsafe fn refused(target: libc::pid_t, maps: &CString) -> libc::c_int {
    let mut byte = 0u8;
    let local = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let remote = libc::iovec {
        iov_base: std::ptr::without_provenance_mut(8),
        iov_len: 1,
    };
    // SAFETY: the vectors describe one valid local byte, and the path is
    // NUL-terminated.
    unsafe {
        if libc::setresgid(65534, 65534, 65534) != 0 || libc::setresuid(65534, 65534, 65534) != 0 {
            return 1;
        }
        libc::open(maps.as_ptr(), libc::O_RDONLY);
        let mut allowed = libc::ptrace(libc::PTRACE_ATTACH, target, 0, 0) == 0;
        allowed |= libc::ptrace(libc::PTRACE_SEIZE, target, 0, 0) == 0;
        let pidfd = libc::syscall(libc::SYS_pidfd_open, target, 0);
        allowed |= libc::syscall(libc::SYS_pidfd_getfd, pidfd, 0, 0) >= 0;
        for _ in 0..50 {
            allowed |= libc::process_vm_readv(target, &local, 1, &remote, 1, 0) >= 0;
        }
        allowed |= libc::process_vm_writev(target, &local, 1, &remote, 1, 0) >= 0;
        libc::c_int::from(allowed) * 2
    }
}
