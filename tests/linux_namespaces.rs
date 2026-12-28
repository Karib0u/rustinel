//! Live check of namespace change events; run through tests/ebpf_live_tests.sh.
#![cfg(target_os = "linux")]

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use rustinel::models::{EventFields, NamespaceChangeFields, NormalizedEvent};
use rustinel::normalizer::Normalizer;
use rustinel::sensor::linux::ebpf::EbpfSensor;
use rustinel::sensor::{RawEvent, Sensor};
use rustinel::state::HostState;
use tokio::sync::mpsc::Receiver;

const USER_AND_NET: i32 = libc::CLONE_NEWUSER | libc::CLONE_NEWNET;
const IPC_AND_UTS: i32 = libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
const NOBODY: libc::uid_t = 65534;

struct Watch {
    sensor: EbpfSensor,
    normalizer: Normalizer,
    events: Receiver<RawEvent>,
}

impl Watch {
    fn start() -> Self {
        // SAFETY: geteuid takes no arguments and cannot fail.
        assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
        let host = Arc::new(HostState::default());
        let sensor = EbpfSensor::with_host_state(Arc::clone(&host));
        let (tx, events) = tokio::sync::mpsc::channel(65_536);
        sensor.start(tx).unwrap();
        Self {
            sensor,
            normalizer: Normalizer::new(host),
            events,
        }
    }

    /// The namespace changes for which `wanted` holds, up to and including the
    /// first one for which `last` does.
    async fn until(
        &mut self,
        wanted: impl Fn(&NormalizedEvent, &NamespaceChangeFields) -> bool,
        last: impl Fn(&NamespaceChangeFields) -> bool,
    ) -> Vec<NamespaceChangeFields> {
        let mut seen = Vec::new();
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let raw = self.events.recv().await.expect("sensor stopped");
                // Process events feed the caches, so every event goes through.
                let Some(event) = self.normalizer.normalize(&raw) else {
                    continue;
                };
                let EventFields::NamespaceChange(fields) = &event.fields else {
                    continue;
                };
                if wanted(&event, fields) {
                    seen.push(fields.clone());
                    if last(fields) {
                        return;
                    }
                }
            }
        })
        .await;
        assert!(waited.is_ok(), "missing changes, saw {seen:#?}");
        seen
    }

    async fn of_process(
        &mut self,
        pid: u32,
        last: impl Fn(&NamespaceChangeFields) -> bool,
    ) -> Vec<NamespaceChangeFields> {
        let pid = pid.to_string();
        self.until(|_, fields| fields.process_id.as_ref() == Some(&pid), last)
            .await
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.sensor.shutdown();
    }
}

/// Run `calls` in a new process with one thread, which some of these system
/// calls insist on. `calls` runs between `fork` and `exec` and may only make
/// system calls.
fn in_child(calls: impl FnMut() -> io::Result<()> + Send + Sync + 'static) -> Child {
    let mut command = Command::new("/bin/true");
    // SAFETY: every caller in this file passes a closure of plain system calls.
    unsafe { command.pre_exec(calls) };
    command.spawn().unwrap()
}

fn checked(result: libc::c_long) -> io::Result<()> {
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn refused(result: libc::c_int) -> io::Result<()> {
    if result == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
        return Ok(());
    }
    Err(io::Error::from_raw_os_error(libc::EPROTO))
}

/// Finish a `clone`: the new process ends at once, the caller waits for it.
fn reap(child: libc::c_long) -> io::Result<()> {
    checked(child)?;
    if child == 0 {
        // SAFETY: ends the new process without running anything of its parent.
        unsafe { libc::_exit(0) };
    }
    // SAFETY: waits for a child of this process, without a status pointer.
    checked(unsafe { libc::waitpid(child as i32, std::ptr::null_mut(), 0) }.into())
}

fn summary(fields: &NamespaceChangeFields) -> (&str, String, String, &str) {
    let change = &fields.change;
    (
        &change.operation,
        change.namespace_types.join("+"),
        change.host_namespaces.join("+"),
        &change.return_code,
    )
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_setns_names_the_host_and_repeats_are_dropped() {
    let mut watch = Watch::start();
    let host = File::open("/proc/1/ns/mnt").unwrap();
    let mut child = in_child(move || {
        let host = host.as_raw_fd();
        // SAFETY: system calls on a descriptor that the closure owns.
        unsafe {
            for flags in [0, libc::CLONE_NEWNS, 0] {
                checked(libc::unshare(libc::CLONE_NEWNS).into())?;
                checked(libc::setns(host, flags).into())?;
            }
            // Already there, and no namespace at all.
            checked(libc::setns(host, 0).into())?;
            checked(libc::unshare(libc::CLONE_FILES | libc::CLONE_FS).into())?;
            checked(libc::setresuid(NOBODY, NOBODY, NOBODY).into())?;
            refused(libc::unshare(libc::CLONE_NEWNS))?;
            refused(libc::setns(host, 0))
        }
    });
    let seen = watch
        .of_process(child.id(), |fields| {
            fields.change.operation == "setns" && fields.change.return_code != "0"
        })
        .await;
    assert!(child.wait().unwrap().success());

    let none = String::new;
    let mnt = || "mnt".to_string();
    assert_eq!(
        seen.iter().map(summary).collect::<Vec<_>>(),
        [
            ("unshare", mnt(), none(), "0"),
            ("setns", mnt(), mnt(), "0"),
            ("unshare", mnt(), none(), "1"),
            ("setns", none(), none(), "1"),
        ]
    );
    // The new namespace is the one that is left again.
    assert_eq!(seen[0].change.new_ids, seen[1].change.old_ids);
    assert_eq!(seen[0].change.old_ids, seen[1].change.new_ids);
    assert_eq!(seen[1].effective_user_id.as_deref(), Some("0"));
    assert_eq!(seen[3].effective_user_id.as_deref(), Some("65534"));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_new_namespaces_are_reported_for_clone_and_unshare() {
    let mut watch = Watch::start();
    let mut child = in_child(|| {
        // SAFETY: `clone` and `clone3` without shared memory or a new stack
        // behave like `fork`; the new processes end at once.
        unsafe {
            // An ordinary child is not reported.
            reap(libc::fork().into())?;
            for _ in 0..3 {
                let flags = USER_AND_NET | libc::SIGCHLD;
                reap(libc::syscall(libc::SYS_clone, flags, 0, 0, 0, 0))?;
            }
            // flags, pidfd, child_tid, parent_tid, exit_signal, stack, ...
            let mut args = [0u64; 8];
            args[0] = IPC_AND_UTS as u64;
            args[4] = libc::SIGCHLD as u64;
            reap(libc::syscall(
                libc::SYS_clone3,
                args.as_ptr(),
                size_of_val(&args),
            ))?;
            checked(libc::unshare(USER_AND_NET).into())
        }
    });
    let seen = watch
        .of_process(child.id(), |fields| fields.change.operation == "unshare")
        .await;
    assert!(child.wait().unwrap().success());

    assert_eq!(
        seen.iter().map(summary).collect::<Vec<_>>(),
        [
            ("clone", "net+user".to_string(), String::new(), "0"),
            ("clone", "ipc+uts".to_string(), String::new(), "0"),
            ("unshare", "net+user".to_string(), String::new(), "0"),
        ]
    );
}

/// A running container, removed at the end.
struct Container(String);

impl Container {
    fn start(options: &[&str]) -> Self {
        let started = Command::new("docker")
            .args(["run", "-d"])
            .args(options)
            .args(["docker.io/library/alpine:3.20", "sleep", "600"])
            .stderr(Stdio::inherit())
            .output()
            .unwrap();
        assert!(started.status.success(), "docker run failed");
        Self(String::from_utf8(started.stdout).unwrap().trim().into())
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// falco#974: a privileged container that shares the host's PID namespace needs
/// nothing but `nsenter` to get out.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, docker, kernel BTF, and a built eBPF object"]
async fn live_escape_from_a_container_is_reported_with_its_id() {
    let container = Container::start(&["--privileged", "--pid=host"]);

    let mut watch = Watch::start();
    let mut escape = Command::new("docker")
        .args(["exec", &container.0])
        .args(["nsenter", "--mount=/proc/1/ns/mnt", "/bin/true"])
        .spawn()
        .unwrap();
    // The container runtime changes namespaces too, under its own name.
    let seen = watch
        .until(
            |event, _| event.process_name.as_deref() == Some("nsenter"),
            |_| true,
        )
        .await;
    assert!(escape.wait().unwrap().success());
    assert_eq!(
        summary(&seen[0]),
        ("setns", "mnt".to_string(), "mnt".to_string(), "0")
    );
    assert_eq!(seen[0].container.container_id.as_ref(), Some(&container.0));
}

/// Docker's default seccomp filter blocks these calls before the kernel runs
/// them, so the entry hook never sees them.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, docker, kernel BTF, and a built eBPF object"]
async fn live_calls_blocked_by_seccomp_are_reported() {
    let container = Container::start(&[]);
    let mut watch = Watch::start();
    for (command, operation) in [
        (&["unshare", "-U", "-r", "-n", "true"][..], "unshare"),
        (&["nsenter", "-t", "1", "-m", "true"], "setns"),
    ] {
        let status = Command::new("docker")
            .args(["exec", &container.0])
            .args(command)
            .status()
            .unwrap();
        assert!(!status.success(), "{operation} was not blocked");
        let seen = watch
            .until(
                |event, _| event.process_name.as_deref() == Some(command[0]),
                |_| true,
            )
            .await;
        // The filter ends the call before its arguments can be read.
        assert_eq!(
            summary(&seen[0]),
            (operation, String::new(), String::new(), "1")
        );
        assert_eq!(seen[0].container.container_id.as_ref(), Some(&container.0));
    }
}

/// 32-bit system calls skip the tracepoints and have probes of their own.
#[cfg(target_arch = "x86_64")]
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_32_bit_calls_are_reported() {
    // From arch/x86/entry/syscalls/syscall_32.tbl.
    const UNSHARE: i32 = 310;
    const SETNS: i32 = 346;

    /// # Safety
    /// The call must not take a pointer.
    unsafe fn call(number: i32, first: i32, second: i32) -> io::Result<()> {
        let result: i32;
        // LLVM keeps `rbx` for itself, so it is swapped in and out.
        std::arch::asm!(
            "xchg rbx, {first}",
            "int 0x80",
            "xchg rbx, {first}",
            first = inout(reg) i64::from(first) => _,
            inlateout("eax") number => result,
            in("ecx") second,
            out("r8") _, out("r9") _, out("r10") _, out("r11") _,
        );
        if result < 0 {
            return Err(io::Error::from_raw_os_error(-result));
        }
        Ok(())
    }

    let symbols = std::fs::read_to_string("/proc/kallsyms").unwrap();
    if !symbols
        .lines()
        .any(|line| line.ends_with(" __ia32_sys_unshare"))
    {
        eprintln!("RUSTINEL_TEST_SKIPPED live_32_bit_calls_are_reported: no IA32 emulation");
        return;
    }
    let mut watch = Watch::start();
    let host = File::open("/proc/1/ns/mnt").unwrap();
    let mut child = in_child(move || {
        // SAFETY: neither call takes a pointer.
        unsafe {
            call(UNSHARE, libc::CLONE_NEWNS, 0)?;
            call(SETNS, host.as_raw_fd(), libc::CLONE_NEWNS)
        }
    });
    let seen = watch
        .of_process(child.id(), |fields| fields.change.operation == "setns")
        .await;
    assert!(child.wait().unwrap().success());
    assert_eq!(
        seen.iter().map(summary).collect::<Vec<_>>(),
        [
            ("unshare", "mnt".to_string(), String::new(), "0"),
            ("setns", "mnt".to_string(), "mnt".to_string(), "0"),
        ]
    );
}
