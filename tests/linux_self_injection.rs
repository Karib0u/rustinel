//! Live check of process tampering events; run through tests/ebpf_live_tests.sh.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rustinel::models::{EventCategory, EventFields};
use rustinel::normalizer::Normalizer;
use rustinel::sensor::linux::ebpf::EbpfSensor;
use rustinel::sensor::Sensor;
use rustinel::state::HostState;

const R: i32 = libc::PROT_READ;
const W: i32 = libc::PROT_WRITE;
const X: i32 = libc::PROT_EXEC;
/// Set for the helper process, which is this test program started again.
const HELPER: &str = "RUSTINEL_TEST_SELF_INJECTION";

/// 4 KiB on x86-64, but up to 64 KiB on arm64.
fn page_size() -> usize {
    // SAFETY: sysconf only reads a constant of the running system.
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

fn memfd() -> File {
    // SAFETY: the name is NUL-terminated, and the descriptor is new and owned
    // by nobody else. It has to survive `exec`, so no MFD_CLOEXEC.
    unsafe {
        let fd = libc::memfd_create(c"live".as_ptr(), 0);
        assert!(fd >= 0, "memfd_create: {}", io::Error::last_os_error());
        File::from_raw_fd(fd)
    }
}

/// Map one page: new memory, or the start of `file`.
fn map(prot: i32, file: Option<&File>) -> *mut u8 {
    let (flags, fd) = match file {
        Some(file) => (libc::MAP_PRIVATE, file.as_raw_fd()),
        None => (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1),
    };
    // SAFETY: a new mapping at an address the kernel chooses.
    let page = unsafe { libc::mmap(std::ptr::null_mut(), page_size(), prot, flags, fd, 0) };
    assert_ne!(
        page,
        libc::MAP_FAILED,
        "mmap: {}",
        io::Error::last_os_error()
    );
    page.cast()
}

fn protect(page: *mut u8, prot: i32) {
    // SAFETY: only called for whole pages that no other code relies on, or
    // that keep every right they had.
    let result = unsafe { libc::mprotect(page.cast(), page_size(), prot) };
    assert_eq!(result, 0, "mprotect: {}", io::Error::last_os_error());
}

/// The last page of the main thread's stack.
fn stack_page() -> *mut u8 {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let line = maps.lines().find(|line| line.ends_with("[stack]")).unwrap();
    let end = line.split(['-', ' ']).nth(1).unwrap();
    std::ptr::with_exposed_provenance_mut(usize::from_str_radix(end, 16).unwrap() - page_size())
}

/// Not a test of its own: makes each kind of memory executable, in the process
/// that the live test starts and watches.
#[test]
#[ignore = "helper process of the live test"]
fn helper_makes_its_memory_executable() {
    if std::env::var_os(HELPER).is_none() {
        return;
    }
    let program = File::open("/proc/self/exe").unwrap();

    // Not reported: a program file mapped the normal way, and asking again for
    // a right the memory already has.
    let normal = map(R | X, Some(&program));
    protect(normal, R | X);

    let plain = map(R | W, None);
    for _ in 0..50 {
        protect(plain, R | X);
        protect(plain, R | W);
    }

    // SAFETY: grows the heap by whole pages that the allocator never saw.
    let heap = unsafe {
        let end = libc::syscall(libc::SYS_brk, 0) as usize;
        let page = end.next_multiple_of(page_size());
        let grown = libc::syscall(libc::SYS_brk, page + 2 * page_size()) as usize;
        assert_eq!(grown, page + 2 * page_size(), "brk");
        std::ptr::with_exposed_provenance_mut(page)
    };
    protect(heap, R | X);
    protect(stack_page(), R | W | X);

    let changed = map(R | W, Some(&program));
    // SAFETY: a private, writable page of our own.
    unsafe { changed.write_volatile(1) };
    protect(changed, R | X);
    protect(map(R, Some(&program)), R | X);

    let file = memfd();
    file.set_len(page_size() as u64).unwrap();
    map(R | X, Some(&file));
    // Last, so the live test knows when it has seen everything.
    map(R | W | X, None);
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_memory_made_executable_is_reported_once_per_kind() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
    let host = Arc::new(HostState::default());
    let sensor = EbpfSensor::with_host_state(Arc::clone(&host));
    let normalizer = Normalizer::new(host);
    let (tx, mut events) = tokio::sync::mpsc::channel(65_536);
    sensor.start(tx).unwrap();

    // The kernel maps a program that runs from a memfd as well. The process
    // event reports that one.
    let mut program = memfd();
    program
        .write_all(&std::fs::read("/bin/true").unwrap())
        .unwrap();
    let mut fileless = Command::new(format!("/proc/self/fd/{}", program.as_raw_fd()))
        .spawn()
        .unwrap();
    let fileless_pid = fileless.id();
    assert!(fileless.wait().unwrap().success());

    let image = std::env::current_exe().unwrap();
    let mut helper = Command::new(&image)
        .args(["--ignored", "--exact", "helper_makes_its_memory_executable"])
        .env(HELPER, "1")
        .spawn()
        .unwrap();
    let helper_pid = helper.id();

    let mut seen = BTreeMap::<[String; 3], usize>::new();
    let last = ["anonymous", "rwx", "mmap"].map(str::to_string);
    let waited = tokio::time::timeout(Duration::from_secs(10), async {
        while !seen.contains_key(&last) {
            let raw = events.recv().await.expect("sensor stopped");
            // Process events feed the cache that resolves the image.
            let Some(event) = normalizer.normalize(&raw) else {
                continue;
            };
            if event.category != EventCategory::ProcessTampering {
                continue;
            }
            assert_ne!(raw.pid, Some(fileless_pid), "{:?}", event.fields);
            if raw.pid != Some(helper_pid) {
                continue;
            }
            assert_eq!(event.get_field("Image"), image.to_str());
            assert_eq!(event.get_field("User"), Some("root"));
            let EventFields::ProcessTampering(fields) = &event.fields else {
                panic!("{:?}", event.fields);
            };
            let change = ["MemoryType", "MemoryProtection", "Operation"]
                .map(|field| event.get_field(field).unwrap_or("missing").to_string());
            // The kernel has not placed a new mapping when the probe runs.
            let placed = change[2] == "mprotect";
            assert_eq!(fields.memory.memory_address.is_some(), placed, "{change:?}");
            assert_eq!(fields.memory.memory_size.is_some(), placed, "{change:?}");
            *seen.entry(change).or_default() += 1;
        }
    })
    .await;
    sensor.shutdown();
    let status = helper.wait().unwrap();
    assert!(status.success(), "helper: {status}");
    assert!(waited.is_ok(), "missing changes, saw {seen:?}");

    // Each once: fifty changes of the same kind are one event.
    let expected = [
        ["anonymous", "r-x", "mprotect"],
        ["heap", "r-x", "mprotect"],
        ["stack", "rwx", "mprotect"],
        ["modified_file", "r-x", "mprotect"],
        ["file", "r-x", "mprotect"],
        ["memfd", "r-x", "mmap"],
        ["anonymous", "rwx", "mmap"],
    ];
    assert_eq!(
        seen,
        expected
            .map(|change| (change.map(str::to_string), 1))
            .into_iter()
            .collect()
    );
}
