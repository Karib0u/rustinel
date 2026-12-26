//! Live check of kernel module load events. Loads an unused in-tree module and
//! unloads it again; run through tests/ebpf_live_tests.sh.
#![cfg(target_os = "linux")]

use std::ffi::CString;
use std::io;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use rustinel::models::{EventCategory, NormalizedEvent};
use rustinel::normalizer::Normalizer;
use rustinel::sensor::linux::ebpf::EbpfSensor;
use rustinel::sensor::{RawEvent, Sensor};
use rustinel::state::HostState;
use tokio::sync::mpsc::Receiver;

/// Modules that change nothing on the host when loaded with these parameters.
const CANDIDATES: [(&str, &str); 3] = [
    ("nlmon", ""),
    ("dummy", "numdummies=0"),
    ("ifb", "numifbs=0"),
];

struct Module {
    name: &'static str,
    parameters: CString,
    bytes: Vec<u8>,
}

/// Unloads the module even when an assertion fails.
struct Loaded(&'static str);

impl Drop for Loaded {
    fn drop(&mut self) {
        let name = CString::new(self.0).unwrap();
        // SAFETY: `name` is NUL-terminated and outlives the call.
        unsafe { libc::syscall(libc::SYS_delete_module, name.as_ptr(), libc::O_NONBLOCK) };
    }
}

fn is_loaded(name: &str) -> bool {
    Path::new("/sys/module").join(name).exists()
}

fn read_module(path: &str) -> Option<Vec<u8>> {
    let decompress = |tool: &str| {
        let output = Command::new(tool).args(["-dc", path]).output().ok()?;
        output.status.success().then_some(output.stdout)
    };
    match Path::new(path).extension()?.to_str()? {
        "zst" => decompress("zstd"),
        "xz" => decompress("xz"),
        "gz" => decompress("gzip"),
        _ => std::fs::read(path).ok(),
    }
}

fn unused_module() -> Module {
    for (name, parameters) in CANDIDATES {
        if is_loaded(name) {
            continue;
        }
        let Ok(output) = Command::new("modinfo").args(["-n", name]).output() else {
            continue;
        };
        let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if let Some(bytes) = read_module(&path) {
            return Module {
                name,
                parameters: CString::new(parameters).unwrap(),
                bytes,
            };
        }
    }
    panic!("none of {CANDIDATES:?} is available and unloaded on this kernel");
}

fn check(result: libc::c_long) {
    assert_eq!(result, 0, "{}", io::Error::last_os_error());
}

async fn next_load(events: &mut Receiver<RawEvent>, normalizer: &Normalizer) -> NormalizedEvent {
    let own = Some(std::process::id());
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let event = events.recv().await.expect("sensor stopped");
            if event.category() == EventCategory::DriverLoad && event.pid == own {
                return normalizer.normalize(&event).unwrap();
            }
        }
    })
    .await
    .expect("no module load event")
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, a built eBPF object, and an unused module"]
async fn live_module_loads_name_their_source() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
    let module = unused_module();
    let host = Arc::new(HostState::default());
    let sensor = EbpfSensor::with_host_state(Arc::clone(&host));
    let normalizer = Normalizer::new(host);
    let (tx, mut events) = tokio::sync::mpsc::channel(65_536);
    sensor.start(tx).unwrap();

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("renamed.ko");
    std::fs::write(&path, &module.bytes).unwrap();

    // From a file, under a name that differs from the module's own.
    {
        let file = std::fs::File::open(&path).unwrap();
        // SAFETY: the descriptor is open and the parameters are NUL-terminated.
        check(unsafe {
            libc::syscall(
                libc::SYS_finit_module,
                file.as_raw_fd(),
                module.parameters.as_ptr(),
                0,
            )
        });
        let _loaded = Loaded(module.name);
        let event = next_load(&mut events, &normalizer).await;
        assert_eq!(event.get_field("ImageLoaded"), path.to_str());
        assert_eq!(event.get_field("ModuleName"), Some(module.name));
        assert_eq!(event.get_field("ModuleSource"), Some("file"));
        assert_eq!(event.get_field("User"), Some("root"));
    }
    assert!(!is_loaded(module.name), "module did not unload");

    // From a memfd, which is a file without a path.
    {
        // SAFETY: the name is NUL-terminated.
        let fd = unsafe { libc::memfd_create(c"rustinel-module".as_ptr(), 0) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: `fd` was just created and has no other owner.
        let mut memfd = unsafe { std::fs::File::from_raw_fd(fd) };
        memfd.write_all(&module.bytes).unwrap();
        // finit_module refuses a file that is open for writing.
        let file = std::fs::File::open(format!("/proc/self/fd/{fd}")).unwrap();
        drop(memfd);
        // SAFETY: as above.
        check(unsafe {
            libc::syscall(
                libc::SYS_finit_module,
                file.as_raw_fd(),
                module.parameters.as_ptr(),
                0,
            )
        });
        let _loaded = Loaded(module.name);
        let event = next_load(&mut events, &normalizer).await;
        assert_eq!(
            event.get_field("ImageLoaded"),
            Some("memfd:rustinel-module")
        );
        assert_eq!(event.get_field("ModuleName"), Some(module.name));
        assert_eq!(event.get_field("ModuleSource"), Some("memfd"));
    }
    assert!(!is_loaded(module.name), "module did not unload");

    // Refused: no event, and its path must not leak into the next load.
    let junk = directory.path().join("junk.ko");
    std::fs::write(&junk, b"not a module").unwrap();
    let file = std::fs::File::open(&junk).unwrap();
    // SAFETY: as above.
    let refused = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            file.as_raw_fd(),
            module.parameters.as_ptr(),
            0,
        )
    };
    assert_eq!(refused, -1, "the kernel accepted a file that is no module");

    // From memory.
    // SAFETY: the buffer is valid for its length, the parameters NUL-terminated.
    check(unsafe {
        libc::syscall(
            libc::SYS_init_module,
            module.bytes.as_ptr(),
            module.bytes.len(),
            module.parameters.as_ptr(),
        )
    });
    let _loaded = Loaded(module.name);
    let event = next_load(&mut events, &normalizer).await;
    assert_eq!(event.get_field("ImageLoaded"), None);
    assert_eq!(event.get_field("ModuleName"), Some(module.name));
    assert_eq!(event.get_field("ModuleSource"), Some("memory"));

    sensor.shutdown();
}
