//! Live checks that the eBPF maps resist rewriting once the sensor runs.
//!
//! Every map but the ring buffers is frozen, so a `bpf(2)` write or delete
//! fails with `EPERM`, and the offset tables carry `BPF_F_RDONLY_PROG`, which
//! makes the verifier refuse eBPF programs that write them.
//!
//! A child process that opens one of the sensor's maps by ID, or reads the
//! sensor's memory, raises an alert.
//!
//! The maps are found through this process's own descriptors, so a Rustinel
//! service running on the same host is never touched.
#![cfg(target_os = "linux")]

use rustinel::sensor::{linux::EbpfSensor, RawPayload, Sensor};
use std::io;
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_MAP_GET_FD_BY_ID: libc::c_long = 14;
const BPF_OBJ_GET_INFO_BY_FD: libc::c_long = 15;

const BPF_MAP_TYPE_RINGBUF: u32 = 27;
const BPF_F_RDONLY_PROG: u32 = 1 << 7;

/// Kernel names are cut to 15 bytes.
const OFFSET_TABLES: [&str; 5] = [
    "TASK_IDENTITY_O",
    "EXEC_FILE_OFFSE",
    "FILE_IDENTITY_O",
    "SOCKET_OFFSETS",
    "UDP_OFFSETS",
];
/// A map only the probes write: process start times by PID.
const PROBE_STATE: &str = "PROCESS_START_T";

#[derive(Debug)]
struct LoadedMap {
    fd: RawFd,
    id: u32,
    name: String,
    map_type: u32,
    key_size: u32,
    value_size: u32,
    flags: u32,
    frozen: bool,
}

fn bpf<T>(cmd: libc::c_long, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is a live, initialized `bpf_attr` prefix for `cmd` of the
    // size passed, and every pointer it holds outlives the call.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            cmd,
            attr as *mut T,
            std::mem::size_of::<T>() as libc::c_uint,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(ret)
    }
}

#[repr(C)]
#[derive(Default)]
struct MapInfo {
    map_type: u32,
    id: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    name: [u8; 16],
}

#[repr(C)]
struct InfoAttr {
    bpf_fd: u32,
    info_len: u32,
    info: u64,
}

/// Every eBPF map this process holds, with the kernel's view of it.
fn own_maps() -> Vec<LoadedMap> {
    let mut maps = Vec::new();
    for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
        let entry = entry.unwrap();
        let Ok(target) = std::fs::read_link(entry.path()) else {
            continue;
        };
        if target.to_str() != Some("anon_inode:bpf-map") {
            continue;
        }
        let fd: RawFd = entry.file_name().to_str().unwrap().parse().unwrap();
        let fdinfo = std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}")).unwrap();
        let frozen = fdinfo
            .lines()
            .any(|line| line.split_whitespace().collect::<Vec<_>>() == ["frozen:", "1"]);
        let mut info = MapInfo::default();
        let mut attr = InfoAttr {
            bpf_fd: fd as u32,
            info_len: std::mem::size_of::<MapInfo>() as u32,
            info: &mut info as *mut MapInfo as u64,
        };
        bpf(BPF_OBJ_GET_INFO_BY_FD, &mut attr).unwrap();
        let len = info.name.iter().position(|b| *b == 0).unwrap_or(16);
        maps.push(LoadedMap {
            fd,
            id: info.id,
            name: String::from_utf8_lossy(&info.name[..len]).into_owned(),
            map_type: info.map_type,
            key_size: info.key_size,
            value_size: info.value_size,
            flags: info.map_flags,
            frozen,
        });
    }
    maps
}

fn find<'a>(maps: &'a [LoadedMap], name: &str) -> &'a LoadedMap {
    maps.iter()
        .find(|map| map.name == name)
        .unwrap_or_else(|| panic!("map {name} not found in {maps:#?}"))
}

#[repr(C)]
struct ElemAttr {
    map_fd: u32,
    _pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

fn update(map: &LoadedMap, key: &[u8]) -> io::Result<()> {
    assert_eq!(key.len(), map.key_size as usize, "{}", map.name);
    let value = vec![0u8; map.value_size as usize];
    let mut attr = ElemAttr {
        map_fd: map.fd as u32,
        _pad: 0,
        key: key.as_ptr() as u64,
        value: value.as_ptr() as u64,
        flags: 0,
    };
    bpf(BPF_MAP_UPDATE_ELEM, &mut attr).map(drop)
}

fn delete(map: &LoadedMap, key: &[u8]) -> io::Result<()> {
    let mut attr = ElemAttr {
        map_fd: map.fd as u32,
        _pad: 0,
        key: key.as_ptr() as u64,
        value: 0,
        flags: 0,
    };
    bpf(BPF_MAP_DELETE_ELEM, &mut attr).map(drop)
}

/// Starts the sensor; keep the receiver, or the ring reader stops and the
/// maps close.
struct Started {
    sensor: EbpfSensor,
    alerts: Arc<Mutex<Vec<serde_json::Value>>>,
    events: tokio::sync::mpsc::Receiver<rustinel::sensor::RawEvent>,
}

fn start() -> Started {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
    let host = Arc::new(rustinel::state::HostState::default());
    let alerts = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&alerts);
    host.set_agent_alert_writer(Arc::new(move |alert| {
        sink.lock()
            .unwrap()
            .push(serde_json::to_value(alert).unwrap());
    }));
    let sensor = EbpfSensor::with_host_state(Arc::clone(&host));
    let (tx, rx) = tokio::sync::mpsc::channel(8192);
    sensor.start(tx).unwrap();
    Started {
        sensor,
        alerts,
        events: rx,
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_maps_are_frozen_and_offset_tables_read_only() {
    let Started {
        sensor,
        events: _events,
        ..
    } = start();
    let maps = own_maps();
    assert!(maps.len() > OFFSET_TABLES.len(), "{maps:#?}");

    for map in &maps {
        if map.map_type == BPF_MAP_TYPE_RINGBUF {
            assert!(!map.frozen, "ring {} must stay unfrozen", map.name);
        } else {
            assert!(map.frozen, "{} is not frozen", map.name);
        }
    }
    for name in OFFSET_TABLES {
        let map = find(&maps, name);
        assert_ne!(
            map.flags & BPF_F_RDONLY_PROG,
            0,
            "{name} lacks BPF_F_RDONLY_PROG"
        );
    }

    // A frozen map refuses writes and deletes through bpf(2).
    let offsets = find(&maps, OFFSET_TABLES[0]);
    let error = update(offsets, &0u32.to_ne_bytes()).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
    let state = find(&maps, PROBE_STATE);
    let key = u32::MAX.to_ne_bytes();
    let error = update(state, &key).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
    let error = delete(state, &key).unwrap_err();
    assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");

    sensor.shutdown();
}

/// A child reads the sensor's memory with `process_vm_readv` three times, which
/// the kernel allows, then drops to `nobody` and asks for one of the sensor's maps by ID,
/// which it refuses. Both raise an alert naming the child with the kernel's
/// answer; the sensor's own lookups at startup raise none.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_access_to_the_agent_raises_alerts() {
    let Started {
        sensor,
        alerts,
        mut events,
    } = start();
    let map = find(&own_maps(), PROBE_STATE).id;
    let agent = std::process::id();
    let probe = 0x5au8;

    // The child waits on this pipe until the alerts are in, so the agent can
    // still read it from `/proc`: this test does not feed the process cache.
    let mut hold = [0; 2];
    // SAFETY: `hold` has room for both descriptors.
    assert_eq!(unsafe { libc::pipe(hold.as_mut_ptr()) }, 0);
    // SAFETY: the child only makes raw system calls and exits.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        let mut byte = 0u8;
        let local = libc::iovec {
            iov_base: (&mut byte as *mut u8).cast(),
            iov_len: 1,
        };
        let remote = libc::iovec {
            iov_base: (&probe as *const u8).cast_mut().cast(),
            iov_len: 1,
        };
        // As root the kernel allows the read. As nobody it refuses the map,
        // which takes CAP_SYS_ADMIN.
        // `map_id`, `next_id`, `open_flags` of `union bpf_attr`.
        let mut attr = [map, 0, 0];
        // SAFETY: both vectors describe one valid byte; the child exits
        // without unwinding or running destructors.
        unsafe {
            for _ in 0..3 {
                libc::process_vm_readv(agent as libc::pid_t, &local, 1, &remote, 1, 0);
            }
            if libc::setresuid(65534, 65534, 65534) == 0 {
                let _ = bpf(BPF_MAP_GET_FD_BY_ID, &mut attr);
            }
            libc::close(hold[1]);
            libc::read(hold[0], (&mut byte as *mut u8).cast(), 1);
            libc::_exit(0);
        }
    }
    // SAFETY: closes this process's copy of the read end.
    unsafe { libc::close(hold[0]) };

    let rule = |name: &str| {
        let alerts = alerts.lock().unwrap();
        alerts
            .iter()
            .find(|alert| alert["rule.name"] == name && alert["process.pid"] == child)
            .cloned()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while (rule("agent::tamper::bpf_object_access").is_none()
        || rule("agent::tamper::ptrace_access").is_none())
        && Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    sensor.shutdown();
    let mut status = 0;
    // SAFETY: closing the write end lets the child exit; `child` is this
    // process's child and `status` a valid pointer.
    unsafe {
        libc::close(hold[1]);
        assert_eq!(libc::waitpid(child, &mut status, 0), child);
    }

    let bpf = rule("agent::tamper::bpf_object_access")
        .unwrap_or_else(|| panic!("no bpf alert in {:#?}", alerts.lock().unwrap()));
    let targets = bpf["edr.agent.access.targets"].as_array().unwrap();
    assert!(
        targets
            .iter()
            .any(|target| target == &format!("map {PROBE_STATE} (id {map})")),
        "{bpf:#}"
    );
    assert_eq!(bpf["event.outcome"], "failure", "{bpf:#}");
    assert_eq!(bpf["user.id"], "65534", "{bpf:#}");
    let ptrace = rule("agent::tamper::ptrace_access").expect("ptrace alert");
    assert_eq!(
        ptrace["edr.agent.access.operations"],
        serde_json::json!(["process_vm_readv"])
    );
    assert_eq!(ptrace["event.outcome"], "success", "{ptrace:#}");
    // The alert counts every read; the event for Sigma comes once.
    assert_eq!(ptrace["edr.agent.access.attempts"], 3, "{ptrace:#}");
    let mut accesses = 0;
    while let Ok(event) = events.try_recv() {
        if let RawPayload::ProcessAccess(access) = event.payload {
            if event.pid == Some(child as u32) {
                assert_eq!(access.fields.target_process_id, Some(agent.to_string()));
                accesses += 1;
            }
        }
    }
    assert_eq!(accesses, 1, "process access events for the agent");
    // The child of this test process, with the tree above it.
    let exe = std::env::current_exe().unwrap();
    let exe = exe.to_str().unwrap();
    assert_eq!(ptrace["process.executable"], exe, "{ptrace:#}");
    assert_eq!(ptrace["process.parent.pid"], agent, "{ptrace:#}");
    assert_eq!(ptrace["edr.agent.access.ancestors"][0], exe, "{ptrace:#}");
    assert!(
        !alerts
            .lock()
            .unwrap()
            .iter()
            .any(|alert| alert["process.pid"] == agent),
        "the agent's own lookups raised an alert"
    );
}

/// `nobody` may not attach to the sensor, which runs as root. The kernel says
/// so before it asks a security module, and the attempt still raises an alert.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_refused_access_to_the_agent_raises_an_alert() {
    let Started {
        sensor,
        alerts,
        events: _events,
    } = start();
    let agent = std::process::id() as libc::pid_t;
    // SAFETY: the child only makes raw system calls and exits.
    let child = unsafe { libc::fork() };
    assert!(child >= 0, "fork: {}", io::Error::last_os_error());
    if child == 0 {
        // SAFETY: plain system calls; `_exit` runs no destructors.
        unsafe {
            if libc::setresuid(65534, 65534, 65534) != 0 {
                libc::_exit(1);
            }
            let attached = libc::ptrace(libc::PTRACE_SEIZE, agent, 0, 0) == 0;
            libc::_exit(if attached { 2 } else { 0 });
        }
    }
    let mut status = 0;
    // SAFETY: `child` is this process's child and `status` a valid pointer.
    assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
    assert_eq!(status, 0, "the attach was allowed, or setup failed");

    let alert = || {
        let alerts = alerts.lock().unwrap();
        alerts
            .iter()
            .find(|alert| alert["process.pid"] == child)
            .cloned()
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while alert().is_none() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    sensor.shutdown();
    let alert = alert().expect("no alert for the refused attach");
    assert_eq!(alert["rule.name"], "agent::tamper::ptrace_access");
    assert_eq!(alert["event.outcome"], "failure", "{alert:#}");
    assert_eq!(alert["edr.agent.access.attempts"], 1, "{alert:#}");
    assert_eq!(alert["edr.agent.access.allowed"], 0, "{alert:#}");
    assert_eq!(
        alert["edr.agent.access.operations"],
        serde_json::json!(["ptrace_seize"])
    );
    assert_eq!(alert["user.id"], "65534", "{alert:#}");
}
