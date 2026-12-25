//! Live checks that the eBPF maps resist rewriting once the sensor runs.
//!
//! Every map but the ring buffers is frozen, so a `bpf(2)` write or delete
//! fails with `EPERM`, and the offset tables carry `BPF_F_RDONLY_PROG`, which
//! makes the verifier refuse eBPF programs that write them.
//!
//! The maps are found through this process's own descriptors, so a Rustinel
//! service running on the same host is never touched.
#![cfg(target_os = "linux")]

use rustinel::sensor::{linux::EbpfSensor, Sensor};
use std::io;
use std::os::fd::RawFd;

const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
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

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires root, tracefs, kernel BTF, and a built eBPF object"]
async fn live_maps_are_frozen_and_offset_tables_read_only() {
    // SAFETY: geteuid takes no arguments and cannot fail.
    assert_eq!(unsafe { libc::geteuid() }, 0, "run as root");
    let sensor = EbpfSensor::new();
    // Keep the receiver, or the ring reader stops and the maps close.
    let (tx, _events) = tokio::sync::mpsc::channel(8192);
    sensor.start(tx).unwrap();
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
