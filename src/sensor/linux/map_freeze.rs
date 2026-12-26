//! Freezes the eBPF maps once the agent has finished writing them.
//!
//! A process with `CAP_SYS_ADMIN` can open any map by its ID, and one with
//! ptrace rights over the agent can copy the agent's map descriptors. Either
//! can then rewrite the map through `bpf(2)`: change the BTF offsets so that
//! every probe reads the wrong field, plant a fake parent or argv for a PID, or
//! reset the loss counters. Unlike unloading the programs, nothing would show it.
//! `BPF_MAP_FREEZE` makes a map read-only for the `bpf(2)` syscall for the rest
//! of its life, while the eBPF programs keep writing their state maps.
//!
//! Maps are frozen after startup, when the agent has written the offsets and
//! the process inventory, since a frozen map no longer accepts writes from
//! the agent either. They are also frozen after the last program is loaded:
//! the verifier reads a frozen `BPF_F_RDONLY_PROG` map as a constant at load
//! time, which fails with `ENOTSUPP` for an array with more than one entry,
//! such as the task identity offsets. Ring buffers are left alone: their
//! consumer page is mapped writable, and the kernel refuses to freeze them. The offset tables
//! are also declared `BPF_F_RDONLY_PROG`, so no eBPF program, including one
//! that obtained them by ID, can write them.
//!
//! A frozen map still accepts writes from eBPF programs, and that includes a
//! program a privileged attacker loads after fetching the map by ID. Only the
//! offset tables refuse those too. Freezing closes the plain `bpf(2)` route,
//! which needs no code in the kernel; it does not stop an attacker who loads
//! their own eBPF program, detaches the agent's programs, or kills the agent.
//! See the security model.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

use aya::maps::{Map, MapData};

/// `BPF_MAP_FREEZE` from `enum bpf_cmd`, Linux 5.2 and later.
const BPF_MAP_FREEZE: libc::c_long = 22;

/// Maps frozen at startup, and those that could not be.
#[derive(Debug, Default)]
pub(super) struct FreezeReport {
    pub frozen: Vec<String>,
    pub failed: Vec<(String, io::Error)>,
}

/// Freezes every map of `bpf` that holds data, except the ring buffers and
/// the read-only data that aya already froze when it loaded the object.
pub(super) fn freeze_maps(bpf: &aya::Ebpf) -> FreezeReport {
    let mut report = FreezeReport::default();
    for (name, map) in bpf.maps() {
        if name.starts_with(".rodata") {
            continue;
        }
        let Some(data) = freezable(map) else {
            continue;
        };
        match freeze(data.fd().as_fd()) {
            Ok(()) => report.frozen.push(name.to_string()),
            Err(error) => report.failed.push((name.to_string(), error)),
        }
    }
    report
}

/// The data of a map that should be frozen, or `None` for ring buffers and
/// map types that hold kernel objects rather than data.
fn freezable(map: &Map) -> Option<&MapData> {
    match map {
        Map::Array(data)
        | Map::BloomFilter(data)
        | Map::HashMap(data)
        | Map::LpmTrie(data)
        | Map::LruHashMap(data)
        | Map::PerCpuArray(data)
        | Map::PerCpuHashMap(data)
        | Map::PerCpuLruHashMap(data)
        | Map::Queue(data)
        | Map::Stack(data) => Some(data),
        _ => None,
    }
}

fn freeze(fd: BorrowedFd<'_>) -> io::Result<()> {
    /// The `map_fd` member of `union bpf_attr`; the kernel zero-fills the rest.
    #[repr(C)]
    struct FreezeAttr {
        map_fd: u32,
    }
    let attr = FreezeAttr {
        map_fd: fd.as_raw_fd() as u32,
    };
    // SAFETY: `attr` is a valid, initialized `bpf_attr` prefix of the size
    // passed, and outlives the call; the kernel only reads it.
    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_FREEZE,
            &attr as *const FreezeAttr,
            std::mem::size_of::<FreezeAttr>() as libc::c_uint,
        )
    };
    if ret < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
