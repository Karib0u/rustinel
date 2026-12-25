//! Reports another process reaching for the agent's eBPF objects or memory.
//!
//! | Program                   | Hook                           |
//! |---------------------------|--------------------------------|
//! | `handle_map_get_fd_by_id` | `kprobe/bpf_map_get_fd_by_id`  |
//! | `handle_prog_get_fd_by_id`| `kprobe/bpf_prog_get_fd_by_id` |
//! | `handle_link_get_fd_by_id`| `kprobe/bpf_link_get_fd_by_id` |
//! | `handle_ptrace_access`    | `kprobe/security_ptrace_access_check` |
//!
//! Each has a `*_exit` return probe on the same function.
//!
//! Opening a map, program or link by its ID is how a process that is not the
//! agent gets hold of one: to rewrite a map, read its state, or detach a link.
//! Ptrace-level access is the other route: `pidfd_getfd` copies the agent's
//! descriptors, and `process_vm_writev` or `/proc/<pid>/mem` rewrite its
//! memory. The entry probe notes the attempt for the thread, and the return
//! probe sends it with what the kernel answered, so the event says whether the
//! access was allowed.
//!
//! The `*_get_fd_by_id` functions take the kernel's copy of `union bpf_attr`,
//! whose first member is the ID, so they read no kernel structure. The ptrace
//! hook compares the target's `tgid`, found through BTF. The kernel skips the
//! LSM hook when a thread group inspects itself, and so do these probes.

use core::ptr::read_volatile;

use aya_ebpf::{
    bindings::BPF_F_RDONLY_PROG,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_ktime_get_boot_ns, bpf_probe_read_kernel,
    },
    macros::{kprobe, kretprobe, map},
    maps::{HashMap, LruHashMap},
    programs::{ProbeContext, RetProbeContext},
};

use crate::agent_access_abi::{
    object_key, AgentAccessConfig, AgentAccessEvent, ACCESS_BPF_LINK, ACCESS_BPF_MAP,
    ACCESS_BPF_PROG, ACCESS_PTRACE, AGENT_OBJECT_CAPACITY, PTRACE_MODE_ATTACH,
};
use crate::process::{current_process_start_time, PROCESS_RING};
use crate::telemetry::{record_ring_full, PROCESS_FAMILY};

#[no_mangle]
pub static AGENT_ACCESS_CONFIG: AgentAccessConfig = AgentAccessConfig {
    agent_tgid: 0,
    task_tgid: 0,
};

/// The agent's maps, programs and links, keyed by `object_key`. Written once by
/// the loader, then frozen; `BPF_F_RDONLY_PROG` keeps every eBPF program from
/// writing it.
#[map]
static AGENT_OBJECT_IDS: HashMap<u64, u8> =
    HashMap::with_max_entries(AGENT_OBJECT_CAPACITY, BPF_F_RDONLY_PROG);

/// An attempt seen at entry, waiting for the kernel's answer.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingAccess {
    kind: u32,
    target_id: u32,
    mode: u32,
    _pad: u32,
}

/// Attempts in progress, by thread. A thread is in at most one of the hooked
/// functions at a time; LRU so an entry whose return probe was missed is
/// evicted rather than kept.
#[map]
static AGENT_ACCESS_PENDING: LruHashMap<u64, PendingAccess> =
    LruHashMap::with_max_entries(1024, 0);

/// Offset of `open_flags` in the `*_GET_FD_BY_ID` member of `union bpf_attr`.
const OPEN_FLAGS_OFFSET: u64 = 8;

#[kprobe]
pub fn handle_map_get_fd_by_id(ctx: ProbeContext) -> u32 {
    unsafe { try_object_by_id(&ctx, ACCESS_BPF_MAP) }.unwrap_or(0)
}

#[kprobe]
pub fn handle_prog_get_fd_by_id(ctx: ProbeContext) -> u32 {
    unsafe { try_object_by_id(&ctx, ACCESS_BPF_PROG) }.unwrap_or(0)
}

#[kprobe]
pub fn handle_link_get_fd_by_id(ctx: ProbeContext) -> u32 {
    unsafe { try_object_by_id(&ctx, ACCESS_BPF_LINK) }.unwrap_or(0)
}

#[kprobe]
pub fn handle_ptrace_access(ctx: ProbeContext) -> u32 {
    unsafe { try_ptrace_access(&ctx) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_map_get_fd_by_id_exit(ctx: RetProbeContext) -> u32 {
    unsafe { try_answered(&ctx) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_prog_get_fd_by_id_exit(ctx: RetProbeContext) -> u32 {
    unsafe { try_answered(&ctx) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_link_get_fd_by_id_exit(ctx: RetProbeContext) -> u32 {
    unsafe { try_answered(&ctx) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_ptrace_access_exit(ctx: RetProbeContext) -> u32 {
    unsafe { try_answered(&ctx) }.unwrap_or(0)
}

/// The agent's thread group, or `None` when the probes are off or the caller
/// is the agent itself.
#[inline(always)]
fn other_than_agent() -> Option<(u32, u32, u32)> {
    let agent = unsafe { read_volatile(&AGENT_ACCESS_CONFIG.agent_tgid) };
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    if agent == 0 || tgid == agent {
        return None;
    }
    Some((agent, tgid, pid_tgid as u32))
}

#[inline(always)]
unsafe fn try_object_by_id(ctx: &ProbeContext, kind: u32) -> Option<u32> {
    other_than_agent()?;
    let attr: u64 = ctx.arg(0)?;
    if attr == 0 {
        return None;
    }
    let id = bpf_probe_read_kernel(attr as *const u32).ok()?;
    AGENT_OBJECT_IDS.get(&object_key(kind, id))?;
    let flags = bpf_probe_read_kernel((attr + OPEN_FLAGS_OFFSET) as *const u32).unwrap_or(0);
    remember(kind, id, flags)
}

#[inline(always)]
unsafe fn try_ptrace_access(ctx: &ProbeContext) -> Option<u32> {
    let (agent, _, _) = other_than_agent()?;
    let mode: u32 = ctx.arg(1)?;
    if mode & PTRACE_MODE_ATTACH == 0 {
        return None;
    }
    let offset = read_volatile(&AGENT_ACCESS_CONFIG.task_tgid);
    let child: u64 = ctx.arg(0)?;
    if offset == 0 || child == 0 {
        return None;
    }
    let target = bpf_probe_read_kernel((child + (offset & 0xffff) as u64) as *const i32).ok()?;
    if target as u32 != agent {
        return None;
    }
    remember(ACCESS_PTRACE, agent, mode)
}

#[inline(always)]
unsafe fn remember(kind: u32, target_id: u32, mode: u32) -> Option<u32> {
    let pending = PendingAccess {
        kind,
        target_id,
        mode,
        _pad: 0,
    };
    AGENT_ACCESS_PENDING
        .insert(&bpf_get_current_pid_tgid(), &pending, 0)
        .ok()?;
    Some(0)
}

/// Send the attempt this thread started, with the kernel's answer.
#[inline(always)]
unsafe fn try_answered(ctx: &RetProbeContext) -> Option<u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let pending = *AGENT_ACCESS_PENDING.get(&pid_tgid)?;
    let _ = AGENT_ACCESS_PENDING.remove(&pid_tgid);
    // Both functions return `int`; the upper half of the register is not
    // defined.
    let ret = ctx.ret::<u64>() as i32;
    submit(
        pending.kind,
        (pid_tgid >> 32) as u32,
        pid_tgid as u32,
        pending.target_id,
        pending.mode,
        ret,
    )
}

#[inline(always)]
unsafe fn submit(
    kind: u32,
    pid: u32,
    tid: u32,
    target_id: u32,
    mode: u32,
    ret: i32,
) -> Option<u32> {
    // Lost like a process event, and counted as one; a delivered event is
    // not counted, since userspace does not count it as a process event.
    let Some(mut entry) = PROCESS_RING.reserve::<AgentAccessEvent>(0) else {
        record_ring_full(PROCESS_FAMILY);
        return None;
    };
    entry.write(AgentAccessEvent {
        kind,
        pid,
        tid,
        uid: bpf_get_current_uid_gid() as u32,
        target_id,
        mode,
        ret,
        _pad: 0,
        event_time_ns: bpf_ktime_get_boot_ns(),
        process_start_time: current_process_start_time(pid),
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
    });
    entry.submit(0);
    Some(0)
}
