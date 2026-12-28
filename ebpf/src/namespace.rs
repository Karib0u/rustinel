//! A process changing its namespaces.
//!
//! | Program                    | Hook                                    |
//! |----------------------------|-----------------------------------------|
//! | `handle_setns`, `_exit`    | `syscalls/sys_enter_setns`, `sys_exit`  |
//! | `handle_unshare`, `_exit`  | `syscalls/sys_enter_unshare`, `sys_exit`|
//! | `handle_ia32_setns`, `_exit`   | `kprobe/__ia32_sys_setns`, return   |
//! | `handle_ia32_unshare`, `_exit` | `kprobe/__ia32_sys_unshare`, return |
//!
//! The arguments do not say what a call does: `setns` takes a descriptor and
//! may leave the type out. So the entry hook notes the thread's namespace IDs
//! and the exit hook compares them. Joining a namespace the thread is already
//! in changes nothing and is not reported.
//!
//! Container runtimes block these calls with a seccomp filter. Such a call has
//! an exit but no entry, and is reported as refused.
//!
//! `clone` is reported from `handle_fork` in `process.rs`, which already knows
//! its flags. The kernel has not run the new process by then, so there are no
//! IDs.
//!
//! The system call tracepoints skip 32-bit calls on x86-64; the probes on
//! `__ia32_sys_*` cover those. Field offsets come from the running kernel's
//! BTF; nothing is read until the loader has stored a complete layout.

use core::ptr::{addr_of, read_volatile};

use aya_ebpf::{
    bindings::BPF_F_RDONLY_PROG,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_task, bpf_ktime_get_boot_ns, bpf_probe_read_kernel,
        generated::bpf_probe_read_kernel as bpf_probe_read_kernel_raw,
    },
    macros::{kprobe, kretprobe, map, tracepoint},
    maps::{Array, LruHashMap},
    programs::{ProbeContext, RetProbeContext, TracePointContext},
};

use crate::agent_access::other_than_agent;
use crate::events::event_metadata;
use crate::namespace_abi::{
    changed, one_if_set, types_of, NamespaceEvent, NamespaceOffsets, NamespaceTracepointOffsets, EACCES, EPERM,
    MISSING, NAMESPACE_FLAGS, OPERATION_CLONE, OPERATION_SETNS, OPERATION_UNSHARE, REPEAT_AFTER_NS,
    TYPE_COUNT, TYPE_USER,
};
use crate::process::{current_process_start_time, PROCESS_RING};
use crate::telemetry::{record_ring_full, record_submitted, PROCESS_FAMILY};

/// Offsets of `bx` and `cx` in the x86-64 `struct pt_regs`, which is user ABI.
/// They hold the first two arguments of a 32-bit system call.
const IA32_FIRST_ARGUMENT: u64 = 40;
const IA32_SECOND_ARGUMENT: u64 = 88;

#[no_mangle]
pub static NAMESPACE_TRACEPOINT_OFFSETS: NamespaceTracepointOffsets = NamespaceTracepointOffsets {
    setns_flags: 0,
    setns_ret: 0,
    unshare_flags: 0,
    unshare_ret: 0,
};

/// Written once by the loader, then frozen; see `src/sensor/linux/map_freeze.rs`.
#[map]
static NAMESPACE_OFFSETS: Array<NamespaceOffsets> = Array::with_max_entries(1, BPF_F_RDONLY_PROG);

/// A call in progress.
#[repr(C)]
#[derive(Clone, Copy)]
struct Pending {
    old: [u32; TYPE_COUNT],
    flags: u32,
    uid: u32,
}

/// Calls in progress, by thread. LRU, so an entry whose exit was missed is
/// evicted rather than kept.
#[map]
static NAMESPACE_PENDING: LruHashMap<u64, Pending> = LruHashMap::with_max_entries(1024, 0);

/// One change as it is reported. The start time keeps a reused PID apart.
#[repr(C)]
#[derive(Clone, Copy)]
struct ChangeKey {
    start: u64,
    pid: u32,
    operation: u32,
    types: u32,
    ret: i32,
    /// Where `setns` led, so that entering a container does not hide a later
    /// entry into the host. Zero for the others: every new namespace has a new
    /// ID.
    joined: [u32; TYPE_COUNT],
}

/// When each change was reported last.
#[map]
static NAMESPACE_REPORTED: LruHashMap<ChangeKey, u64> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
pub fn handle_setns(ctx: TracePointContext) -> u32 {
    unsafe {
        entered_tracepoint(
            &ctx,
            read_volatile(addr_of!(NAMESPACE_TRACEPOINT_OFFSETS.setns_flags)),
            OPERATION_SETNS,
        )
    }
    .unwrap_or(0)
}

#[tracepoint]
pub fn handle_setns_exit(ctx: TracePointContext) -> u32 {
    unsafe {
        left_tracepoint(
            &ctx,
            read_volatile(addr_of!(NAMESPACE_TRACEPOINT_OFFSETS.setns_ret)),
            OPERATION_SETNS,
        )
    }
    .unwrap_or(0)
}

#[tracepoint]
pub fn handle_unshare(ctx: TracePointContext) -> u32 {
    unsafe {
        entered_tracepoint(
            &ctx,
            read_volatile(addr_of!(NAMESPACE_TRACEPOINT_OFFSETS.unshare_flags)),
            OPERATION_UNSHARE,
        )
    }
    .unwrap_or(0)
}

#[tracepoint]
pub fn handle_unshare_exit(ctx: TracePointContext) -> u32 {
    unsafe {
        left_tracepoint(
            &ctx,
            read_volatile(addr_of!(NAMESPACE_TRACEPOINT_OFFSETS.unshare_ret)),
            OPERATION_UNSHARE,
        )
    }
    .unwrap_or(0)
}

#[kprobe]
pub fn handle_ia32_setns(ctx: ProbeContext) -> u32 {
    unsafe { entered_ia32(&ctx, IA32_SECOND_ARGUMENT, OPERATION_SETNS) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_ia32_setns_exit(ctx: RetProbeContext) -> u32 {
    unsafe { left(ctx.ret::<u64>() as i64, OPERATION_SETNS) }.unwrap_or(0)
}

#[kprobe]
pub fn handle_ia32_unshare(ctx: ProbeContext) -> u32 {
    unsafe { entered_ia32(&ctx, IA32_FIRST_ARGUMENT, OPERATION_UNSHARE) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_ia32_unshare_exit(ctx: RetProbeContext) -> u32 {
    unsafe { left(ctx.ret::<u64>() as i64, OPERATION_UNSHARE) }.unwrap_or(0)
}

#[inline(always)]
unsafe fn entered_tracepoint(ctx: &TracePointContext, offset: u32, operation: u32) -> Option<u32> {
    if offset == 0 {
        return None;
    }
    entered(ctx.read_at::<u64>(offset as usize).ok()? as u32, operation)
}

#[inline(always)]
unsafe fn left_tracepoint(ctx: &TracePointContext, offset: u32, operation: u32) -> Option<u32> {
    if offset == 0 {
        return None;
    }
    left(ctx.read_at::<i64>(offset as usize).ok()?, operation)
}

/// The kernel passes the user's registers, not the arguments.
#[inline(always)]
unsafe fn entered_ia32(ctx: &ProbeContext, argument: u64, operation: u32) -> Option<u32> {
    let registers: u64 = ctx.arg(0)?;
    if registers == 0 {
        return None;
    }
    let flags = bpf_probe_read_kernel((registers + argument) as *const u64).ok()?;
    entered(flags as u32, operation)
}

#[inline(always)]
unsafe fn read<T: Copy>(pointer: u64, offset: u32) -> Option<T> {
    if pointer == 0 {
        return None;
    }
    bpf_probe_read_kernel((pointer + (offset & 0xffff) as u64) as *const T).ok()
}

/// Like `read`, but zero when it fails, and without a branch: these reads are
/// chained for eight types, and the verifier of Linux 5.10 follows every
/// combination of outcomes.
#[inline(always)]
unsafe fn read_or_zero<T: Copy + Default>(pointer: u64, offset: u32) -> T {
    let mut value = T::default();
    // The kernel zeroes the buffer when it cannot read.
    let _ = bpf_probe_read_kernel_raw(
        (&mut value as *mut T).cast(),
        size_of::<T>() as u32,
        (pointer + (offset & 0xffff) as u64) as *const _,
    );
    value
}

/// The namespace IDs of the current thread; zero where one cannot be read.
///
/// For `pid` and `time` these are the namespaces its children start in, the
/// only ones these calls change.
#[inline(always)]
unsafe fn current_ids(offsets: &NamespaceOffsets) -> Option<[u32; TYPE_COUNT]> {
    let task = bpf_get_current_task();
    let nsproxy = read::<u64>(task, offsets.task_nsproxy)?;
    let cred = read::<u64>(task, offsets.task_cred)?;
    let mut ids = [0; TYPE_COUNT];
    let mut i = 0;
    while i < TYPE_COUNT {
        let owner = if i == TYPE_USER { cred } else { nsproxy };
        let namespace = read_or_zero::<u64>(owner, offsets.pointers[i]);
        // Zero for a type this kernel does not have.
        let known = 0u32.wrapping_sub(one_if_set(offsets.pointers[i] ^ MISSING));
        ids[i] = read_or_zero::<u32>(namespace, offsets.ids[i]) & known;
        i += 1;
    }
    Some(ids)
}

#[inline(always)]
fn offsets() -> Option<&'static NamespaceOffsets> {
    NAMESPACE_OFFSETS
        .get(0)
        .filter(|offsets| offsets.enabled != 0)
}

#[inline(always)]
unsafe fn entered(flags: u32, operation: u32) -> Option<u32> {
    // Threads also `unshare` their file table or working directory.
    if operation == OPERATION_UNSHARE && flags & NAMESPACE_FLAGS == 0 {
        return None;
    }
    other_than_agent()?;
    let pending = Pending {
        old: current_ids(offsets()?)?,
        flags,
        uid: crate::task_identity::effective_uid().unwrap_or(u32::MAX),
    };
    NAMESPACE_PENDING
        .insert(&bpf_get_current_pid_tgid(), &pending, 0)
        .ok()?;
    Some(0)
}

/// A seccomp filter ends a call before the entry hook, but not before the exit
/// hook. So a refusal without an entry is a call that such a filter blocked.
/// The exit hook has no arguments, so the types stay unknown.
#[inline(always)]
unsafe fn left(ret: i64, operation: u32) -> Option<u32> {
    let thread = bpf_get_current_pid_tgid();
    let mut new = [0; TYPE_COUNT];
    let (pending, types) = match NAMESPACE_PENDING.get(&thread) {
        Some(pending) => {
            let pending = *pending;
            let _ = NAMESPACE_PENDING.remove(&thread);
            if ret == 0 {
                new = current_ids(offsets()?)?;
            }
            (pending, types_of(pending.flags))
        }
        None if ret == 0 => return None,
        None => (
            Pending {
                old: new,
                flags: 0,
                uid: crate::task_identity::effective_uid().unwrap_or(u32::MAX),
            },
            0,
        ),
    };
    let types = if ret == 0 {
        match changed(&pending.old, &new) {
            0 => return None,
            types => types,
        }
    } else if ret == -EPERM || ret == -EACCES {
        types
    } else {
        // A wrong argument, or a limit that was reached.
        return None;
    };
    report(operation, types, ret as i32, pending.uid, &pending.old, &new)
}

/// Report a `clone` whose flags ask for new namespaces. Called when it has
/// succeeded, for the process that made the call.
#[inline(always)]
pub unsafe fn report_clone(flags: u64) -> Option<u32> {
    let types = types_of(flags as u32);
    let unknown = [0; TYPE_COUNT];
    let uid = crate::task_identity::effective_uid().unwrap_or(u32::MAX);
    report(OPERATION_CLONE, types, 0, uid, &unknown, &unknown)
}

/// Send the change, unless this process did the same a moment ago.
#[inline(always)]
unsafe fn report(
    operation: u32,
    types: u32,
    ret: i32,
    uid: u32,
    old: &[u32; TYPE_COUNT],
    new: &[u32; TYPE_COUNT],
) -> Option<u32> {
    let (_, pid, _) = other_than_agent()?;
    let mut key = ChangeKey {
        start: current_process_start_time(pid),
        pid,
        operation,
        types,
        ret,
        joined: [0; TYPE_COUNT],
    };
    if operation == OPERATION_SETNS {
        let mut i = 0;
        while i < TYPE_COUNT {
            key.joined[i] = new[i] & 0u32.wrapping_sub((types >> i) & 1);
            i += 1;
        }
    }
    let now = bpf_ktime_get_boot_ns();
    if let Some(reported) = NAMESPACE_REPORTED.get(&key) {
        if now.wrapping_sub(*reported) < REPEAT_AFTER_NS {
            return None;
        }
    }
    let Some(mut entry) = PROCESS_RING.reserve::<NamespaceEvent>(0) else {
        record_ring_full(PROCESS_FAMILY);
        return None;
    };
    let (event_time_ns, source_seq) = event_metadata();
    // Written in place: together with the key it would crowd the 512-byte stack.
    let event = entry.as_mut_ptr();
    (*event).event_time_ns = event_time_ns;
    (*event).source_seq = source_seq;
    (*event).process_start_time = key.start;
    (*event).cgroup_id = bpf_get_current_cgroup_id();
    (*event).pid = pid;
    (*event).uid = uid;
    (*event).operation = operation;
    (*event).types = types;
    (*event).ret = ret;
    (*event)._pad = 0;
    (*event).old = *old;
    (*event).new = *new;
    (*event).comm = bpf_get_current_comm().unwrap_or([0; 16]);
    entry.submit(0);
    record_submitted(PROCESS_FAMILY);
    // After the event is out, so a full ring does not silence the next minute.
    let _ = NAMESPACE_REPORTED.insert(&key, &now, 0);
    Some(0)
}
