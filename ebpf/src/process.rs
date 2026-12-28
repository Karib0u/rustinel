//! Process lifecycle eBPF programs.
//!
//! Attaches to `sched/sched_process_exec`. Fires after `execve` succeeds —
//! the process image has been replaced and the new binary is about to run.
//! `sched_process_fork` records parentage before reparenting can occur, and
//! `sched_process_exit` emits cache-maintenance stop events from the same ring.
//!
//! The exec tracepoint only carries the path the caller passed to `execve`,
//! which can be a script, a symlink, or `/proc/self/fd/N`. The file the kernel
//! actually executed is resolved by [`crate::exec_file`]; both are emitted.
//!
//! Command lines are captured in the kernel rather than read from
//! `/proc/<pid>/cmdline`, which a short-lived process can outrun. The argv
//! vector only exists in userspace memory while `execve` is still running, so
//! it is snapshotted at `syscalls/sys_enter_execve` (and `sys_enter_execveat`)
//! into [`ARGV_PENDING`], keyed by the calling thread, then attached to the
//! `sched_process_exec` event that follows. Failed `execve` calls leave a
//! pending entry behind; the map is LRU so those are evicted rather than
//! accumulating, and the next `execve` on the same thread overwrites the key
//! before it can be misattributed.
//!
//! Example sys_enter_execve tracepoint format (x86_64, 64-bit ABI). These
//! offsets are documentation only; the loader supplies this kernel's values:
//!   offset 16: filename            (u64  — user pointer to path string)
//!   offset 24: argv                (u64  — user pointer to char *const[])
//!   offset 32: envp                (u64)
//!
//! sys_enter_execveat tracepoint format (same structure):
//!   offset 16: fd                  (i64)
//!   offset 24: filename            (u64  — user pointer to path string)
//!   offset 32: argv                (u64  — user pointer to char *const[])
//!   offset 40: envp                (u64)
//!   offset 48: flags               (i64)

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_uid_gid, bpf_probe_read_kernel_str_bytes, bpf_probe_read_user,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, tracepoint},
    maps::{LruHashMap, PerCpuArray, RingBuf},
    programs::TracePointContext,
    EbpfContext,
};

use crate::events::{
    event_metadata, ProcessEvent, ARGV_ARG_MAX, ARGV_CAPACITY, ARGV_SCRATCH_CAPACITY,
    EXEC_PATH_CAPACITY, EXEC_SYSCALL_EXECVE, EXEC_SYSCALL_EXECVEAT, PROCESS_IMAGE_CAPACITY,
};
use crate::namespace_abi::{CLONE_SIGNAL_MASK, NAMESPACE_FLAGS};
use crate::telemetry::{record_map_full, record_ring_full, record_submitted, PROCESS_FAMILY};

/// Loader-populated offsets for the process tracepoints used below.
///
/// Tracepoint layouts are not a stable ABI. Userspace parses each kernel's
/// format files, validates the required fields, and overrides this global
/// before any program is loaded.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessTracepointOffsets {
    pub exec_filename: u32,
    pub exec_pid: u32,
    pub exec_old_pid: u32,
    pub fork_parent_pid: u32,
    pub fork_child_pid: u32,
    pub clone_flags: u32,
    pub clone3_args: u32,
    pub execve_argv: u32,
    pub execveat_argv: u32,
}

#[no_mangle]
pub static PROCESS_TRACEPOINT_OFFSETS: ProcessTracepointOffsets = ProcessTracepointOffsets {
    exec_filename: 0,
    exec_pid: 0,
    exec_old_pid: 0,
    fork_parent_pid: 0,
    fork_child_pid: 0,
    clone_flags: 0,
    clone3_args: 0,
    execve_argv: 0,
    execveat_argv: 0,
};

/// Read a loader-patched global without letting LLVM fold its zero initializer
/// into the program instructions.
#[inline(always)]
unsafe fn tracepoint_offset(value: *const u32) -> usize {
    core::ptr::read_volatile(value) as usize
}

/// Ring buffer shared with the userspace loader for process events.
///
/// The 1464-byte event leaves room for more than 2,800 queued events, including
/// the measured 1,600-event burst that sized this buffer.
#[map]
pub static PROCESS_RING: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// Current execution identity by thread-group ID.
#[map]
static PROCESS_START_TIMES: LruHashMap<u32, u64> = LruHashMap::with_max_entries(65_536, 0);

/// Fork-time relationship retained until process exit. The map is keyed by
/// child TGID for process creations. Thread creations are explicitly removed.
#[map]
static PROCESS_PARENTS: LruHashMap<u32, ForkRelationship> = LruHashMap::with_max_entries(65_536, 0);

/// Creation flags staged from the syscall entry until `sched_process_fork`.
#[map]
static CREATION_FLAGS: LruHashMap<u32, u64> = LruHashMap::with_max_entries(4096, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct ForkRelationship {
    parent_start_time: u64,
    parent_pid: u32,
    creator_tid: u32,
    creator_tgid: u32,
    parent_pid_derived: u8,
    _pad: [u8; 3],
}

#[map]
static PROCESS_INVENTORY: aya_ebpf::maps::HashMap<
    u32,
    crate::task_identity_abi::InventoryIdentity,
> = aya_ebpf::maps::HashMap::with_max_entries(crate::task_identity_abi::INVENTORY_CAPACITY, 0);

const CLONE_PARENT: u64 = 0x0000_8000;
const CLONE_THREAD: u64 = 0x0001_0000;

const PROCESS_EVENT_EXEC: u32 = 1;
const PROCESS_EVENT_EXIT: u32 = 2;
const PROCESS_EVENT_FORK: u32 = 3;

#[inline(always)]
pub unsafe fn current_process_start_time(pid: u32) -> u64 {
    process_start_time(pid, aya_ebpf::helpers::bpf_get_current_task())
}

/// Sensor-minted identity of thread group `pid`, with `task` any of its threads.
#[inline(always)]
pub unsafe fn process_start_time(pid: u32, task: u64) -> u64 {
    if let Some(start) = PROCESS_START_TIMES.get(&pid) {
        return *start;
    }
    let Some(inventory) = PROCESS_INVENTORY.get(&pid) else {
        return 0;
    };
    let Some(start) = crate::task_identity::start_boottime_of(task) else {
        return 0;
    };
    let hz = inventory.clock_ticks_per_second;
    if hz == 0 || hz > 1_000_000 {
        return 0;
    }
    let ticks = (start / 1_000_000_000) * hz + (start % 1_000_000_000) * hz / 1_000_000_000;
    if ticks == inventory.start_ticks {
        inventory.identity_time
    } else {
        0
    }
}

/// Kernel-side argv snapshot, staged between `execve` entry and the
/// `sched_process_exec` that follows it.
#[repr(C)]
#[derive(Clone, Copy)]
struct ArgvSnapshot {
    /// Valid bytes in `args`.
    len: u16,
    /// Argv entries captured.
    count: u16,
    /// 1 when the argv vector did not fit the capture limits.
    truncated: u8,
    /// Entry point that staged this snapshot: [`EXEC_SYSCALL_EXECVE`] or
    /// [`EXEC_SYSCALL_EXECVEAT`].
    syscall: u8,
    _pad: [u8; 2],
    /// NUL-separated argument bytes.
    args: [u8; ARGV_CAPACITY],
}

/// Per-CPU staging buffer for [`ArgvSnapshot`].
///
/// The leading fields match [`ArgvSnapshot`] verbatim, followed by
/// [`ARGV_ARG_MAX`] bytes of slack so any masked offset in `0..ARGV_CAPACITY`
/// plus an `ARGV_ARG_MAX`-byte read stays statically in bounds for the eBPF
/// verifier (including Linux 5.10). Only the leading [`ArgvSnapshot`] prefix is
/// inserted into [`ARGV_PENDING`].
#[repr(C)]
#[derive(Clone, Copy)]
struct ArgvScratch {
    len: u16,
    count: u16,
    truncated: u8,
    syscall: u8,
    _pad: [u8; 2],
    args: [u8; ARGV_SCRATCH_CAPACITY],
}

const _: () = assert!(
    core::mem::size_of::<ArgvScratch>() == core::mem::size_of::<ArgvSnapshot>() + ARGV_ARG_MAX
        && core::mem::offset_of!(ArgvScratch, len) == core::mem::offset_of!(ArgvSnapshot, len)
        && core::mem::offset_of!(ArgvScratch, count) == core::mem::offset_of!(ArgvSnapshot, count)
        && core::mem::offset_of!(ArgvScratch, truncated)
            == core::mem::offset_of!(ArgvSnapshot, truncated)
        && core::mem::offset_of!(ArgvScratch, syscall)
            == core::mem::offset_of!(ArgvSnapshot, syscall)
        && core::mem::offset_of!(ArgvScratch, args) == core::mem::offset_of!(ArgvSnapshot, args),
    "ArgvScratch prefix must match ArgvSnapshot"
);

/// Per-CPU staging area. The snapshot is too large for the 512-byte BPF
/// stack, so it is built in map memory and then copied into the pending map.
#[map]
static ARGV_SCRATCH: PerCpuArray<ArgvScratch> = PerCpuArray::with_max_entries(1, 0);

/// Argv snapshots awaiting their `sched_process_exec`, keyed by the thread
/// that called `execve`. LRU so abandoned entries from failed execs age out.
#[map]
static ARGV_PENDING: LruHashMap<u32, ArgvSnapshot> = LruHashMap::with_max_entries(4096, 0);

/// Tracepoint handler for `sched/sched_process_exec`.
#[tracepoint]
pub fn handle_exec(ctx: TracePointContext) -> u32 {
    unsafe { try_handle_exec(&ctx) }.unwrap_or(1)
}

/// Tracepoint handler for `sched/sched_process_exit`.
#[tracepoint]
pub fn handle_exit(ctx: TracePointContext) -> u32 {
    unsafe { try_handle_exit(&ctx) }.unwrap_or(1)
}

/// Tracepoint handler for `sched/sched_process_fork`.
#[tracepoint]
pub fn handle_fork(ctx: TracePointContext) -> u32 {
    unsafe { try_handle_fork(&ctx) }.unwrap_or(1)
}

/// Stage the flags for legacy `clone(2)`.
#[tracepoint]
pub fn handle_clone(ctx: TracePointContext) -> u32 {
    unsafe { try_capture_clone_flags(&ctx) }.unwrap_or(1)
}

/// Stage the flags for `clone3(2)`.
#[tracepoint]
pub fn handle_clone3(ctx: TracePointContext) -> u32 {
    unsafe { try_capture_clone3_flags(&ctx) }.unwrap_or(1)
}

/// `fork(2)` always creates a new process with ordinary parent semantics.
#[tracepoint]
pub fn handle_process_fork(_ctx: TracePointContext) -> u32 {
    unsafe { stage_creation_flags(0) };
    0
}

/// `vfork(2)` uses ordinary parent semantics for attribution.
#[tracepoint]
pub fn handle_process_vfork(_ctx: TracePointContext) -> u32 {
    unsafe { stage_creation_flags(0) };
    0
}

/// Tracepoint handler for `syscalls/sys_enter_execve` — snapshots argv while
/// it is still mapped in the calling process.
#[tracepoint]
pub fn handle_execve(ctx: TracePointContext) -> u32 {
    unsafe {
        try_capture_argv(
            &ctx,
            tracepoint_offset(core::ptr::addr_of!(PROCESS_TRACEPOINT_OFFSETS.execve_argv)),
            EXEC_SYSCALL_EXECVE,
        )
    }
    .unwrap_or(1)
}

/// Tracepoint handler for `syscalls/sys_exit_execve` — drops any pending argv
/// snapshot left behind when `execve` fails.
#[tracepoint]
pub fn handle_execve_exit(_ctx: TracePointContext) -> u32 {
    let tid = bpf_get_current_pid_tgid() as u32;
    let _ = ARGV_PENDING.remove(&tid);
    0
}

/// Tracepoint handler for `syscalls/sys_exit_execveat` — drops any pending argv
/// snapshot left behind when `execveat` fails.
#[tracepoint]
pub fn handle_execveat_exit(_ctx: TracePointContext) -> u32 {
    let tid = bpf_get_current_pid_tgid() as u32;
    let _ = ARGV_PENDING.remove(&tid);
    0
}

/// Tracepoint handler for `syscalls/sys_enter_execveat`.
#[tracepoint]
pub fn handle_execveat(ctx: TracePointContext) -> u32 {
    unsafe {
        try_capture_argv(
            &ctx,
            tracepoint_offset(core::ptr::addr_of!(
                PROCESS_TRACEPOINT_OFFSETS.execveat_argv
            )),
            EXEC_SYSCALL_EXECVEAT,
        )
    }
    .unwrap_or(1)
}

#[inline(always)]
unsafe fn try_handle_exec(ctx: &TracePointContext) -> Result<u32, i64> {
    // Read the new-process TGID from the tracepoint format.
    let pid: u32 = ctx.read_at::<u32>(tracepoint_offset(core::ptr::addr_of!(
        PROCESS_TRACEPOINT_OFFSETS.exec_pid
    )))?;
    // PID of the thread that called `execve`, before `de_thread` renamed it.
    let old_pid: u32 = ctx.read_at::<u32>(tracepoint_offset(core::ptr::addr_of!(
        PROCESS_TRACEPOINT_OFFSETS.exec_old_pid
    )))?;

    let uid = bpf_get_current_uid_gid() as u32;

    // Read the __data_loc encoded value for `filename`.
    // Low 16 bits = byte offset of the string from ctx.as_ptr().
    // High 16 bits = string length (including null terminator).
    let data_loc: u32 = ctx.read_at::<u32>(tracepoint_offset(core::ptr::addr_of!(
        PROCESS_TRACEPOINT_OFFSETS.exec_filename
    )))?;
    let str_offset = (data_loc & 0xFFFF) as usize;
    let str_len = (data_loc >> 16) as usize;
    let fname_ptr = (ctx.as_ptr() as usize + str_offset) as *const u8;

    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    let (event_time_ns, source_seq) = event_metadata();
    let process_start_time = if PROCESS_START_TIMES.insert(&pid, &event_time_ns, 0).is_ok() {
        event_time_ns
    } else {
        let _ = PROCESS_START_TIMES.remove(&pid);
        record_map_full(PROCESS_FAMILY);
        0
    };
    let Some(mut entry) = PROCESS_RING.reserve::<ProcessEvent>(0) else {
        record_ring_full(PROCESS_FAMILY);
        return Ok(0);
    };
    let event = entry.as_mut_ptr();

    (*event).event_time_ns = event_time_ns;
    (*event).source_seq = source_seq;
    (*event).cgroup_id = bpf_get_current_cgroup_id();
    (*event).process_start_time = process_start_time;
    (*event).kind = PROCESS_EVENT_EXEC;
    (*event).pid = pid;
    (*event).uid = uid;
    crate::task_identity::capture(core::ptr::addr_of_mut!((*event).identity));
    attach_fork_relationship(event, pid);
    (*event).comm = comm;
    // Both paths are written straight into the ring entry: they do not fit the
    // 512-byte BPF stack. A failed read leaves an empty path, and the event is
    // still useful.
    (*event).exec_path = [0u8; EXEC_PATH_CAPACITY];
    let _ = bpf_probe_read_kernel_str_bytes(fname_ptr, &mut (*event).exec_path);
    (*event).exec_path_truncated = (str_len > EXEC_PATH_CAPACITY) as u8;
    crate::exec_file::capture(event);
    (*event).exec_syscall = 0;

    attach_pending_argv(event, old_pid);

    entry.submit(0);
    record_submitted(PROCESS_FAMILY);

    Ok(0)
}

#[inline(always)]
unsafe fn attach_fork_relationship(event: *mut ProcessEvent, pid: u32) {
    let Some(relationship) = PROCESS_PARENTS.get(&pid) else {
        (*event).parent_process_start_time = 0;
        (*event).parent_pid = 0;
        (*event).creator_tid = 0;
        (*event).creator_tgid = 0;
        (*event).parent_pid_derived = 0;
        return;
    };

    (*event).parent_process_start_time = relationship.parent_start_time;
    (*event).parent_pid = relationship.parent_pid;
    (*event).creator_tid = relationship.creator_tid;
    (*event).creator_tgid = relationship.creator_tgid;
    (*event).parent_pid_derived = relationship.parent_pid_derived;
}

#[inline(always)]
unsafe fn try_handle_fork(ctx: &TracePointContext) -> Result<u32, i64> {
    let trace_parent_tid = ctx.read_at::<u32>(tracepoint_offset(core::ptr::addr_of!(
        PROCESS_TRACEPOINT_OFFSETS.fork_parent_pid
    )))?;
    let child_tid = ctx.read_at::<u32>(tracepoint_offset(core::ptr::addr_of!(
        PROCESS_TRACEPOINT_OFFSETS.fork_child_pid
    )))?;
    let pid_tgid = bpf_get_current_pid_tgid();
    let creator_tgid = (pid_tgid >> 32) as u32;
    let creator_tid = pid_tgid as u32;

    if child_tid == 0 || creator_tgid == 0 || trace_parent_tid != creator_tid {
        return Ok(0);
    }

    let flags = CREATION_FLAGS.get(&creator_tid).copied().unwrap_or(0);
    let _ = CREATION_FLAGS.remove(&creator_tid);
    if flags & NAMESPACE_FLAGS as u64 != 0 {
        let _ = crate::namespace::report_clone(flags);
    }

    if flags & CLONE_THREAD != 0 {
        // A new task in the same thread group is not a process parent edge.
        // Remove a stale PID-reuse entry instead of letting it reach exec.
        let _ = PROCESS_PARENTS.remove(&child_tid);
        return Ok(0);
    }

    let relationship = ForkRelationship {
        parent_start_time: current_process_start_time(creator_tgid),
        // `parent_pid` in the tracepoint is the creator TID. The helper gives
        // us both identities, so process parentage uses the creator TGID.
        // CLONE_PARENT cannot be resolved with stable helpers. In that case
        // this is explicitly an approximation and userspace marks it Derived.
        parent_pid: creator_tgid,
        creator_tid,
        creator_tgid,
        parent_pid_derived: ((flags & CLONE_PARENT) != 0) as u8,
        _pad: [0u8; 3],
    };

    let (event_time_ns, source_seq) = event_metadata();
    let process_start_time = if PROCESS_START_TIMES
        .insert(&child_tid, &event_time_ns, 0)
        .is_ok()
    {
        event_time_ns
    } else {
        let _ = PROCESS_START_TIMES.remove(&child_tid);
        record_map_full(PROCESS_FAMILY);
        0
    };
    // A live PID cannot still belong to the startup inventory generation.
    // Remove a stale entry eagerly in case its exit was missed.
    let _ = PROCESS_INVENTORY.remove(&child_tid);
    if PROCESS_PARENTS
        .insert(&child_tid, &relationship, 0)
        .is_err()
    {
        record_map_full(PROCESS_FAMILY);
    }

    let Some(mut entry) = PROCESS_RING.reserve::<ProcessEvent>(0) else {
        record_ring_full(PROCESS_FAMILY);
        return Ok(0);
    };
    let event = entry.as_mut_ptr();
    (*event).event_time_ns = event_time_ns;
    (*event).source_seq = source_seq;
    (*event).cgroup_id = bpf_get_current_cgroup_id();
    (*event).process_start_time = process_start_time;
    (*event).parent_process_start_time = relationship.parent_start_time;
    (*event).kind = PROCESS_EVENT_FORK;
    (*event).pid = child_tid;
    (*event).uid = bpf_get_current_uid_gid() as u32;
    crate::task_identity::capture(core::ptr::addr_of_mut!((*event).identity));
    (*event).parent_pid = relationship.parent_pid;
    (*event).creator_tid = relationship.creator_tid;
    (*event).creator_tgid = relationship.creator_tgid;
    (*event).comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
    (*event).image = [0u8; PROCESS_IMAGE_CAPACITY];
    (*event).exec_path = [0u8; EXEC_PATH_CAPACITY];
    (*event).exec_flags = 0;
    (*event)._pad = 0;
    (*event).args_len = 0;
    (*event).args_count = 0;
    (*event).args_truncated = 0;
    (*event).exec_path_truncated = 0;
    (*event).parent_pid_derived = relationship.parent_pid_derived;
    (*event).exec_syscall = 0;

    entry.submit(0);
    record_submitted(PROCESS_FAMILY);
    Ok(0)
}

#[inline(always)]
unsafe fn try_capture_clone_flags(ctx: &TracePointContext) -> Result<u32, i64> {
    let flags = ctx.read_at::<u64>(tracepoint_offset(core::ptr::addr_of!(
        PROCESS_TRACEPOINT_OFFSETS.clone_flags
    )))?;
    stage_creation_flags(flags & !CLONE_SIGNAL_MASK);
    Ok(0)
}

#[inline(always)]
unsafe fn try_capture_clone3_flags(ctx: &TracePointContext) -> Result<u32, i64> {
    let args = ctx.read_at::<u64>(tracepoint_offset(core::ptr::addr_of!(
        PROCESS_TRACEPOINT_OFFSETS.clone3_args
    )))?;
    let flags = if args == 0 {
        0
    } else {
        bpf_probe_read_user::<u64>(args as *const u64)?
    };
    stage_creation_flags(flags);
    Ok(0)
}

#[inline(always)]
unsafe fn stage_creation_flags(flags: u64) {
    let creator_tid = bpf_get_current_pid_tgid() as u32;
    if CREATION_FLAGS.insert(&creator_tid, &flags, 0).is_err() {
        record_map_full(PROCESS_FAMILY);
    }
}

/// Move the argv captured at `execve` entry into the outgoing event.
///
/// The snapshot is keyed by the thread that entered `execve`. When a
/// non-leader thread execs, `de_thread` has already given it the group
/// leader's PID by the time this tracepoint fires, so `old_pid` is always
/// the TID that actually entered `execve`. Keying on `old_pid` (rather than
/// checking the leader's TID first) prevents a stale snapshot left by an
/// earlier failed `execve` on the leader thread from overriding the real argv.
#[inline(always)]
unsafe fn attach_pending_argv(event: *mut ProcessEvent, old_pid: u32) {
    let tid = bpf_get_current_pid_tgid() as u32;
    let key = if old_pid != 0 { old_pid } else { tid };
    let pending = ARGV_PENDING.get(&key);

    let Some(snapshot) = pending else {
        // No kernel capture. Userspace leaves CommandLine absent.
        (*event).args_len = 0;
        (*event).args_count = 0;
        (*event).args_truncated = 0;
        (*event).exec_syscall = 0;
        return;
    };

    (*event).args_len = snapshot.len;
    (*event).args_count = snapshot.count;
    (*event).args_truncated = snapshot.truncated;
    (*event).exec_syscall = snapshot.syscall;
    (*event).args = snapshot.args;

    let _ = ARGV_PENDING.remove(&key);
}

#[inline(always)]
unsafe fn try_capture_argv(
    ctx: &TracePointContext,
    argv_offset: usize,
    syscall: u8,
) -> Result<u32, i64> {
    let argv: u64 = ctx.read_at::<u64>(argv_offset)?;

    let Some(scratch) = ARGV_SCRATCH.get_ptr_mut(0) else {
        return Ok(0);
    };
    (*scratch).len = 0;
    (*scratch).count = 0;
    (*scratch).truncated = 0;
    (*scratch).syscall = syscall;
    (*scratch)._pad = [0u8; 2];
    core::ptr::write_bytes((*scratch).args.as_mut_ptr(), 0, ARGV_CAPACITY);

    if argv != 0 {
        read_argv(scratch, argv as *const *const u8);
    }

    // Insert unconditionally, even when nothing was captured: an empty entry
    // still overwrites any snapshot left behind by an earlier failed `execve`
    // on this thread, so a later exec can never pick up stale argv.
    let tid = bpf_get_current_pid_tgid() as u32;
    let snapshot = &*scratch.cast::<ArgvSnapshot>();
    if ARGV_PENDING.insert(&tid, snapshot, 0).is_err() {
        record_map_full(PROCESS_FAMILY);
    }

    Ok(0)
}

/// Restate the `0..ARGV_CAPACITY` bound right where the offset is added to the
/// map pointer. LLVM can prove a pure Rust mask redundant after
/// `offset >= ARGV_CAPACITY` and drop it, while older verifiers (such as Linux
/// 5.10) lose scalar range tracking across helper calls and stack spills.
#[inline(always)]
unsafe fn mask_argv_offset(mut value: usize) -> usize {
    core::arch::asm!("{0} &= {1}", inout(reg) value, const ARGV_CAPACITY - 1);
    value
}

/// Walk the userspace argv vector into `scratch`, NUL-separating entries.
///
/// Stops at the argv terminator, at [`ARGV_MAX_ARGS`] entries, or when the
/// next argument no longer fits [`ARGV_CAPACITY`], flagging `truncated` in
/// the latter two cases.
#[inline(always)]
unsafe fn read_argv(scratch: *mut ArgvScratch, argv: *const *const u8) {
    let capture = rustinel_ebpf_common::argv::capture_argv(
        &mut (*scratch).args,
        |index| {
            let arg_ptr = bpf_probe_read_user::<*const u8>(argv.add(index)).map_err(|_| ())?;
            Ok((!arg_ptr.is_null()).then_some(arg_ptr))
        },
        |arg_ptr, dest| {
            bpf_probe_read_user_str_bytes(arg_ptr, dest)
                .map(|written| written.len())
                .map_err(|_| ())
        },
        |offset| mask_argv_offset(offset),
    );
    (*scratch).len = capture.len;
    (*scratch).count = capture.count;
    (*scratch).truncated = capture.truncated;
}

#[inline(always)]
unsafe fn try_handle_exit(_ctx: &TracePointContext) -> Result<u32, i64> {
    let pid_tgid = aya_ebpf::helpers::bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;

    // `sched_process_exit` fires for individual threads. Emit a process-stop
    // event only for the thread-group leader so shared ProcessCache eviction
    // tracks processes rather than worker-thread churn.
    if pid == 0 || pid != tid {
        return Ok(0);
    }

    let uid = bpf_get_current_uid_gid() as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);
    let process_start_time = current_process_start_time(pid);

    let Some(mut entry) = PROCESS_RING.reserve::<ProcessEvent>(0) else {
        let _ = PROCESS_START_TIMES.remove(&pid);
        let _ = PROCESS_PARENTS.remove(&pid);
        record_ring_full(PROCESS_FAMILY);
        return Ok(0);
    };
    let event = entry.as_mut_ptr();
    let (event_time_ns, source_seq) = event_metadata();

    (*event).event_time_ns = event_time_ns;
    (*event).source_seq = source_seq;
    (*event).cgroup_id = bpf_get_current_cgroup_id();
    (*event).process_start_time = process_start_time;
    (*event).parent_process_start_time = 0;
    (*event).kind = PROCESS_EVENT_EXIT;
    (*event).pid = pid;
    (*event).uid = uid;
    crate::task_identity::capture(core::ptr::addr_of_mut!((*event).identity));
    (*event).parent_pid = 0;
    (*event).creator_tid = 0;
    (*event).creator_tgid = 0;
    (*event).comm = comm;
    (*event).image = [0u8; PROCESS_IMAGE_CAPACITY];
    (*event).exec_path = [0u8; EXEC_PATH_CAPACITY];
    (*event).exec_flags = 0;
    (*event)._pad = 0;
    (*event).args_len = 0;
    (*event).args_count = 0;
    (*event).args_truncated = 0;
    (*event).exec_path_truncated = 0;
    (*event).parent_pid_derived = 0;
    (*event).exec_syscall = 0;

    entry.submit(0);
    let _ = PROCESS_START_TIMES.remove(&pid);
    let _ = PROCESS_PARENTS.remove(&pid);
    let _ = PROCESS_INVENTORY.remove(&pid);
    record_submitted(PROCESS_FAMILY);

    Ok(0)
}
