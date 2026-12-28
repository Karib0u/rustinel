//! One process reaching into another.
//!
//! | Program                    | Hook                                  |
//! |----------------------------|---------------------------------------|
//! | `handle_ptrace_access`     | `kprobe/security_ptrace_access_check` |
//! | `handle_ptrace_traceme`    | `kprobe/security_ptrace_traceme`      |
//! | `handle_ptrace_request`    | `syscalls/sys_enter_ptrace`           |
//! | `handle_process_vm_readv`  | `syscalls/sys_enter_process_vm_readv` |
//! | `handle_process_vm_writev` | `syscalls/sys_enter_process_vm_writev`|
//! | `handle_pidfd_getfd`       | `syscalls/sys_enter_pidfd_getfd`      |
//! | `handle_mem_open`          | `kprobe/mem_open`                     |
//! | `handle_proc_mem_open`     | `kprobe/proc_mem_open`, as a fallback |
//!
//! Every operation has to pass `security_ptrace_access_check`, which knows the
//! target process but not which operation asked. So the hooks on the operations
//! note what the thread is about to do, the entry probe on the check adds the
//! target, and its return probe `handle_ptrace_access_exit` sends the event
//! with the kernel's answer. The target's `tgid` is found through BTF.
//!
//! `PTRACE_TRACEME` needs no such check and has a hook of its own, with
//! `handle_ptrace_traceme_exit` on its return: a loader can fork a child that
//! offers itself and then rewrite the child without ever attaching.
//!
//! `mem_open` opens `/proc/<pid>/mem` and nothing else. It calls
//! `proc_mem_open`, which some compilers build into it, so a probe there may
//! never run. That one is used only where `mem_open` cannot be probed.
//!
//! `handle_proc_mem_open_exit` is a return probe on whichever is used. It drops
//! the note of an open that failed before the check, which a later read of
//! `/proc/<pid>/stack` by the same thread would otherwise pick up.
//!
//! The kernel compares user IDs and capabilities before it calls the hook. An
//! attempt it refuses on those grounds is reported by `refused_access.rs`. It
//! skips the hook when a thread group inspects itself, and so do these probes.
//!
//! The agent is a target like any other. Userspace raises an alert for it, so
//! for the agent every attempt is sent, repeated or not named by any hook.

use core::ptr::{addr_of, read_volatile};

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_boot_ns, bpf_probe_read_user,
    },
    macros::{kprobe, kretprobe, map, tracepoint},
    maps::LruHashMap,
    programs::{ProbeContext, RetProbeContext, TracePointContext},
};

use crate::agent_access::{other_than_agent, thread_group};
use crate::events::event_metadata;
use crate::process::{current_process_start_time, process_start_time, PROCESS_RING};
use crate::process_access_abi::{
    method_for, ptrace_method, ProcessAccessEvent, ProcessAccessOffsets, RemoteRange, MAX_VECTORS,
    METHOD_PIDFD_GETFD, METHOD_PROCESS_VM_READV, METHOD_PROCESS_VM_WRITEV, METHOD_PROC_MEM_READ,
    METHOD_PROC_MEM_WRITE, METHOD_PTRACE_TRACEME, METHOD_UNKNOWN, PTRACE_MODE_ATTACH,
    REPEAT_AFTER_NS, SIZE_UNKNOWN,
};
use crate::telemetry::{record_ring_full, record_submitted, PROCESS_FAMILY};

#[no_mangle]
pub static PROCESS_ACCESS_OFFSETS: ProcessAccessOffsets = ProcessAccessOffsets {
    ptrace_request: 0,
    readv_vectors: 0,
    readv_count: 0,
    writev_vectors: 0,
    writev_count: 0,
};

/// What a thread is about to do. The vectors stay where they are, in the
/// caller's memory, until an event needs them.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Note {
    pub method: u32,
    pub vector_count: u32,
    pub vectors: u64,
}

impl Note {
    pub const NONE: Self = Self::of(METHOD_UNKNOWN);

    const fn of(method: u32) -> Self {
        Self {
            method,
            vector_count: 0,
            vectors: 0,
        }
    }
}

/// The operation each thread started last. LRU, because a call that fails
/// before the check leaves its note behind.
#[map]
static ACCESS_METHODS: LruHashMap<u64, Note> = LruHashMap::with_max_entries(1024, 0);

/// An access seen at entry of the kernel's check, waiting for the answer.
#[repr(C)]
#[derive(Clone, Copy)]
struct Pending {
    note: Note,
    /// The process on the other side: the target, or for
    /// `METHOD_PTRACE_TRACEME` the parent that becomes the tracer.
    other_start: u64,
    other: u32,
    /// For `METHOD_PTRACE_TRACEME`: the effective user of the tracer.
    uid: u32,
}

/// Checks in progress, by thread. A thread is in at most one at a time; LRU so
/// an entry whose return probe was missed is evicted rather than kept.
#[map]
static ACCESS_PENDING: LruHashMap<u64, Pending> = LruHashMap::with_max_entries(1024, 0);

/// One access as it is reported. The start times keep a reused PID apart.
#[repr(C)]
#[derive(Clone, Copy)]
struct AccessKey {
    source_start: u64,
    target_start: u64,
    source: u32,
    target: u32,
    method: u32,
    ret: i32,
}

/// When each access was reported last.
#[map]
static ACCESS_REPORTED: LruHashMap<AccessKey, u64> = LruHashMap::with_max_entries(4096, 0);

#[kprobe]
pub fn handle_ptrace_access(ctx: ProbeContext) -> u32 {
    unsafe { try_access(&ctx) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_ptrace_access_exit(ctx: RetProbeContext) -> u32 {
    unsafe { try_answered(&ctx) }.unwrap_or(0)
}

#[kprobe]
pub fn handle_ptrace_traceme(ctx: ProbeContext) -> u32 {
    unsafe { try_traceme(&ctx) }.unwrap_or(0)
}

#[kretprobe]
pub fn handle_ptrace_traceme_exit(ctx: RetProbeContext) -> u32 {
    unsafe { try_answered(&ctx) }.unwrap_or(0)
}

#[tracepoint]
pub fn handle_ptrace_request(ctx: TracePointContext) -> u32 {
    // Loader-patched; a volatile read keeps the zero initializer from being folded in.
    let offset = unsafe { read_volatile(addr_of!(PROCESS_ACCESS_OFFSETS.ptrace_request)) } as usize;
    if offset == 0 {
        return 0;
    }
    let Ok(request) = (unsafe { ctx.read_at::<u64>(offset) }) else {
        return 0;
    };
    // Debuggers issue thousands of other requests; those cost no map access.
    if let Some(method) = ptrace_method(request) {
        note(Note::of(method));
    }
    0
}

#[tracepoint]
pub fn handle_process_vm_readv(ctx: TracePointContext) -> u32 {
    // Loader-patched, like the offset above.
    let (vectors, count) = unsafe {
        (
            read_volatile(addr_of!(PROCESS_ACCESS_OFFSETS.readv_vectors)),
            read_volatile(addr_of!(PROCESS_ACCESS_OFFSETS.readv_count)),
        )
    };
    note(vm_note(&ctx, METHOD_PROCESS_VM_READV, vectors, count));
    0
}

#[tracepoint]
pub fn handle_process_vm_writev(ctx: TracePointContext) -> u32 {
    let (vectors, count) = unsafe {
        (
            read_volatile(addr_of!(PROCESS_ACCESS_OFFSETS.writev_vectors)),
            read_volatile(addr_of!(PROCESS_ACCESS_OFFSETS.writev_count)),
        )
    };
    note(vm_note(&ctx, METHOD_PROCESS_VM_WRITEV, vectors, count));
    0
}

#[tracepoint]
pub fn handle_pidfd_getfd(_ctx: TracePointContext) -> u32 {
    note(Note::of(METHOD_PIDFD_GETFD));
    0
}

#[kprobe]
pub fn handle_mem_open(_ctx: ProbeContext) -> u32 {
    note_mem_open();
    0
}

/// `maps`, `smaps` and `environ` open through the same function in read mode.
#[kprobe]
pub fn handle_proc_mem_open(ctx: ProbeContext) -> u32 {
    let mode: u32 = ctx.arg(1).unwrap_or(0);
    if mode & PTRACE_MODE_ATTACH != 0 {
        note_mem_open();
    }
    0
}

#[inline(always)]
fn note_mem_open() {
    note(Note::of(if crate::file::opening_for_write() {
        METHOD_PROC_MEM_WRITE
    } else {
        METHOD_PROC_MEM_READ
    }));
}

#[kretprobe]
pub fn handle_proc_mem_open_exit(_ctx: RetProbeContext) -> u32 {
    let _ = ACCESS_METHODS.remove(&bpf_get_current_pid_tgid());
    0
}

#[inline(always)]
fn vm_note(ctx: &TracePointContext, method: u32, vectors: u32, count: u32) -> Note {
    let mut note = Note::of(method);
    if vectors != 0 && count != 0 {
        unsafe {
            note.vectors = ctx.read_at::<u64>(vectors as usize).unwrap_or(0);
            note.vector_count = ctx.read_at::<u64>(count as usize).unwrap_or(0) as u32;
        }
    }
    note
}

#[inline(always)]
fn note(note: Note) {
    let _ = ACCESS_METHODS.insert(&bpf_get_current_pid_tgid(), &note, 0);
}

/// Add up the remote vectors. The kernel has just copied them itself, so they
/// are in memory.
#[inline(always)]
unsafe fn read_range(vectors: u64, count: u32) -> RemoteRange {
    let mut range = RemoteRange::default();
    let mut i = 0;
    while i < MAX_VECTORS {
        if i >= count {
            return range;
        }
        let vector = vectors.wrapping_add(i as u64 * 16) as *const [u64; 2];
        let Ok([base, len]) = bpf_probe_read_user(vector) else {
            range.size = SIZE_UNKNOWN;
            return range;
        };
        range.add(base, len);
        i += 1;
    }
    if count > MAX_VECTORS {
        range.size = SIZE_UNKNOWN;
    }
    range
}

/// What this thread's access check of `target` is for, or `None` if it is not
/// reported.
#[inline(always)]
fn take_note(mode: u32, target_is_agent: bool) -> Option<Note> {
    let thread = bpf_get_current_pid_tgid();
    let mut noted = match unsafe { ACCESS_METHODS.get(&thread) } {
        Some(note) => *note,
        None => Note::NONE,
    };
    if noted.method != METHOD_UNKNOWN {
        let _ = ACCESS_METHODS.remove(&thread);
    }
    noted.method = match method_for(mode, noted.method) {
        Some(method) => method,
        None if target_is_agent => METHOD_UNKNOWN,
        None => return None,
    };
    Some(noted)
}

#[inline(always)]
unsafe fn try_access(ctx: &ProbeContext) -> Option<u32> {
    let (agent, _, _) = other_than_agent()?;
    let mode: u32 = ctx.arg(1)?;
    if mode & PTRACE_MODE_ATTACH == 0 {
        return None;
    }
    crate::refused_access::forget_check();
    let task: u64 = ctx.arg(0)?;
    let target = thread_group(task)?;
    remember(Pending {
        note: take_note(mode, target == agent)?,
        other_start: process_start_time(target, task),
        other: target,
        uid: 0,
    })
}

/// The kernel passes the parent that is about to trace the current process.
#[inline(always)]
unsafe fn try_traceme(ctx: &ProbeContext) -> Option<u32> {
    let (agent, _, _) = other_than_agent()?;
    let parent: u64 = ctx.arg(0)?;
    let tracer = thread_group(parent)?;
    if tracer == agent {
        return None;
    }
    remember(Pending {
        note: Note::of(METHOD_PTRACE_TRACEME),
        other_start: process_start_time(tracer, parent),
        other: tracer,
        uid: crate::task_identity::effective_uid_of(parent).unwrap_or(u32::MAX),
    })
}

#[inline(always)]
unsafe fn remember(pending: Pending) -> Option<u32> {
    ACCESS_PENDING
        .insert(&bpf_get_current_pid_tgid(), &pending, 0)
        .ok()?;
    Some(0)
}

/// Report the access this thread started, with the kernel's answer.
#[inline(always)]
unsafe fn try_answered(ctx: &RetProbeContext) -> Option<u32> {
    let thread = bpf_get_current_pid_tgid();
    let pending = *ACCESS_PENDING.get(&thread)?;
    let _ = ACCESS_PENDING.remove(&thread);
    // Both hooks return `int`; the upper half of the register is not defined.
    let ret = ctx.ret::<u64>() as i32;
    if pending.note.method == METHOD_PTRACE_TRACEME {
        submit_traceme(pending.other, pending.other_start, pending.uid, ret)
    } else {
        submit(pending.other, pending.other_start, pending.note, ret)
    }
}

/// Report an access to `task` that the kernel refused with `ret` before it
/// called the hook.
#[inline(always)]
pub unsafe fn submit_refused(task: u64, mode: u32, ret: i32) -> Option<u32> {
    let (agent, _, _) = other_than_agent()?;
    let target = thread_group(task)?;
    let note = take_note(mode, target == agent)?;
    submit(target, process_start_time(target, task), note, ret)
}

/// Report what the current process did to `target`.
#[inline(always)]
unsafe fn submit(target: u32, target_start: u64, note: Note, ret: i32) -> Option<u32> {
    let (agent, source, tid) = other_than_agent()?;
    report(
        AccessKey {
            source_start: current_process_start_time(source),
            target_start,
            source,
            target,
            method: note.method,
            ret,
        },
        crate::task_identity::effective_uid().unwrap_or(u32::MAX),
        tid,
        bpf_get_current_comm().unwrap_or([0; 16]),
        note,
        target == agent,
    )
}

/// Report that the current process offered itself to its parent, `tracer`.
#[inline(always)]
unsafe fn submit_traceme(tracer: u32, tracer_start: u64, uid: u32, ret: i32) -> Option<u32> {
    let target = (bpf_get_current_pid_tgid() >> 32) as u32;
    report(
        AccessKey {
            source_start: tracer_start,
            target_start: current_process_start_time(target),
            source: tracer,
            target,
            method: METHOD_PTRACE_TRACEME,
            ret,
        },
        uid,
        0,
        [0; 16],
        Note::of(METHOD_PTRACE_TRACEME),
        false,
    )
}

/// Send an answered access, unless the same one was reported a moment ago.
/// With `send_repeats` it is sent and marked instead.
#[inline(always)]
unsafe fn report(
    key: AccessKey,
    uid: u32,
    tid: u32,
    comm: [u8; 16],
    note: Note,
    send_repeats: bool,
) -> Option<u32> {
    let now = bpf_ktime_get_boot_ns();
    let repeated = match ACCESS_REPORTED.get(&key) {
        Some(reported) => now.wrapping_sub(*reported) < REPEAT_AFTER_NS,
        None => false,
    };
    if repeated && !send_repeats {
        return None;
    }
    let range = read_range(note.vectors, note.vector_count);
    let Some(mut entry) = PROCESS_RING.reserve::<ProcessAccessEvent>(0) else {
        record_ring_full(PROCESS_FAMILY);
        return None;
    };
    let (event_time_ns, source_seq) = event_metadata();
    entry.write(ProcessAccessEvent {
        event_time_ns,
        source_seq,
        process_start_time: key.source_start,
        target_start_time: key.target_start,
        pid: key.source,
        target_pid: key.target,
        uid,
        method: key.method,
        ret: key.ret,
        vectors: note.vector_count,
        range,
        tid,
        repeated: repeated as u32,
        comm,
    });
    entry.submit(0);
    record_submitted(PROCESS_FAMILY);
    // After the event is out, so a full ring does not silence the next minute.
    if !repeated {
        let _ = ACCESS_REPORTED.insert(&key, &now, 0);
    }
    Some(0)
}
