//! A process making memory of its own executable, which is how code gets to run
//! without a file.
//!
//! | Program              | Hook                            |
//! |----------------------|---------------------------------|
//! | `handle_exec_change` | `kprobe/security_file_mprotect` |
//! | `handle_exec_map`    | `kprobe/security_mmap_file`     |
//!
//! `mprotect` is reported when it adds the right to execute, `mmap` when the
//! new memory has it from the start. Program files and libraries mapped the
//! normal way are left out: from a file on disk, and not writable.
//!
//! The kernel maps a program through the same function while it starts it.
//! That file is `mm->exe_file` by then and is left out too: the process event
//! already says that it was a memfd or deleted.
//!
//! Both probes run before the kernel decides, so a request that a security
//! module then refuses is reported as well. Field offsets come from the running
//! kernel's BTF; nothing is read until the loader has stored a complete layout.

use aya_ebpf::{
    bindings::BPF_F_RDONLY_PROG,
    helpers::{
        bpf_get_current_comm, bpf_get_current_task, bpf_ktime_get_boot_ns, bpf_probe_read_kernel,
    },
    macros::{kprobe, map},
    maps::{Array, LruHashMap},
    programs::ProbeContext,
};

use crate::agent_access::other_than_agent;
use crate::events::event_metadata;
use crate::process::{current_process_start_time, PROCESS_RING};
use crate::self_injection_abi::{
    file_kind, Region, SelfInjectionEvent, SelfInjectionOffsets, FLAG_MMAP, FLAG_WRITABLE,
    MEMORY_ANONYMOUS, MEMORY_FILE, PROT_EXEC, PROT_WRITE, REPEAT_AFTER_NS, VM_EXEC,
};
use crate::telemetry::{record_ring_full, record_submitted, PROCESS_FAMILY};

/// Written once by the loader, then frozen; see `src/sensor/linux/map_freeze.rs`.
#[map]
static SELF_INJECTION_OFFSETS: Array<SelfInjectionOffsets> =
    Array::with_max_entries(1, BPF_F_RDONLY_PROG);

/// One kind of change as it is reported. The start time keeps a reused PID
/// apart.
#[repr(C)]
#[derive(Clone, Copy)]
struct ChangeKey {
    start: u64,
    pid: u32,
    /// `MEMORY_*` in the upper half, `FLAG_*` in the lower one.
    change: u32,
}

/// When each kind of change was reported last.
#[map]
static CHANGE_REPORTED: LruHashMap<ChangeKey, u64> = LruHashMap::with_max_entries(4096, 0);

#[kprobe]
pub fn handle_exec_change(ctx: ProbeContext) -> u32 {
    unsafe { try_change(&ctx) }.unwrap_or(0)
}

#[kprobe]
pub fn handle_exec_map(ctx: ProbeContext) -> u32 {
    unsafe { try_map(&ctx) }.unwrap_or(0)
}

#[inline(always)]
unsafe fn read<T: Copy>(pointer: u64, offset: u32) -> Option<T> {
    if pointer == 0 {
        return None;
    }
    bpf_probe_read_kernel((pointer + (offset & 0xffff) as u64) as *const T).ok()
}

#[inline(always)]
fn offsets() -> Option<&'static SelfInjectionOffsets> {
    SELF_INJECTION_OFFSETS
        .get(0)
        .filter(|offsets| offsets.enabled != 0)
}

#[inline(always)]
const fn writable(prot: u64) -> u32 {
    if prot & PROT_WRITE != 0 {
        FLAG_WRITABLE
    } else {
        0
    }
}

/// `security_file_mprotect(vma, reqprot, prot)`, once for each mapping in the
/// range.
#[inline(always)]
unsafe fn try_change(ctx: &ProbeContext) -> Option<u32> {
    let prot: u64 = ctx.arg(2)?;
    if prot & PROT_EXEC == 0 {
        return None;
    }
    let offsets = offsets()?;
    let vma: u64 = ctx.arg(0)?;
    if read::<u64>(vma, offsets.vma_flags)? & VM_EXEC != 0 {
        return None;
    }
    let start = read::<u64>(vma, offsets.vma_start)?;
    let end = read::<u64>(vma, offsets.vma_end)?;
    let file = read::<u64>(vma, offsets.vma_file)?;
    let kind = if file != 0 {
        let inode = read::<u64>(file, offsets.file_inode)?;
        file_kind(
            read::<u32>(inode, offsets.inode_nlink)?,
            read::<u64>(vma, offsets.vma_anon_vma)? != 0,
        )
    } else {
        let mm = read::<u64>(vma, offsets.vma_mm)?;
        Region {
            start,
            end,
            start_brk: read::<u64>(mm, offsets.mm_start_brk)?,
            brk: read::<u64>(mm, offsets.mm_brk)?,
            start_stack: read::<u64>(mm, offsets.mm_start_stack)?,
        }
        .kind()
    };
    report(kind, writable(prot), start, end.wrapping_sub(start))
}

/// `security_mmap_file(file, prot, flags)`.
#[inline(always)]
unsafe fn try_map(ctx: &ProbeContext) -> Option<u32> {
    let prot: u64 = ctx.arg(1)?;
    if prot & PROT_EXEC == 0 {
        return None;
    }
    let offsets = offsets()?;
    let file: u64 = ctx.arg(0)?;
    let kind = if file == 0 {
        MEMORY_ANONYMOUS
    } else {
        let inode = read::<u64>(file, offsets.file_inode)?;
        let kind = file_kind(read::<u32>(inode, offsets.inode_nlink)?, false);
        if kind == MEMORY_FILE && prot & PROT_WRITE == 0 {
            return None;
        }
        let mm = read::<u64>(bpf_get_current_task() as u64, offsets.task_mm)?;
        if read::<u64>(mm, offsets.mm_exe_file)? == file {
            return None;
        }
        kind
    };
    report(kind, writable(prot) | FLAG_MMAP, 0, 0)
}

/// Send the change, unless this process did the same a moment ago.
#[inline(always)]
unsafe fn report(kind: u32, flags: u32, address: u64, size: u64) -> Option<u32> {
    let (_, pid, _) = other_than_agent()?;
    let key = ChangeKey {
        start: current_process_start_time(pid),
        pid,
        change: kind << 16 | flags,
    };
    let now = bpf_ktime_get_boot_ns();
    if let Some(reported) = CHANGE_REPORTED.get(&key) {
        if now.wrapping_sub(*reported) < REPEAT_AFTER_NS {
            return None;
        }
    }
    let Some(mut entry) = PROCESS_RING.reserve::<SelfInjectionEvent>(0) else {
        record_ring_full(PROCESS_FAMILY);
        return None;
    };
    let (event_time_ns, source_seq) = event_metadata();
    entry.write(SelfInjectionEvent {
        event_time_ns,
        source_seq,
        process_start_time: key.start,
        address,
        size,
        pid,
        uid: crate::task_identity::effective_uid().unwrap_or(u32::MAX),
        kind,
        flags,
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
    });
    entry.submit(0);
    record_submitted(PROCESS_FAMILY);
    // After the event is out, so a full ring does not silence the next minute.
    let _ = CHANGE_REPORTED.insert(&key, &now, 0);
    Some(0)
}
