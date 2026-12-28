//! Kernel module loads.
//!
//! | Program                | Hook                                |
//! |------------------------|-------------------------------------|
//! | `handle_module_load`   | `module/module_load`                |
//! | `handle_module_file`   | `kprobe/security_kernel_read_file`  |
//! | `handle_module_memory` | `kprobe/security_kernel_load_data`  |
//!
//! The tracepoint fires in the thread that asked for the load, after the kernel
//! has verified and linked the module and right before the module's own code
//! runs. It covers `init_module` and `finit_module` from any ABI, and a load
//! the kernel refuses never reaches it. A module whose init function then
//! returns an error is still reported, because its code ran.
//!
//! The tracepoint does not say where the module came from. `finit_module`
//! passes its file to `security_kernel_read_file` first, and `init_module`
//! calls `security_kernel_load_data`, which has no file. Both leave a note for
//! the thread and the later one wins, so a path read earlier for another
//! purpose, such as firmware, is never taken for the module's.

use core::ptr::{addr_of, addr_of_mut, read_volatile};

use aya_ebpf::{
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_probe_read_kernel_str_bytes,
    },
    macros::{kprobe, map, tracepoint},
    maps::{LruHashMap, PerCpuArray},
    programs::{ProbeContext, TracePointContext},
    EbpfContext,
};

use crate::events::event_metadata;
use crate::module_load_abi::{
    ModuleLoadEvent, ModuleTracepointOffsets, MODULE_FROM_MEMFD, MODULE_FROM_MEMORY,
    MODULE_NAME_CAPACITY, MODULE_PATH_CAPACITY,
};
use crate::process::{current_process_start_time, PROCESS_RING};
use crate::telemetry::{record_map_full, record_ring_full, record_submitted, PROCESS_FAMILY};

const _: () = assert!(MODULE_PATH_CAPACITY == crate::events::FILE_PATH_LEN);

#[no_mangle]
pub static MODULE_TRACEPOINT_OFFSETS: ModuleTracepointOffsets =
    ModuleTracepointOffsets { taints: 0, name: 0 };

/// Where the module a thread is loading came from.
#[repr(C)]
#[derive(Clone, Copy)]
struct ModuleSource {
    flags: u32,
    _pad: u32,
    path: [u8; MODULE_PATH_CAPACITY],
}

/// By thread. LRU, because a load the kernel refuses leaves its entry behind.
#[map]
static MODULE_SOURCES: LruHashMap<u64, ModuleSource> = LruHashMap::with_max_entries(256, 0);

/// Too large for the eBPF stack.
#[map]
static MODULE_SOURCE_SCRATCH: PerCpuArray<ModuleSource> = PerCpuArray::with_max_entries(1, 0);

#[kprobe]
pub fn handle_module_file(ctx: ProbeContext) -> u32 {
    let file: u64 = ctx.arg(0).unwrap_or(0);
    unsafe { note_source(0, file) }.unwrap_or(0)
}

#[kprobe]
pub fn handle_module_memory(_ctx: ProbeContext) -> u32 {
    unsafe { note_source(MODULE_FROM_MEMORY, 0) }.unwrap_or(0)
}

#[tracepoint]
pub fn handle_module_load(ctx: TracePointContext) -> u32 {
    unsafe { try_module_load(&ctx) }.unwrap_or(0)
}

#[inline(always)]
unsafe fn note_source(flags: u32, file: u64) -> Option<u32> {
    let thread = bpf_get_current_pid_tgid();
    let source = MODULE_SOURCE_SCRATCH.get_ptr_mut(0)?;
    (*source).flags = flags;
    (*source)._pad = 0;
    (*source).path = [0; MODULE_PATH_CAPACITY];
    if file != 0 {
        // An unresolved path stays empty, and still replaces an older note.
        let memfd = crate::exec_file::resolve_file_path_or_memfd(file, &mut (*source).path);
        if memfd == Some(true) {
            (*source).flags = flags | MODULE_FROM_MEMFD;
        }
    }
    if MODULE_SOURCES.insert(&thread, &*source, 0).is_err() {
        record_map_full(PROCESS_FAMILY);
        let _ = MODULE_SOURCES.remove(&thread);
    }
    Some(0)
}

#[inline(always)]
unsafe fn try_module_load(ctx: &TracePointContext) -> Option<u32> {
    // Loader-patched; a volatile read keeps the zero initializer from being folded in.
    let taints_offset = read_volatile(addr_of!(MODULE_TRACEPOINT_OFFSETS.taints)) as usize;
    let name_offset = read_volatile(addr_of!(MODULE_TRACEPOINT_OFFSETS.name)) as usize;
    if name_offset == 0 {
        return None;
    }
    let taints: u32 = ctx.read_at(taints_offset).ok()?;
    let name_location: u32 = ctx.read_at(name_offset).ok()?;

    let thread = bpf_get_current_pid_tgid();
    let pid = (thread >> 32) as u32;
    let process_start_time = current_process_start_time(pid);

    let Some(mut entry) = PROCESS_RING.reserve::<ModuleLoadEvent>(0) else {
        record_ring_full(PROCESS_FAMILY);
        let _ = MODULE_SOURCES.remove(&thread);
        return None;
    };
    let event = entry.as_mut_ptr();
    (*event).process_start_time = process_start_time;
    (*event).cgroup_id = bpf_get_current_cgroup_id();
    (*event).pid = pid;
    (*event).uid = crate::task_identity::effective_uid().unwrap_or(u32::MAX);
    (*event).taints = taints;
    (*event).comm = bpf_get_current_comm().unwrap_or([0; 16]);
    (*event).name = [0; MODULE_NAME_CAPACITY];
    let name = (ctx.as_ptr() as *const u8).add((name_location & 0xffff) as usize);
    let _ = bpf_probe_read_kernel_str_bytes(name, &mut *addr_of_mut!((*event).name));
    match MODULE_SOURCES.get_ptr(&thread) {
        Some(source) => {
            (*event).flags = (*source).flags;
            (*event).path = (*source).path;
        }
        None => {
            (*event).flags = 0;
            (*event).path = [0; MODULE_PATH_CAPACITY];
        }
    }
    let (event_time_ns, source_seq) = event_metadata();
    (*event).event_time_ns = event_time_ns;
    (*event).source_seq = source_seq;
    entry.submit(0);
    record_submitted(PROCESS_FAMILY);
    let _ = MODULE_SOURCES.remove(&thread);
    Some(0)
}
