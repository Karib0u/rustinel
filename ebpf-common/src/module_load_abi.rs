//! A kernel module accepted by the kernel, about to run its own code.
//!
//! Written to the process ring by `ebpf/src/module_load.rs` and told apart from
//! the other records there by its length.

/// Bytes kept of the module name, including the NUL terminator. The kernel's
/// `MODULE_NAME_LEN` is 56 on 64-bit, so a name always fits.
pub const MODULE_NAME_CAPACITY: usize = 64;

/// Bytes kept of the module file's path, including the NUL terminator.
pub const MODULE_PATH_CAPACITY: usize = 512;

/// The module came from memory through `init_module(2)`, so no file is named.
/// Without this flag an empty `path` means the path could not be resolved.
pub const MODULE_FROM_MEMORY: u32 = 1 << 0;

/// The module came from a memfd through `finit_module(2)`; `path` holds the
/// memfd's name, `memfd:` included.
pub const MODULE_FROM_MEMFD: u32 = 1 << 1;

/// Runtime layout of the `module/module_load` tracepoint, set by the loader.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ModuleTracepointOffsets {
    pub taints: u32,
    /// The `__data_loc` word of `name`: record offset in the low half.
    pub name: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ModuleLoadEvent {
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Sensor-minted identity of the loading process.
    pub process_start_time: u64,
    /// Cgroup v2 identifier of the loading process.
    pub cgroup_id: u64,
    /// Thread group ID.
    pub pid: u32,
    /// Effective UID, or `u32::MAX` when credentials cannot be read.
    pub uid: u32,
    /// `module.taints`: one bit per `TAINT_*` flag this module sets.
    pub taints: u32,
    /// `MODULE_*` bits.
    pub flags: u32,
    /// Null-terminated name of the calling thread.
    pub comm: [u8; 16],
    /// Null-terminated module name.
    pub name: [u8; MODULE_NAME_CAPACITY],
    /// Null-terminated path of the module file, or a memfd's name. Never partial.
    pub path: [u8; MODULE_PATH_CAPACITY],
}

const _: () = assert!(core::mem::size_of::<ModuleTracepointOffsets>() == 8);
const _: () = assert!(
    core::mem::size_of::<ModuleLoadEvent>() == 640
        && core::mem::offset_of!(ModuleLoadEvent, comm) == 48
        && core::mem::offset_of!(ModuleLoadEvent, name) == 64
        && core::mem::offset_of!(ModuleLoadEvent, path) == 128,
    "ModuleLoadEvent layout changed"
);

#[cfg(feature = "aya")]
crate::impl_pod!(ModuleTracepointOffsets, ModuleLoadEvent);
