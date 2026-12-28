//! The file the kernel executed, resolved at `sched_process_exec`.
//!
//! By the time that tracepoint fires, `begin_new_exec` has set
//! `current->mm->exe_file` to the file being run. For a script or a
//! `binfmt_misc` format that is the interpreter. Its path is rebuilt by walking
//! dentries towards the root and crossing mount points, like `d_path` does;
//! `bpf_d_path` itself is not callable from a tracepoint.
//!
//! The walk ends at the root of the mount namespace the file belongs to, so a
//! process in a container reports the container's own path. It is bounded, and
//! every way of stopping short leaves `image` empty: userspace then falls back
//! to the invoked path rather than report part of one.
//!
//! Field offsets come from the running kernel's BTF. Nothing here is read until
//! the loader has stored a complete layout.

use core::{
    arch::asm,
    ptr::{addr_of, addr_of_mut, read_volatile, write_volatile},
};

use aya_ebpf::{
    bindings::BPF_F_RDONLY_PROG,
    helpers::{
        bpf_get_current_task, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes, generated,
    },
    macros::map,
    maps::{Array, PerCpuArray},
};

use crate::events::{
    ProcessEvent, EXEC_FILE_MEASURED, EXEC_FILE_MEMFD, EXEC_FILE_SGID, EXEC_FILE_SUID,
    EXEC_FILE_UNLINKED, FILE_PATH_LEN, PROCESS_IMAGE_CAPACITY,
};
use crate::exec_file_abi::ExecFileOffsets;

const _: () = assert!(FILE_PATH_LEN == PROCESS_IMAGE_CAPACITY);

/// Written once by the loader, then frozen; `BPF_F_RDONLY_PROG` keeps every
/// eBPF program from writing it, see `src/sensor/linux/map_freeze.rs`.
#[map]
static EXEC_FILE_OFFSETS: Array<ExecFileOffsets> = Array::with_max_entries(1, BPF_F_RDONLY_PROG);

/// `NAME_MAX`, also the longest name `memfd_create` can produce.
const NAME_MAX: usize = 255;

/// Directory components plus mount crossings walked for one path. Bounds
/// verifier work; a deeper path is not resolved.
const MAX_STEPS: usize = 64;

/// Per-CPU state of one walk.
///
/// The cursor lives here and not in registers for the verifier's sake. It knows
/// nothing about map contents, so every iteration starts from the same abstract
/// state and is checked once. Held in registers, the cursor carries a different
/// range each time round and the walk exceeds the instruction limit.
#[repr(C)]
struct PathWalk {
    dentry: u64,
    mount: u64,
    /// Offset in `bytes` of what has been written so far.
    start: u64,
    /// The path, written back to front. The slack past the capacity is never
    /// used: it only lets the verifier accept any masked offset with any length.
    bytes: [u8; PROCESS_IMAGE_CAPACITY + NAME_MAX + 1],
}

#[map]
static EXEC_PATH_WALK: PerCpuArray<PathWalk> = PerCpuArray::with_max_entries(1, 0);

/// Separate per-CPU walk buffer for file syscall tracepoints so they cannot
/// clobber an `exec_file` walk on the same CPU.
#[map]
static FILE_PATH_WALK: PerCpuArray<PathWalk> = PerCpuArray::with_max_entries(1, 0);

/// Offset of the terminating NUL, where a walk begins.
const PATH_END: u64 = PROCESS_IMAGE_CAPACITY as u64 - 1;

const S_IFMT: u16 = 0o170000;
const S_IFLNK: u16 = 0o120000;
const S_ISUID: u16 = 0o4000;
const S_ISGID: u16 = 0o2000;

/// Inode of every anonymous mount namespace (`MNT_NS_ANON_INO`). Older kernels
/// leave it zero.
const MNT_NS_ANON_INO: u32 = 0xEFFF_FFF7;

/// Lowest address `ERR_PTR` produces. Kernel-internal mounts carry one in
/// place of a namespace.
const ERR_PTR_MIN: u64 = u64::MAX - 4095;

#[inline(always)]
unsafe fn read<T: Copy>(pointer: u64, offset: u32) -> Option<T> {
    if pointer == 0 {
        return None;
    }
    bpf_probe_read_kernel((pointer + (offset & 0xffff) as u64) as *const T).ok()
}

/// Fill `image` and `exec_flags`. Both stay zero when nothing can be measured,
/// and `image` stays empty unless the whole path was resolved.
#[inline(always)]
pub unsafe fn capture(event: *mut ProcessEvent) {
    (*event).image = [0u8; PROCESS_IMAGE_CAPACITY];
    (*event).exec_flags = 0;
    (*event)._pad = 0;
    let _ = try_capture(event);
}

#[inline(always)]
unsafe fn try_capture(event: *mut ProcessEvent) -> Option<()> {
    let offsets = EXEC_FILE_OFFSETS.get(0)?;
    if offsets.enabled == 0 {
        return None;
    }
    let mm = read::<u64>(bpf_get_current_task() as u64, offsets.task_mm)?;
    let file = read::<u64>(mm, offsets.mm_exe_file)?;
    let inode = read::<u64>(file, offsets.file_inode)?;
    let mode = read::<u16>(inode, offsets.inode_mode)?;
    let links = read::<u32>(inode, offsets.inode_nlink)?;

    let mut flags = EXEC_FILE_MEASURED;
    if links == 0 {
        flags |= EXEC_FILE_UNLINKED;
    }
    if mode & S_ISUID != 0 {
        flags |= EXEC_FILE_SUID;
    }
    if mode & S_ISGID != 0 {
        flags |= EXEC_FILE_SGID;
    }
    // Stored before the walk: they hold even when the path cannot be rebuilt.
    (*event).exec_flags = flags;

    let dentry = read::<u64>(file, offsets.file_dentry)?;
    let mnt = read::<u64>(file, offsets.file_mnt)?;
    let walk = EXEC_PATH_WALK.get_ptr_mut(0)?;
    match walk_path(walk, offsets, dentry, mnt, false, true)? {
        WalkOutcome::Memfd => (*event).exec_flags = flags | EXEC_FILE_MEMFD,
        WalkOutcome::Path => {}
    }
    let start = read_volatile(addr_of!((*walk).start));
    let path = (addr_of!((*walk).bytes) as *const u8).add(mask_start(start));
    let _ = bpf_probe_read_kernel_str_bytes(path, &mut (*event).image);
    Some(())
}

/// Hard links to an inode, or `None` when BTF offsets are unavailable.
#[inline(always)]
pub unsafe fn inode_links(inode: u64) -> Option<u32> {
    let offsets = EXEC_FILE_OFFSETS.get(0)?;
    if offsets.enabled == 0 {
        return None;
    }
    read::<u32>(inode, offsets.inode_nlink)
}

/// Whether an inode is a symbolic link; `false` when BTF offsets are unavailable.
#[inline(always)]
pub unsafe fn inode_is_symlink(inode: u64) -> bool {
    let Some(offsets) = EXEC_FILE_OFFSETS.get(0) else {
        return false;
    };
    offsets.enabled != 0
        && matches!(read::<u16>(inode, offsets.inode_mode), Some(mode) if mode & S_IFMT == S_IFLNK)
}

/// Resolve an opened `struct file`'s `f_path` to the mount-namespace root.
///
/// Writes the complete NUL-terminated path into `dst` and returns `true`, or
/// leaves `dst` untouched and returns `false` if BTF offsets are unavailable or
/// the walk could not complete within the verifier bounds.
#[inline(always)]
pub unsafe fn resolve_file_path(file: u64, dst: &mut [u8; FILE_PATH_LEN]) -> bool {
    try_resolve_file_path(file, dst, false).is_some()
}

/// Like [`resolve_file_path`], but a memfd resolves to its name.
///
/// Returns whether the file is a memfd, or `None` with `dst` untouched.
#[inline(always)]
pub unsafe fn resolve_file_path_or_memfd(
    file: u64,
    dst: &mut [u8; FILE_PATH_LEN],
) -> Option<bool> {
    let outcome = try_resolve_file_path(file, dst, true)?;
    Some(matches!(outcome, WalkOutcome::Memfd))
}

#[inline(always)]
unsafe fn try_resolve_file_path(
    file: u64,
    dst: &mut [u8; FILE_PATH_LEN],
    allow_memfd: bool,
) -> Option<WalkOutcome> {
    let offsets = EXEC_FILE_OFFSETS.get(0)?;
    if offsets.enabled == 0 {
        return None;
    }
    let dentry = read::<u64>(file, offsets.file_dentry)?;
    let mnt = read::<u64>(file, offsets.file_mnt)?;
    let walk = FILE_PATH_WALK.get_ptr_mut(0)?;
    let outcome = walk_path(walk, offsets, dentry, mnt, true, allow_memfd)?;
    let start = read_volatile(addr_of!((*walk).start));
    let path = (addr_of!((*walk).bytes) as *const u8).add(mask_start(start));
    let _ = bpf_probe_read_kernel_str_bytes(path, dst);
    Some(outcome)
}

/// Resolve `dentry`, on the mount of `parent` (a `struct path *`), to the
/// mount-namespace root. Behaves like [`resolve_file_path`].
#[inline(always)]
pub unsafe fn resolve_dentry_path(
    parent: u64,
    dentry: u64,
    dst: &mut [u8; FILE_PATH_LEN],
) -> bool {
    try_resolve_dentry_path(parent, dentry, dst).is_some()
}

#[inline(always)]
unsafe fn try_resolve_dentry_path(
    parent: u64,
    dentry: u64,
    dst: &mut [u8; FILE_PATH_LEN],
) -> Option<()> {
    let offsets = EXEC_FILE_OFFSETS.get(0)?;
    if offsets.enabled == 0 {
        return None;
    }
    // `struct path` holds two pointers, `mnt` and `dentry`. Their order inside
    // `file.f_path` gives the offset of `mnt`.
    let mnt_offset = if offsets.file_mnt < offsets.file_dentry {
        0
    } else {
        8
    };
    let mnt = read::<u64>(parent, mnt_offset)?;
    let walk = FILE_PATH_WALK.get_ptr_mut(0)?;
    walk_path(walk, offsets, dentry, mnt, false, false)?;
    let start = read_volatile(addr_of!((*walk).start));
    let path = (addr_of!((*walk).bytes) as *const u8).add(mask_start(start));
    let _ = bpf_probe_read_kernel_str_bytes(path, dst);
    Some(())
}

/// Capture the current task's `fs->root` into `dst` when it differs from the
/// mount-namespace root (i.e. the process is `chroot`ed).
///
/// Fast-paths non-chrooted tasks in five kernel reads without walking.
#[inline(always)]
pub unsafe fn capture_chroot_root(dst: &mut [u8; FILE_PATH_LEN]) -> bool {
    try_capture_chroot_root(dst).is_some()
}

#[inline(always)]
unsafe fn try_capture_chroot_root(dst: &mut [u8; FILE_PATH_LEN]) -> Option<()> {
    let offsets = EXEC_FILE_OFFSETS.get(0)?;
    if offsets.enabled == 0 {
        return None;
    }
    let fs = read::<u64>(bpf_get_current_task() as u64, offsets.task_fs)?;
    let dentry = read::<u64>(fs, offsets.fs_root_dentry)?;
    let mnt = read::<u64>(fs, offsets.fs_root_mnt)?;
    if dentry == 0 || mnt == 0 {
        return None;
    }
    let mount = mnt - (offsets.mount_mnt & 0xffff) as u64;
    if dentry == read::<u64>(mount, offsets.mount_root)?
        && read::<u64>(mount, offsets.mount_parent)? == mount
    {
        // Fast path: process root is the mount-namespace root (`/`).
        return None;
    }
    let walk = FILE_PATH_WALK.get_ptr_mut(0)?;
    walk_path(walk, offsets, dentry, mnt, false, false)?;
    let start = read_volatile(addr_of!((*walk).start));
    let path = (addr_of!((*walk).bytes) as *const u8).add(mask_start(start));
    let _ = bpf_probe_read_kernel_str_bytes(path, dst);
    Some(())
}

enum WalkOutcome {
    Path,
    Memfd,
}

#[inline(always)]
unsafe fn walk_path(
    walk: *mut PathWalk,
    offsets: &ExecFileOffsets,
    dentry: u64,
    mnt: u64,
    allow_root: bool,
    allow_memfd: bool,
) -> Option<WalkOutcome> {
    if dentry == 0 || mnt == 0 {
        return None;
    }
    write_volatile(addr_of_mut!((*walk).dentry), dentry);
    write_volatile(
        addr_of_mut!((*walk).mount),
        mnt - (offsets.mount_mnt & 0xffff) as u64,
    );
    write_volatile(addr_of_mut!((*walk).start), PATH_END);
    (*walk).bytes[PATH_END as usize] = 0;

    let mut step = 0;
    while step < MAX_STEPS {
        step += 1;
        let outcome = match advance(walk, offsets, allow_memfd)? {
            Step::Continue => continue,
            Step::Memfd => WalkOutcome::Memfd,
            Step::Root => WalkOutcome::Path,
        };
        let start = read_volatile(addr_of!((*walk).start));
        if start >= PATH_END {
            if !allow_root {
                return None;
            }
            let root_start = PATH_END - 1;
            (*walk).bytes[root_start as usize] = b'/';
            write_volatile(addr_of_mut!((*walk).start), root_start);
        }
        return Some(outcome);
    }
    None
}

enum Step {
    Continue,
    /// The namespace root: the path is complete.
    Root,
    /// A memfd: its name is all the path there is.
    Memfd,
}

/// Move the cursor one directory or one mount towards the root. `None` when the
/// path cannot be completed.
#[inline(always)]
unsafe fn advance(
    walk: *mut PathWalk,
    offsets: &ExecFileOffsets,
    allow_memfd: bool,
) -> Option<Step> {
    let dentry = read_volatile(addr_of!((*walk).dentry));
    let mount = read_volatile(addr_of!((*walk).mount));
    if dentry == read::<u64>(mount, offsets.mount_root)? {
        let parent = read::<u64>(mount, offsets.mount_parent)?;
        if parent == mount {
            return has_attached_namespace(mount, offsets).then_some(Step::Root);
        }
        let mountpoint = read::<u64>(mount, offsets.mount_mountpoint)?;
        write_volatile(addr_of_mut!((*walk).dentry), mountpoint);
        write_volatile(addr_of_mut!((*walk).mount), parent);
        return Some(Step::Continue);
    }
    let parent = read::<u64>(dentry, offsets.dentry_parent)?;
    if parent == dentry {
        // A root that is not its mount's root belongs to a file without a
        // directory. Only memfd names mean anything to a reader.
        if !allow_memfd
            || read_volatile(addr_of!((*walk).start)) != PATH_END
            || !is_memfd(dentry, offsets)
        {
            return None;
        }
        prepend_name(walk, dentry, offsets, false)?;
        return Some(Step::Memfd);
    }
    prepend_name(walk, dentry, offsets, true)?;
    write_volatile(addr_of_mut!((*walk).dentry), parent);
    Some(Step::Continue)
}

/// Whether `mount`, the top of its tree, is the root of a real namespace.
/// A lazily unmounted tree has none, and a tree cloned with `open_tree` has an
/// anonymous one; a path that ends there is missing its beginning.
#[inline(always)]
unsafe fn has_attached_namespace(mount: u64, offsets: &ExecFileOffsets) -> bool {
    let Some(namespace) = read::<u64>(mount, offsets.mount_ns) else {
        return false;
    };
    if namespace >= ERR_PTR_MIN {
        return false;
    }
    matches!(
        read::<u32>(namespace, offsets.mnt_ns_inum),
        Some(inum) if inum != 0 && inum != MNT_NS_ANON_INO
    )
}

#[inline(always)]
unsafe fn is_memfd(dentry: u64, offsets: &ExecFileOffsets) -> bool {
    let Some(name) = read::<u64>(dentry, offsets.dentry_name) else {
        return false;
    };
    matches!(read::<[u8; 6]>(name, 0), Some(prefix) if prefix == *b"memfd:")
}

/// Write the name of `dentry` in front of what the walk holds so far. `None`
/// when it does not fit or changed while being copied.
#[inline(always)]
unsafe fn prepend_name(
    walk: *mut PathWalk,
    dentry: u64,
    offsets: &ExecFileOffsets,
    separator: bool,
) -> Option<()> {
    let start = read_volatile(addr_of!((*walk).start));
    let hash_len = read::<u64>(dentry, offsets.dentry_hash_len)?;
    let name = read::<u64>(dentry, offsets.dentry_name)?;
    let len = hash_len >> 32;
    let needed = len + separator as u64;
    if len == 0 || len > NAME_MAX as u64 || needed > start {
        return None;
    }
    let begin = start - needed;
    let mut target = (addr_of_mut!((*walk).bytes) as *mut u8).add(mask_start(begin));
    if separator {
        *target = b'/';
        target = target.add(1);
    }
    if generated::bpf_probe_read_kernel(target.cast(), mask_len(len), name as *const _) != 0 {
        return None;
    }
    // A concurrent rename swaps the length, the hash and the bytes separately.
    if read::<u64>(dentry, offsets.dentry_hash_len)? != hash_len
        || read::<u64>(dentry, offsets.dentry_name)? != name
    {
        return None;
    }
    write_volatile(addr_of_mut!((*walk).start), begin);
    Some(())
}

/// Restate the bound right where it is used. LLVM can prove these masks
/// redundant and drop them, but older verifiers lose the range when the value
/// is spilled, so they are written in assembly.
#[inline(always)]
unsafe fn mask_start(mut value: u64) -> usize {
    asm!("{0} &= {1}", inout(reg) value, const PROCESS_IMAGE_CAPACITY - 1);
    value as usize
}

#[inline(always)]
unsafe fn mask_len(mut value: u64) -> u32 {
    asm!("{0} &= {1}", inout(reg) value, const NAME_MAX);
    value as u32
}
