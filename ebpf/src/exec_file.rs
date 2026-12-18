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
    helpers::{
        bpf_get_current_task, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes, generated,
    },
    macros::map,
    maps::{Array, PerCpuArray},
};

use crate::events::{
    ProcessEvent, EXEC_FILE_MEASURED, EXEC_FILE_MEMFD, EXEC_FILE_SGID, EXEC_FILE_SUID,
    EXEC_FILE_UNLINKED, PROCESS_IMAGE_CAPACITY,
};
use crate::exec_file_abi::ExecFileOffsets;

#[map]
static EXEC_FILE_OFFSETS: Array<ExecFileOffsets> = Array::with_max_entries(1, 0);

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

/// Offset of the terminating NUL, where a walk begins.
const PATH_END: u64 = PROCESS_IMAGE_CAPACITY as u64 - 1;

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
    if mnt == 0 {
        return None;
    }
    let walk = EXEC_PATH_WALK.get_ptr_mut(0)?;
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
        match advance(walk, offsets)? {
            Step::Continue => continue,
            Step::Memfd => (*event).exec_flags = flags | EXEC_FILE_MEMFD,
            Step::Root => {}
        }
        let start = read_volatile(addr_of!((*walk).start));
        // Nothing written would mean executing a directory.
        if start >= PATH_END {
            return None;
        }
        let path = (addr_of!((*walk).bytes) as *const u8).add(mask_start(start));
        let _ = bpf_probe_read_kernel_str_bytes(path, &mut (*event).image);
        return Some(());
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
unsafe fn advance(walk: *mut PathWalk, offsets: &ExecFileOffsets) -> Option<Step> {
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
        if read_volatile(addr_of!((*walk).start)) != PATH_END || !is_memfd(dentry, offsets) {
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
