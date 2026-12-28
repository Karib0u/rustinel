//! A process making memory of its own executable.
//!
//! Written to the process ring by `ebpf/src/self_injection.rs` and told apart
//! from the other records there by its length.

/// Plain memory, such as from `mmap` or a large `malloc`.
pub const MEMORY_ANONYMOUS: u32 = 1;
/// A file without a name on disk: a memfd, shared memory, or a deleted file.
pub const MEMORY_MEMFD: u32 = 2;
/// A file on disk, not changed in memory so far.
pub const MEMORY_FILE: u32 = 3;
/// The heap that grows with `brk`.
pub const MEMORY_HEAP: u32 = 4;
/// The stack of the main thread. Other threads have theirs in plain memory.
pub const MEMORY_STACK: u32 = 5;
/// A file on disk of which the process has changed its private copy.
pub const MEMORY_MODIFIED_FILE: u32 = 6;

/// The memory is writable as well.
pub const FLAG_WRITABLE: u32 = 1;
/// Executable from the start, by `mmap`; otherwise made so by `mprotect`.
pub const FLAG_MMAP: u32 = 2;

/// `PROT_WRITE` and `PROT_EXEC` from `asm-generic/mman-common.h`.
pub const PROT_WRITE: u64 = 2;
pub const PROT_EXEC: u64 = 4;
/// `VM_EXEC` from `include/linux/mm.h`.
pub const VM_EXEC: u64 = 4;

/// How long the same kind of change is not reported again. A program that
/// compiles code while running makes memory executable all the time.
pub const REPEAT_AFTER_NS: u64 = 60_000_000_000;

/// The kind of a mapping that has a file.
#[inline(always)]
pub const fn file_kind(links: u32, changed: bool) -> u32 {
    if links == 0 {
        MEMORY_MEMFD
    } else if changed {
        MEMORY_MODIFIED_FILE
    } else {
        MEMORY_FILE
    }
}

/// Where a mapping without a file lies in its process.
#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub start: u64,
    pub end: u64,
    pub start_brk: u64,
    pub brk: u64,
    pub start_stack: u64,
}

impl Region {
    /// Like `vma_is_initial_heap` and `vma_is_initial_stack` in the kernel.
    /// `brk` need not be on a page boundary, so this asks for an overlap.
    ///
    /// Programs with an allocator of their own leave the heap empty. Chromium
    /// then reserves its code area nearby, which can enclose the place where
    /// the heap would start; that is not the heap.
    #[inline(always)]
    pub const fn kind(&self) -> u32 {
        if self.start_brk < self.brk && self.start < self.brk && self.end > self.start_brk {
            MEMORY_HEAP
        } else if self.start <= self.start_stack && self.end >= self.start_stack {
            MEMORY_STACK
        } else {
            MEMORY_ANONYMOUS
        }
    }
}

/// Runtime layout of the kernel structures the probes read, set by the loader.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelfInjectionOffsets {
    /// Zero disables every read. Set only after the complete layout validates.
    pub enabled: u32,
    pub vma_start: u32,
    pub vma_end: u32,
    pub vma_flags: u32,
    pub vma_file: u32,
    pub vma_mm: u32,
    pub vma_anon_vma: u32,
    pub mm_start_brk: u32,
    pub mm_brk: u32,
    pub mm_start_stack: u32,
    pub mm_exe_file: u32,
    pub task_mm: u32,
    pub file_inode: u32,
    pub inode_nlink: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct SelfInjectionEvent {
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Sensor-minted identity of the process.
    pub process_start_time: u64,
    /// The whole mapping, of which `mprotect` may change only a part. Zero for
    /// `mmap`, where the kernel has not chosen the address yet.
    pub address: u64,
    pub size: u64,
    pub pid: u32,
    /// Effective UID, or `u32::MAX` when credentials cannot be read.
    pub uid: u32,
    /// One of the `MEMORY_*` constants.
    pub kind: u32,
    /// `FLAG_*` bits.
    pub flags: u32,
    /// Null-terminated name of the calling thread.
    pub comm: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<SelfInjectionOffsets>() == 56);
const _: () = assert!(
    core::mem::size_of::<SelfInjectionEvent>() == 72
        && core::mem::offset_of!(SelfInjectionEvent, pid) == 40
        && core::mem::offset_of!(SelfInjectionEvent, comm) == 56,
    "SelfInjectionEvent layout changed"
);

#[cfg(feature = "aya")]
crate::impl_pod!(SelfInjectionOffsets, SelfInjectionEvent);

#[cfg(test)]
mod tests {
    use super::*;

    const HEAP: (u64, u64) = (0x5000, 0x8010);
    const STACK: u64 = 0x7ffc_1230;

    fn kind(start: u64, end: u64) -> u32 {
        Region {
            start,
            end,
            start_brk: HEAP.0,
            brk: HEAP.1,
            start_stack: STACK,
        }
        .kind()
    }

    #[test]
    fn heap_and_stack_are_told_from_plain_memory() {
        // The mapping ends on a page boundary, past `brk`.
        assert_eq!(kind(0x5000, 0x9000), MEMORY_HEAP);
        assert_eq!(kind(0x6000, 0x7000), MEMORY_HEAP);
        assert_eq!(kind(0x7ffb_0000, 0x7ffd_0000), MEMORY_STACK);
        // Directly in front of the heap, and behind it.
        assert_eq!(kind(0x4000, 0x5000), MEMORY_ANONYMOUS);
        assert_eq!(kind(0x9000, 0xa000), MEMORY_ANONYMOUS);
    }

    #[test]
    fn a_process_without_a_heap_has_none() {
        // The second one encloses the place where the heap would start.
        for (start, end) in [(0x5000, 0x6000), (0x4000, 0x9000)] {
            let region = Region {
                start,
                end,
                start_brk: 0x5000,
                brk: 0x5000,
                start_stack: STACK,
            };
            assert_eq!(region.kind(), MEMORY_ANONYMOUS);
        }
    }

    #[test]
    fn a_file_without_a_name_stays_one_when_changed() {
        assert_eq!(file_kind(0, true), MEMORY_MEMFD);
        assert_eq!(file_kind(1, true), MEMORY_MODIFIED_FILE);
        assert_eq!(file_kind(1, false), MEMORY_FILE);
    }
}
