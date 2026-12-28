//! A process changing its namespaces, the first step of most container escapes.
//!
//! Written to the process ring by `ebpf/src/namespace.rs` and told apart from
//! the other records there by its length.

/// Index of each namespace type in the ID arrays, and of its bit in a type mask.
pub const TYPE_MNT: usize = 0;
pub const TYPE_PID: usize = 1;
pub const TYPE_NET: usize = 2;
pub const TYPE_IPC: usize = 3;
pub const TYPE_UTS: usize = 4;
pub const TYPE_USER: usize = 5;
pub const TYPE_CGROUP: usize = 6;
pub const TYPE_TIME: usize = 7;
pub const TYPE_COUNT: usize = 8;

/// The `CLONE_NEW*` flag of each type, from `include/uapi/linux/sched.h`.
pub const TYPE_FLAGS: [u32; TYPE_COUNT] = [
    0x0002_0000, // CLONE_NEWNS
    0x2000_0000, // CLONE_NEWPID
    0x4000_0000, // CLONE_NEWNET
    0x0800_0000, // CLONE_NEWIPC
    0x0400_0000, // CLONE_NEWUTS
    0x1000_0000, // CLONE_NEWUSER
    0x0200_0000, // CLONE_NEWCGROUP
    0x0000_0080, // CLONE_NEWTIME
];

/// Every flag in [`TYPE_FLAGS`].
pub const NAMESPACE_FLAGS: u32 = 0x7e02_0080;

/// `CSIGNAL`: in the flags of `clone`, the low byte is a signal number, which
/// would read as `CLONE_NEWTIME`. `clone3` passes the signal on its own.
pub const CLONE_SIGNAL_MASK: u64 = 0xff;

pub const OPERATION_SETNS: u32 = 1;
pub const OPERATION_UNSHARE: u32 = 2;
/// A new process or thread that starts in new namespaces. Reported for its
/// creator, and without IDs.
pub const OPERATION_CLONE: u32 = 3;

/// Offset of a field this kernel does not have.
pub const MISSING: u32 = u32::MAX;

/// How long the same change is not reported again. Container runtimes and
/// browsers change namespaces all the time.
pub const REPEAT_AFTER_NS: u64 = 60_000_000_000;

pub const EPERM: i64 = 1;
pub const EACCES: i64 = 13;

/// The type mask for `CLONE_NEW*` flags.
#[inline(always)]
pub const fn types_of(flags: u32) -> u32 {
    let mut types = 0;
    let mut i = 0;
    while i < TYPE_COUNT {
        if flags & TYPE_FLAGS[i] != 0 {
            types |= 1 << i;
        }
        i += 1;
    }
    types
}

/// 1 unless `value` is zero, by the carry out of 32 bits.
#[inline(always)]
pub const fn one_if_set(value: u32) -> u32 {
    ((value as u64 + u32::MAX as u64) >> 32) as u32
}

/// The type mask of the IDs that differ. Zero stands for an ID that could not
/// be read, which is no change.
///
/// Without a branch for each type: the verifier of Linux 5.10 follows every
/// combination of them and gives up.
#[inline(always)]
pub fn changed(old: &[u32; TYPE_COUNT], new: &[u32; TYPE_COUNT]) -> u32 {
    let mut types = 0;
    let mut i = 0;
    while i < TYPE_COUNT {
        types |= (one_if_set(old[i]) & one_if_set(new[i]) & one_if_set(old[i] ^ new[i])) << i;
        i += 1;
    }
    types
}

/// Runtime layout of the kernel structures the probes read, set by the loader.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceOffsets {
    /// Zero disables every read. Set only after the layout validates.
    pub enabled: u32,
    pub task_nsproxy: u32,
    pub task_cred: u32,
    /// Offset of the pointer to each namespace: in `cred` for the user
    /// namespace, in `nsproxy` for the others. [`MISSING`] skips the type.
    pub pointers: [u32; TYPE_COUNT],
    /// Offset of the ID in each kind of namespace.
    pub ids: [u32; TYPE_COUNT],
}

/// Runtime layout of the system call tracepoints, set by the loader. Zero turns
/// the hook off.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NamespaceTracepointOffsets {
    pub setns_flags: u32,
    pub setns_ret: u32,
    pub unshare_flags: u32,
    pub unshare_ret: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NamespaceEvent {
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Sensor-minted identity of the process.
    pub process_start_time: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    /// Effective UID before the call, or `u32::MAX` when it cannot be read. A
    /// new user namespace has no name for it.
    pub uid: u32,
    /// One of the `OPERATION_*` constants.
    pub operation: u32,
    /// Bit mask of the types that changed or, when refused, were asked for.
    /// Zero for a refused `setns` that did not say.
    pub types: u32,
    /// The kernel's answer: 0, or a negative errno.
    pub ret: i32,
    pub _pad: u32,
    /// IDs before and after the call; zero when unknown.
    pub old: [u32; TYPE_COUNT],
    pub new: [u32; TYPE_COUNT],
    /// Null-terminated name of the calling thread.
    pub comm: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<NamespaceOffsets>() == 76);
const _: () = assert!(core::mem::size_of::<NamespaceTracepointOffsets>() == 16);
const _: () = assert!(
    core::mem::size_of::<NamespaceEvent>() == 136
        && core::mem::offset_of!(NamespaceEvent, pid) == 32
        && core::mem::offset_of!(NamespaceEvent, old) == 56
        && core::mem::offset_of!(NamespaceEvent, comm) == 120,
    "NamespaceEvent layout changed"
);

#[cfg(feature = "aya")]
crate::impl_pod!(NamespaceOffsets, NamespaceTracepointOffsets, NamespaceEvent);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_namespace_flag_has_a_type_of_its_own() {
        for (index, flag) in TYPE_FLAGS.iter().enumerate() {
            assert_eq!(types_of(*flag), 1 << index);
        }
        assert_eq!(TYPE_FLAGS.iter().sum::<u32>(), NAMESPACE_FLAGS);
        assert_eq!(types_of(NAMESPACE_FLAGS), 0xff);
        // CLONE_FS and CLONE_FILES, which `unshare` takes as well.
        assert_eq!(types_of(0x200 | 0x400), 0);
    }

    #[test]
    fn the_signal_of_clone_is_not_a_time_namespace() {
        // No signal number is that high, but the kernel does not check the byte.
        let flags = 0x1000_0000 | 0x91;
        assert_eq!(
            types_of((flags & !CLONE_SIGNAL_MASK) as u32),
            1 << TYPE_USER
        );
    }

    #[test]
    fn only_known_ids_that_differ_are_a_change() {
        let old = [1, 2, 3, 0, 5, 6, 7, 8];
        let mut new = old;
        assert_eq!(changed(&old, &new), 0);
        new[TYPE_MNT] = 9;
        new[TYPE_USER] = 9;
        // One could not be read before the call, the other not after it.
        new[TYPE_IPC] = 9;
        new[TYPE_TIME] = 0;
        assert_eq!(changed(&old, &new), 1 << TYPE_MNT | 1 << TYPE_USER);
    }
}
