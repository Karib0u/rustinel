//! One process reaching into another, such as a debugger attaching to it.
//!
//! Written to the process ring by `ebpf/src/process_access.rs` and told apart
//! from the other records there by its length.

/// The operation could not be named: the check came from a system call without
/// a hook of its own, such as a 32-bit one on x86-64.
pub const METHOD_UNKNOWN: u32 = 0;
pub const METHOD_PTRACE_ATTACH: u32 = 1;
pub const METHOD_PTRACE_SEIZE: u32 = 2;
pub const METHOD_PROCESS_VM_READV: u32 = 3;
pub const METHOD_PROCESS_VM_WRITEV: u32 = 4;
pub const METHOD_PIDFD_GETFD: u32 = 5;
/// `/proc/<pid>/mem` opened for reading only.
pub const METHOD_PROC_MEM_READ: u32 = 6;
/// `/proc/<pid>/mem` opened for writing, or for both.
pub const METHOD_PROC_MEM_WRITE: u32 = 7;
/// The target offered itself to its parent with `PTRACE_TRACEME`; the parent is
/// the accessing process.
pub const METHOD_PTRACE_TRACEME: u32 = 8;

/// `PTRACE_MODE_ATTACH` from `include/linux/ptrace.h`: ptrace itself,
/// `pidfd_getfd`, `process_vm_readv`/`writev` and `/proc/<pid>/mem`. Read mode
/// covers `ps` and `/proc/<pid>/fd` listings, which are not reported.
pub const PTRACE_MODE_ATTACH: u32 = 0x02;

/// `PTRACE_MODE_FSCREDS` from `include/linux/ptrace.h`: the check comes from a
/// file under `/proc`, not from a system call that names a process.
pub const PTRACE_MODE_FSCREDS: u32 = 0x08;

const PTRACE_ATTACH: u64 = 16;
const PTRACE_SEIZE: u64 = 0x4206;

/// The method a `ptrace(2)` request stands for, or `None` for one that does not
/// start an access. `PTRACE_TRACEME` has a kernel hook of its own.
#[inline(always)]
pub const fn ptrace_method(request: u64) -> Option<u32> {
    match request {
        PTRACE_ATTACH => Some(METHOD_PTRACE_ATTACH),
        PTRACE_SEIZE => Some(METHOD_PTRACE_SEIZE),
        _ => None,
    }
}

/// The method behind a check with `mode`, given the one the thread noted last.
///
/// `None` drops the check: under `/proc`, only `mem` gives access to memory,
/// while `stack` and `syscall` ask for the same mode to show diagnostics.
#[inline(always)]
pub const fn method_for(mode: u32, noted: u32) -> Option<u32> {
    let from_proc = matches!(noted, METHOD_PROC_MEM_READ | METHOD_PROC_MEM_WRITE);
    if mode & PTRACE_MODE_FSCREDS != 0 {
        if from_proc {
            Some(noted)
        } else {
            None
        }
    } else if from_proc {
        Some(METHOD_UNKNOWN)
    } else {
        Some(noted)
    }
}

/// How long the same access is not reported again. `strace` reads the memory of
/// the process it follows on nearly every system call.
pub const REPEAT_AFTER_NS: u64 = 60_000_000_000;

/// Remote vectors of one `process_vm_*` call that are read. A call may pass up
/// to 1024.
pub const MAX_VECTORS: u32 = 8;

/// `RemoteRange::size` when the call passed more than [`MAX_VECTORS`], or one
/// could not be read. A partial sum would look like the whole.
pub const SIZE_UNKNOWN: u64 = u64::MAX;

/// What a `process_vm_*` call asked for in the target. The caller can change its
/// vectors while the kernel works, so this is a request, not proof of a copy.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RemoteRange {
    /// Start of the first vector that is not empty; zero when there is none.
    pub address: u64,
    /// Bytes in all vectors together, or [`SIZE_UNKNOWN`].
    pub size: u64,
}

impl RemoteRange {
    /// Empty vectors are skipped, so one in front cannot hide the address.
    #[inline(always)]
    pub fn add(&mut self, base: u64, len: u64) {
        if len == 0 {
            return;
        }
        if self.address == 0 {
            self.address = base;
        }
        self.size = self.size.saturating_add(len);
    }
}

/// Runtime layout of the system call tracepoints, set by the loader.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProcessAccessOffsets {
    /// Record offset of `request`; zero turns the hook off.
    pub ptrace_request: u32,
    /// Record offsets of `rvec` and `riovcnt`; zero leaves the range out.
    pub readv_vectors: u32,
    pub readv_count: u32,
    pub writev_vectors: u32,
    pub writev_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ProcessAccessEvent {
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Sensor-minted identity of the accessing process.
    pub process_start_time: u64,
    /// Sensor-minted identity of the process it accesses.
    pub target_start_time: u64,
    /// Thread group of the accessing process.
    pub pid: u32,
    /// Thread group of the process it accesses.
    pub target_pid: u32,
    /// Effective UID, or `u32::MAX` when credentials cannot be read.
    pub uid: u32,
    /// One of the `METHOD_*` constants.
    pub method: u32,
    /// The kernel's answer: 0, or a negative errno.
    pub ret: i32,
    /// Remote vectors of a `process_vm_*` call; zero for any other method.
    pub vectors: u32,
    pub range: RemoteRange,
    /// The accessing thread; zero for `METHOD_PTRACE_TRACEME`.
    pub tid: u32,
    /// Not zero when the same access was reported less than [`REPEAT_AFTER_NS`]
    /// ago. Sent only when the target is the agent, whose alerts count every
    /// attempt.
    pub repeated: u32,
    /// Null-terminated name of the accessing thread; empty for
    /// `METHOD_PTRACE_TRACEME`, where another process makes the call.
    pub comm: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<ProcessAccessOffsets>() == 20);
const _: () = assert!(
    core::mem::size_of::<ProcessAccessEvent>() == 96
        && core::mem::offset_of!(ProcessAccessEvent, pid) == 32
        && core::mem::offset_of!(ProcessAccessEvent, comm) == 80,
    "ProcessAccessEvent layout changed"
);

#[cfg(feature = "aya")]
crate::impl_pod!(ProcessAccessOffsets, ProcessAccessEvent);

#[cfg(test)]
mod tests {
    use super::*;

    const REALCREDS: u32 = 0x12;
    const FSCREDS: u32 = 0x0a;

    #[test]
    fn only_requests_that_start_an_access_have_a_method() {
        assert_eq!(ptrace_method(16), Some(METHOD_PTRACE_ATTACH));
        assert_eq!(ptrace_method(0x4206), Some(METHOD_PTRACE_SEIZE));
        // PTRACE_TRACEME, PTRACE_PEEKDATA, PTRACE_CONT, PTRACE_DETACH.
        for request in [0, 2, 7, 17] {
            assert_eq!(ptrace_method(request), None);
        }
    }

    #[test]
    fn an_empty_vector_in_front_does_not_hide_the_address() {
        let mut range = RemoteRange::default();
        range.add(0x1000, 0);
        range.add(0x2000, 8);
        range.add(0x3000, 4);
        assert_eq!(
            range,
            RemoteRange {
                address: 0x2000,
                size: 12
            }
        );
        range.add(0x4000, u64::MAX);
        assert_eq!(range.size, SIZE_UNKNOWN);
    }

    #[test]
    fn a_proc_file_is_reported_only_when_it_is_the_memory() {
        assert_eq!(
            method_for(FSCREDS, METHOD_PROC_MEM_WRITE),
            Some(METHOD_PROC_MEM_WRITE)
        );
        assert_eq!(method_for(FSCREDS, METHOD_UNKNOWN), None);
        assert_eq!(method_for(FSCREDS, METHOD_PROCESS_VM_READV), None);
    }

    #[test]
    fn a_system_call_never_takes_the_note_of_a_proc_file() {
        assert_eq!(
            method_for(REALCREDS, METHOD_PTRACE_ATTACH),
            Some(METHOD_PTRACE_ATTACH)
        );
        assert_eq!(
            method_for(REALCREDS, METHOD_PROC_MEM_READ),
            Some(METHOD_UNKNOWN)
        );
        assert_eq!(method_for(REALCREDS, METHOD_UNKNOWN), Some(METHOD_UNKNOWN));
    }
}
