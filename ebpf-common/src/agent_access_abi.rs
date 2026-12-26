//! Another process reaching for the agent's eBPF objects or its memory.
//!
//! The probes in `ebpf/src/agent_access.rs` report a process that asks the
//! kernel for one of the agent's maps, programs or links by ID, and one that
//! asks for ptrace-level access to the agent. Either is the first step of
//! tampering with the sensor; see `src/sensor/linux/agent_access.rs`.

/// `BPF_MAP_GET_FD_BY_ID` named one of the agent's maps.
pub const ACCESS_BPF_MAP: u32 = 1;
/// `BPF_PROG_GET_FD_BY_ID` named one of the agent's programs.
pub const ACCESS_BPF_PROG: u32 = 2;
/// `BPF_LINK_GET_FD_BY_ID` named one of the agent's links.
pub const ACCESS_BPF_LINK: u32 = 3;
/// A ptrace access check in attach mode against the agent.
pub const ACCESS_PTRACE: u32 = 4;

const BPF_PROG_GET_FD_BY_ID: u32 = 13;
const BPF_MAP_GET_FD_BY_ID: u32 = 14;
const BPF_LINK_GET_FD_BY_ID: u32 = 30;

/// The `ACCESS_BPF_*` kind a `bpf(2)` command asks for, or `None` for a command
/// that does not open an object by ID.
#[inline(always)]
pub const fn object_kind(command: u32) -> Option<u32> {
    match command {
        BPF_MAP_GET_FD_BY_ID => Some(ACCESS_BPF_MAP),
        BPF_PROG_GET_FD_BY_ID => Some(ACCESS_BPF_PROG),
        BPF_LINK_GET_FD_BY_ID => Some(ACCESS_BPF_LINK),
        _ => None,
    }
}

/// `PTRACE_MODE_ATTACH` from `include/linux/ptrace.h`: ptrace itself,
/// `pidfd_getfd`, `process_vm_readv`/`writev` and `/proc/<pid>/mem`. Read mode
/// covers `ps` and `/proc/<pid>/fd` listings, which are not reported.
pub const PTRACE_MODE_ATTACH: u32 = 0x02;

/// Key of `AGENT_OBJECT_IDS`: `(kind << 32) | id`, with `kind` one of the
/// `ACCESS_BPF_*` constants.
#[inline(always)]
pub const fn object_key(kind: u32, id: u32) -> u64 {
    ((kind as u64) << 32) | id as u64
}

/// Capacity of `AGENT_OBJECT_IDS`; the agent holds a few hundred objects.
pub const AGENT_OBJECT_CAPACITY: u32 = 2048;

/// Set by the loader before the object loads.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct AgentAccessConfig {
    /// The agent's thread group ID in the initial PID namespace. Zero turns
    /// every probe off.
    pub agent_tgid: u32,
    /// Offset of `task_struct.tgid`; zero keeps the ptrace probe quiet.
    pub task_tgid: u32,
}

/// One access, written to the process ring when the kernel function returns.
/// Told apart from a `ProcessEvent` by its length.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct AgentAccessEvent {
    /// One of the `ACCESS_*` constants.
    pub kind: u32,
    /// Thread group of the accessing process.
    pub pid: u32,
    pub tid: u32,
    pub uid: u32,
    /// The map, program or link ID; the agent's PID for ptrace.
    pub target_id: u32,
    /// The ptrace mode bits, or `open_flags` of the `bpf(2)` request.
    pub mode: u32,
    /// What the kernel answered: a new descriptor or 0 when it allowed the
    /// access, a negative errno when it refused.
    pub ret: i32,
    pub _pad: u32,
    pub event_time_ns: u64,
    /// Start time of the accessing process, the key of the agent's process
    /// cache; zero when unknown.
    pub process_start_time: u64,
    /// Name of the calling thread.
    pub comm: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<AgentAccessConfig>() == 8);
const _: () = assert!(core::mem::size_of::<AgentAccessEvent>() == 64);

#[cfg(feature = "aya")]
crate::impl_pod!(AgentAccessConfig, AgentAccessEvent);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_commands_that_open_an_object_by_id_have_a_kind() {
        assert_eq!(object_kind(13), Some(ACCESS_BPF_PROG));
        assert_eq!(object_kind(14), Some(ACCESS_BPF_MAP));
        assert_eq!(object_kind(30), Some(ACCESS_BPF_LINK));
        // BPF_MAP_LOOKUP_ELEM, BPF_PROG_LOAD, BPF_BTF_GET_FD_BY_ID.
        for command in [1, 5, 19] {
            assert_eq!(object_kind(command), None);
        }
    }
}
