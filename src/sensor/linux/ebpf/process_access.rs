//! Attaches the process access hooks and decodes the events; see
//! `ebpf/src/process_access.rs`.
//!
//! Access to the agent itself also raises an alert, see
//! `src/sensor/linux/agent_access.rs`.

use anyhow::Result;
use tracing::debug;

use super::super::events::{bytes_to_string, parse_event, BootTimeConverter};
use super::super::process_access_abi::{
    ProcessAccessEvent, METHOD_PIDFD_GETFD, METHOD_PROCESS_VM_READV, METHOD_PROCESS_VM_WRITEV,
    METHOD_PROC_MEM_READ, METHOD_PROC_MEM_WRITE, METHOD_PTRACE_ATTACH, METHOD_PTRACE_SEIZE,
    METHOD_PTRACE_TRACEME, SIZE_UNKNOWN,
};
use super::{
    attach_answered_kprobe, attach_kprobe, attach_optional_tracepoint, attach_refused_access,
    linux_user_id, process_start_key, try_attach_kprobe, LoadedEbpf,
};
use crate::models::{ProcessAccessFields, ProcessAccessOutcome};
use crate::sensor::{
    Platform, RawEvent, RawPayload, RawProcessAccess, SensorAction, SensorNormalization,
};

/// Sysmon's ProcessAccess.
const EVENT_ID_PROCESS_ACCESS: u16 = 10;

pub(super) fn attach(bpf: &mut LoadedEbpf) -> Result<()> {
    for (program, syscall) in [
        ("handle_ptrace_request", "ptrace"),
        ("handle_process_vm_readv", "process_vm_readv"),
        ("handle_process_vm_writev", "process_vm_writev"),
        ("handle_pidfd_getfd", "pidfd_getfd"),
    ] {
        attach_optional_tracepoint(bpf, program, "syscalls", &format!("sys_enter_{syscall}"))?;
    }
    attach_mem_open(bpf)?;
    for (program, function) in [
        ("handle_ptrace_access", "security_ptrace_access_check"),
        ("handle_ptrace_traceme", "security_ptrace_traceme"),
    ] {
        attach_answered_kprobe(bpf, program, function, function);
    }
    attach_refused_access(bpf);
    Ok(())
}

/// Watch opens of `/proc/<pid>/mem`. `mem_open` may be missing under that name;
/// `proc_mem_open` is always there, but may be built into its caller.
fn attach_mem_open(bpf: &mut LoadedEbpf) -> Result<()> {
    let function = match try_attach_kprobe(bpf, "handle_mem_open", "mem_open") {
        Ok(()) => {
            bpf.counters()
                .record_hook("process_access", "handle_mem_open", true, None);
            "mem_open"
        }
        Err(error) => {
            debug!(reason = %format!("{error:#}"), "mem_open not hooked, using proc_mem_open");
            attach_kprobe(bpf, "handle_proc_mem_open", "proc_mem_open")?;
            "proc_mem_open"
        }
    };
    attach_kprobe(bpf, "handle_proc_mem_open_exit", function)
}

/// The process ring carries more than one record type; the length names it.
pub(super) fn parse(bytes: &[u8]) -> Option<ProcessAccessEvent> {
    (bytes.len() == size_of::<ProcessAccessEvent>())
        .then(|| parse_event(bytes))
        .flatten()
}

/// The name of a `METHOD_*` constant, or `None` for `METHOD_UNKNOWN`.
pub(in super::super) fn method_name(method: u32) -> Option<&'static str> {
    Some(match method {
        METHOD_PTRACE_ATTACH => "ptrace_attach",
        METHOD_PTRACE_SEIZE => "ptrace_seize",
        METHOD_PROCESS_VM_READV => "process_vm_readv",
        METHOD_PROCESS_VM_WRITEV => "process_vm_writev",
        METHOD_PIDFD_GETFD => "pidfd_getfd",
        METHOD_PROC_MEM_READ => "proc_mem_read",
        METHOD_PROC_MEM_WRITE => "proc_mem_write",
        METHOD_PTRACE_TRACEME => "ptrace_traceme",
        _ => return None,
    })
}

pub(super) fn build_event(ev: &ProcessAccessEvent, time_converter: BootTimeConverter) -> RawEvent {
    RawEvent {
        process_name: Some(bytes_to_string(&ev.comm)).filter(|name| !name.is_empty()),
        provenance: Default::default(),
        platform: Platform::Linux,
        provider: "ebpf",
        action: SensorAction::Access,
        normalization: SensorNormalization {
            event_id: EVENT_ID_PROCESS_ACCESS,
            action_code: 0,
        },
        pid: Some(ev.pid),
        timestamp: time_converter.system_time(ev.event_time_ns),
        source_seq: Some(ev.source_seq),
        process_start_key: process_start_key(ev.pid, ev.process_start_time),
        parent_process_start_key: None,
        payload: RawPayload::ProcessAccess(RawProcessAccess {
            fields: ProcessAccessFields {
                source_process_id: Some(ev.pid.to_string()),
                source_user: linux_user_id(ev.uid),
                target_process_id: Some(ev.target_pid.to_string()),
                desired_access: method_name(ev.method).map(str::to_string),
                return_code: Some(ev.ret.unsigned_abs().to_string()),
                access_outcome: if ev.ret == 0 {
                    ProcessAccessOutcome::Success
                } else {
                    ProcessAccessOutcome::Failure
                },
                target_address: (ev.range.address != 0).then(|| format!("{:#x}", ev.range.address)),
                requested_bytes: (ev.vectors != 0 && ev.range.size != SIZE_UNKNOWN)
                    .then_some(ev.range.size),
                region_count: (ev.vectors != 0).then_some(ev.vectors),
                ..Default::default()
            },
            target_start_key: process_start_key(ev.target_pid, ev.target_start_time),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalizer::Normalizer;
    use crate::state::HostState;
    use std::sync::Arc;

    fn event(method: u32, ret: i32) -> ProcessAccessEvent {
        let mut comm = [0; 16];
        comm[..6].copy_from_slice(b"inject");
        ProcessAccessEvent {
            event_time_ns: 1,
            source_seq: 7,
            process_start_time: 42,
            target_start_time: 43,
            pid: u32::MAX - 1,
            target_pid: u32::MAX - 2,
            uid: 0,
            method,
            ret,
            vectors: 0,
            range: Default::default(),
            tid: u32::MAX - 1,
            repeated: 0,
            comm,
        }
    }

    fn normalized(ev: &ProcessAccessEvent) -> crate::models::NormalizedEvent {
        Normalizer::new(Arc::new(HostState::default()))
            .normalize(&build_event(ev, BootTimeConverter::capture()))
            .unwrap()
    }

    #[test]
    fn an_allowed_access_names_both_processes_and_the_operation() {
        let event = normalized(&event(METHOD_PROCESS_VM_WRITEV, 0));
        assert_eq!(event.event_id, 10);
        assert_eq!(event.get_field("SourceProcessId"), Some("4294967294"));
        assert_eq!(event.get_field("TargetProcessId"), Some("4294967293"));
        assert_eq!(event.get_field("SourceUser"), Some("root"));
        assert_eq!(event.get_field("DesiredAccess"), Some("process_vm_writev"));
        assert_eq!(event.get_field("AccessOutcome"), Some("success"));
        assert_eq!(event.get_field("ReturnCode"), Some("0"));
    }

    #[test]
    fn a_refused_access_carries_the_errno() {
        let event = normalized(&event(METHOD_PTRACE_ATTACH, -libc::EPERM));
        assert_eq!(event.get_field("AccessOutcome"), Some("failure"));
        assert_eq!(event.get_field("ReturnCode"), Some("1"));
    }

    #[test]
    fn the_requested_range_is_kept_and_an_unknown_size_left_out() {
        use crate::models::EventFields;
        let fields = |ev: &ProcessAccessEvent| match normalized(ev).fields {
            EventFields::ProcessAccess(fields) => fields,
            other => panic!("{other:?}"),
        };
        let mut ev = event(METHOD_PROCESS_VM_WRITEV, 0);
        ev.vectors = 2;
        ev.range.address = 0x7f00_1000;
        ev.range.size = 4096;
        let known = fields(&ev);
        assert_eq!(known.target_address.as_deref(), Some("0x7f001000"));
        assert_eq!(known.requested_bytes, Some(4096));
        assert_eq!(known.region_count, Some(2));
        ev.range.size = SIZE_UNKNOWN;
        assert_eq!(fields(&ev).requested_bytes, None);
        let attach = fields(&event(METHOD_PTRACE_ATTACH, 0));
        assert_eq!((attach.target_address, attach.region_count), (None, None));
    }

    #[test]
    fn an_unnamed_operation_leaves_the_access_empty() {
        assert_eq!(normalized(&event(0, 0)).get_field("DesiredAccess"), None);
    }

    #[test]
    fn a_linux_process_access_rule_matches() {
        let rule = r#"
title: Memory of another process written
id: 0d2f6f0c-0c39-4f0e-8a55-6b9a0a0c7a10
logsource:
  product: linux
  category: process_access
detection:
  selection:
    DesiredAccess:
      - process_vm_writev
      - proc_mem_write
    AccessOutcome: success
  condition: selection
level: high
"#;
        let mut engine = crate::engine::Engine::new_for_platform(Platform::Linux);
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(rules.path().join("access.yml"), rule).unwrap();
        engine.load_rules(rules.path()).unwrap();
        assert!(engine.stats().failed_rules.is_empty());
        let matches = |method| engine.check_event(&normalized(&event(method, 0))).len();
        assert_eq!(matches(METHOD_PROC_MEM_WRITE), 1);
        assert_eq!(matches(METHOD_PROC_MEM_READ), 0);
    }

    #[test]
    fn only_a_record_of_the_exact_length_is_a_process_access() {
        use rustinel_ebpf_common::agent_access_abi::AgentAccessEvent;
        assert!(parse(&[0; size_of::<ProcessAccessEvent>()]).is_some());
        assert!(parse(&[0; size_of::<AgentAccessEvent>()]).is_none());
        assert!(parse(&[0; size_of::<super::super::ProcessEvent>()]).is_none());
    }
}
