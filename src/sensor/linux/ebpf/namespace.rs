//! Attaches the hooks for namespace changes and decodes the events; see
//! `ebpf/src/namespace.rs`.

use std::sync::OnceLock;

use anyhow::{Context, Result};
use aya::maps::Array;

use super::super::events::{bytes_to_string, parse_event, BootTimeConverter};
use super::super::namespace_abi::{
    NamespaceEvent, NamespaceOffsets, OPERATION_CLONE, OPERATION_SETNS, OPERATION_UNSHARE,
    TYPE_COUNT, TYPE_MNT, TYPE_NET, TYPE_PID,
};
use super::{attach_optional_tracepoint, linux_user_id, process_start_key, warn, LoadedEbpf};
use crate::models::event_actions::NAMESPACE_CLONE_CODE;
use crate::models::{NamespaceChange, NamespaceChangeFields, ProcessAccessOutcome};
use crate::sensor::{Platform, RawEvent, RawPayload, SensorAction, SensorNormalization};

/// Sysmon has no event for this.
const EVENT_ID_NAMESPACE_CHANGE: u16 = 0;

/// In the order of the `TYPE_*` constants. Each but `mnt` and `net` has a fixed
/// ID for the namespace the kernel starts with, from `include/linux/proc_ns.h`.
/// Recent kernels fix those two as well, but on others the same number can
/// belong to any namespace.
const TYPES: [(&str, u32); TYPE_COUNT] = [
    ("mnt", 0),
    ("pid", 0xEFFF_FFFC),
    ("net", 0),
    ("ipc", 0xEFFF_FFFF),
    ("uts", 0xEFFF_FFFE),
    ("user", 0xEFFF_FFFD),
    ("cgroup", 0xEFFF_FFFB),
    ("time", 0xEFFF_FFFA),
];
const _: () = assert!(TYPE_MNT == 0 && TYPE_PID == 1 && TYPE_NET == 2);

/// Attach the probes, or record why there are none.
pub(super) fn attach(bpf: &mut LoadedEbpf, offsets: &Result<NamespaceOffsets>) -> Result<()> {
    let offsets = match offsets {
        Ok(offsets) => offsets,
        Err(error) => {
            let reason = format!("{error:#}");
            bpf.counters()
                .record_hook("namespace_change", "runtime_btf", false, Some(&reason));
            warn!(%reason, "Namespace changes by setns and unshare will not be reported");
            return Ok(());
        }
    };
    Array::<_, NamespaceOffsets>::try_from(
        bpf.map_mut("NAMESPACE_OFFSETS")
            .context("missing namespace offsets map")?,
    )?
    .set(0, offsets, 0)?;
    // The exit hooks send what the entry hooks note, so they go first.
    for syscall in ["setns", "unshare"] {
        attach_optional_tracepoint(
            bpf,
            &format!("handle_{syscall}_exit"),
            "syscalls",
            &format!("sys_exit_{syscall}"),
        )?;
        attach_optional_tracepoint(
            bpf,
            &format!("handle_{syscall}"),
            "syscalls",
            &format!("sys_enter_{syscall}"),
        )?;
        #[cfg(target_arch = "x86_64")]
        attach_ia32(bpf, syscall);
    }
    Ok(())
}

/// 32-bit system calls skip the tracepoints. A kernel built or started without
/// them has no process that could make one, so a missing symbol is no fault.
#[cfg(target_arch = "x86_64")]
fn attach_ia32(bpf: &mut LoadedEbpf, syscall: &str) {
    let function = format!("__ia32_sys_{syscall}");
    for program in [
        format!("handle_ia32_{syscall}_exit"),
        format!("handle_ia32_{syscall}"),
    ] {
        if let Err(error) = super::try_attach_kprobe(bpf, &program, &function) {
            tracing::debug!(program, function, %error, "32-bit system call not hooked");
            return;
        }
        bpf.counters()
            .record_hook("namespace_change", &program, true, None);
    }
}

/// The process ring carries more than one record type; the length names it.
pub(super) fn parse(bytes: &[u8]) -> Option<NamespaceEvent> {
    (bytes.len() == size_of::<NamespaceEvent>())
        .then(|| parse_event(bytes))
        .flatten()
}

/// The IDs of the host's namespaces; zero for one that is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct HostIds([u32; TYPE_COUNT]);

impl HostIds {
    /// Read once: the first process keeps its namespaces.
    pub(super) fn of_this_host() -> Self {
        static IDS: OnceLock<HostIds> = OnceLock::new();
        *IDS.get_or_init(|| {
            Self::from_first_process(|name| {
                let link = std::fs::read_link(format!("/proc/1/ns/{name}")).ok()?;
                namespace_id(link.to_str()?)
            })
        })
    }

    /// `read` gives a namespace ID of process 1. In a container with a PID
    /// namespace of its own, that is not the host's first process.
    fn from_first_process(read: impl Fn(&str) -> Option<u32>) -> Self {
        let on_host = read("pid") == Some(TYPES[TYPE_PID].1);
        Self(
            TYPES.map(|(name, fixed)| match on_host.then(|| read(name)) {
                Some(Some(id)) => id,
                _ => fixed,
            }),
        )
    }
}

/// The number in a link such as `mnt:[4026531841]`.
fn namespace_id(link: &str) -> Option<u32> {
    link.split_once('[')?.1.strip_suffix(']')?.parse().ok()
}

pub(super) fn build_event(
    ev: &NamespaceEvent,
    host: HostIds,
    time_converter: BootTimeConverter,
) -> RawEvent {
    let operation = match ev.operation {
        OPERATION_SETNS => "setns",
        OPERATION_UNSHARE => "unshare",
        OPERATION_CLONE => "clone",
        _ => "unknown",
    };
    let changed = || {
        TYPES
            .iter()
            .enumerate()
            .filter(|(index, _)| ev.types & (1 << index) != 0)
            .map(|(index, (name, _))| (index, name.to_string()))
    };
    let ids = |ids: [u32; TYPE_COUNT]| {
        changed()
            .filter(|(index, _)| ids[*index] != 0)
            .map(|(index, name)| (name, ids[index]))
            .collect()
    };
    RawEvent {
        process_name: Some(bytes_to_string(&ev.comm)).filter(|name| !name.is_empty()),
        provenance: Default::default(),
        platform: Platform::Linux,
        provider: "ebpf",
        action: SensorAction::Access,
        normalization: SensorNormalization {
            event_id: EVENT_ID_NAMESPACE_CHANGE,
            action_code: if ev.operation == OPERATION_CLONE {
                NAMESPACE_CLONE_CODE
            } else {
                0
            },
        },
        pid: Some(ev.pid),
        timestamp: time_converter.system_time(ev.event_time_ns),
        source_seq: Some(ev.source_seq),
        process_start_key: process_start_key(ev.pid, ev.process_start_time),
        parent_process_start_key: None,
        payload: RawPayload::NamespaceChange(NamespaceChangeFields {
            process_id: Some(ev.pid.to_string()),
            image: None,
            user: linux_user_id(ev.uid),
            effective_user_id: linux_user_id(ev.uid),
            container: Default::default(),
            cgroup_id: (ev.cgroup_id != 0).then_some(ev.cgroup_id),
            change: Box::new(NamespaceChange {
                operation: operation.to_string(),
                namespace_types: changed().map(|(_, name)| name).collect(),
                host_namespaces: changed()
                    .filter(|(index, _)| ev.new[*index] != 0 && ev.new[*index] == host.0[*index])
                    .map(|(_, name)| name)
                    .collect(),
                access_outcome: if ev.ret == 0 {
                    ProcessAccessOutcome::Success
                } else {
                    ProcessAccessOutcome::Failure
                },
                return_code: ev.ret.unsigned_abs().to_string(),
                old_ids: ids(ev.old),
                new_ids: ids(ev.new),
            }),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::namespace_abi::TYPE_USER;
    use super::*;
    use crate::models::ecs::EcsAlert;
    use crate::models::{Alert, EventFields, FieldViewName, NormalizedEvent};
    use crate::normalizer::Normalizer;
    use crate::state::HostState;
    use std::sync::Arc;

    const HOST_MNT: u32 = 4_026_531_841;
    const MNT: u32 = 1 << TYPE_MNT;
    const USER_AND_NET: u32 = 1 << TYPE_USER | 1 << TYPE_NET;

    fn host() -> HostIds {
        HostIds::from_first_process(|name| match name {
            "mnt" => Some(HOST_MNT),
            "pid" => Some(0xEFFF_FFFC),
            _ => None,
        })
    }

    fn event(operation: u32, types: u32, ret: i32) -> NamespaceEvent {
        let mut comm = [0; 16];
        comm[..6].copy_from_slice(b"escape");
        NamespaceEvent {
            event_time_ns: 1,
            source_seq: 7,
            process_start_time: 42,
            cgroup_id: 0,
            pid: u32::MAX - 1,
            uid: 0,
            operation,
            types,
            ret,
            _pad: 0,
            old: [0; TYPE_COUNT],
            new: [0; TYPE_COUNT],
            comm,
        }
    }

    /// `setns` into the mount namespace `id`.
    fn joined(id: u32) -> NamespaceEvent {
        let mut ev = event(OPERATION_SETNS, MNT, 0);
        ev.old[TYPE_MNT] = 4_026_532_999;
        ev.new[TYPE_MNT] = id;
        ev
    }

    fn normalized(ev: &NamespaceEvent) -> NormalizedEvent {
        Normalizer::new(Arc::new(HostState::default()))
            .normalize(&build_event(ev, host(), BootTimeConverter::capture()))
            .unwrap()
    }

    fn change(event: &NormalizedEvent) -> &NamespaceChange {
        let EventFields::NamespaceChange(fields) = &event.fields else {
            panic!("{:?}", event.fields);
        };
        &fields.change
    }

    #[test]
    fn joining_the_host_names_its_namespaces() {
        let event = normalized(&joined(HOST_MNT));
        for (field, value) in [
            ("ProcessId", "4294967294"),
            ("User", "root"),
            ("EffectiveUserId", "0"),
            ("Operation", "setns"),
            ("AccessOutcome", "success"),
            ("ReturnCode", "0"),
        ] {
            assert_eq!(event.get_field(field), Some(value), "{field}");
        }
        let change = change(&event);
        assert_eq!(change.namespace_types, ["mnt"]);
        assert_eq!(change.host_namespaces, ["mnt"]);
        assert_eq!(change.old_ids, [("mnt".to_string(), 4_026_532_999)].into());
        assert_eq!(change.new_ids, [("mnt".to_string(), HOST_MNT)].into());
    }

    #[test]
    fn a_refused_call_names_only_what_it_asked_for() {
        let event = normalized(&event(OPERATION_SETNS, 0, -1));
        assert_eq!(event.get_field("AccessOutcome"), Some("failure"));
        assert_eq!(event.get_field("ReturnCode"), Some("1"));
        assert!(change(&event).namespace_types.is_empty());
        assert!(change(&event).host_namespaces.is_empty());
    }

    #[test]
    fn a_first_process_inside_a_container_is_not_the_host() {
        let read = |pid_namespace| {
            HostIds::from_first_process(move |name| match name {
                "pid" => Some(pid_namespace),
                _ => Some(5),
            })
        };
        assert_eq!(read(0xEFFF_FFFC).0[TYPE_MNT], 5);
        // Only the types whose first ID is the same everywhere stay known.
        let ids = read(4_026_532_500).0;
        assert_eq!((ids[TYPE_MNT], ids[TYPE_NET]), (0, 0));
        assert_eq!(ids[TYPE_USER], 0xEFFF_FFFD);
    }

    #[test]
    fn a_namespace_link_holds_its_id() {
        assert_eq!(namespace_id("mnt:[4026531841]"), Some(HOST_MNT));
        assert_eq!(namespace_id("mnt:4026531841"), None);
    }

    /// Alerts of one rule for each event.
    fn alerts(logsource: &str, detection: &str, events: &[NamespaceEvent]) -> Vec<Vec<Alert>> {
        let rule = format!(
            "title: Namespace\nid: 5b0b8a5a-9a0f-4f0b-8f0e-0a4d2c1f7e22\n\
             logsource:\n  product: linux\n  {logsource}\ndetection:\n{detection}\nlevel: high\n"
        );
        let mut engine = crate::engine::Engine::new_for_platform(Platform::Linux);
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(rules.path().join("namespace.yml"), rule).unwrap();
        engine.load_rules(rules.path()).unwrap();
        assert!(engine.stats().failed_rules.is_empty());
        events
            .iter()
            .map(|ev| engine.check_event(&normalized(ev)))
            .collect()
    }

    fn matches(logsource: &str, detection: &str, events: &[NamespaceEvent]) -> Vec<usize> {
        alerts(logsource, detection, events)
            .iter()
            .map(Vec::len)
            .collect()
    }

    #[test]
    fn alerts_carry_the_ecs_outcome() {
        let detection = "  selection:\n    Operation: setns\n  condition: selection";
        let events = [joined(HOST_MNT), event(OPERATION_SETNS, 0, -1)];
        let outcomes = alerts("category: namespace_change", detection, &events)
            .iter()
            .map(|alerts| EcsAlert::from(&alerts[0]).event_outcome.unwrap())
            .collect::<Vec<_>>();
        assert_eq!(outcomes, ["success", "failure"]);
    }

    #[test]
    fn a_rule_finds_an_escape_to_the_host() {
        let detection = "  selection:\n    HostNamespaces: mnt\n    AccessOutcome: success\n  condition: selection";
        let events = [joined(HOST_MNT), joined(5)];
        assert_eq!(
            matches("category: namespace_change", detection, &events),
            [1, 0]
        );
    }

    #[test]
    fn a_rule_can_ask_for_two_types_at_once() {
        let detection = "  user:\n    NamespaceTypes: user\n  net:\n    NamespaceTypes: net\n  condition: user and net";
        let events = [
            event(OPERATION_CLONE, USER_AND_NET, 0),
            event(OPERATION_UNSHARE, USER_AND_NET, 0),
            event(OPERATION_UNSHARE, 1 << TYPE_USER, 0),
        ];
        assert_eq!(
            matches("category: namespace_change", detection, &events),
            [1, 1, 0]
        );
    }

    #[test]
    fn an_auditd_rule_sees_the_system_call_but_not_a_clone() {
        let detection = "  selection:\n    type: SYSCALL\n    SYSCALL:\n      - setns\n      - unshare\n      - clone\n    comm: escape\n    euid: 0\n  condition: selection";
        let events = [
            joined(5),
            event(OPERATION_UNSHARE, MNT, -1),
            event(OPERATION_CLONE, MNT, 0),
        ];
        assert_eq!(matches("service: auditd", detection, &events), [1, 1, 0]);
        let missing = crate::field_availability::missing_always_fields_for_view(
            FieldViewName::AUDITD,
            &normalized(&events[0]),
        );
        assert!(missing.is_empty(), "{missing:?}");
    }

    #[test]
    fn only_a_record_of_the_exact_length_is_a_namespace_change() {
        use rustinel_ebpf_common::agent_access_abi::AgentAccessEvent;
        use rustinel_ebpf_common::module_load_abi::ModuleLoadEvent;
        use rustinel_ebpf_common::process_access_abi::ProcessAccessEvent;
        use rustinel_ebpf_common::self_injection_abi::SelfInjectionEvent;
        assert!(parse(&[0; size_of::<NamespaceEvent>()]).is_some());
        assert!(parse(&[0; size_of::<AgentAccessEvent>()]).is_none());
        assert!(parse(&[0; size_of::<ModuleLoadEvent>()]).is_none());
        assert!(parse(&[0; size_of::<ProcessAccessEvent>()]).is_none());
        assert!(parse(&[0; size_of::<SelfInjectionEvent>()]).is_none());
        assert!(parse(&[0; size_of::<super::super::ProcessEvent>()]).is_none());
    }
}
