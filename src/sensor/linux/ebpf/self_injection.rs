//! Attaches the hooks for memory made executable and decodes the events; see
//! `ebpf/src/self_injection.rs`.

use anyhow::{Context, Result};
use aya::maps::Array;

use super::super::events::{bytes_to_string, parse_event, BootTimeConverter};
use super::super::self_injection_abi::{
    SelfInjectionEvent, SelfInjectionOffsets, FLAG_MMAP, FLAG_WRITABLE, MEMORY_ANONYMOUS,
    MEMORY_FILE, MEMORY_HEAP, MEMORY_MEMFD, MEMORY_MODIFIED_FILE, MEMORY_STACK,
};
use super::{attach_kprobe, linux_user_id, process_start_key, warn, LoadedEbpf};
use crate::models::{ProcessMemoryFields, ProcessTamperingFields};
use crate::sensor::{Platform, RawEvent, RawPayload, SensorAction, SensorNormalization};

/// Sysmon's ProcessTampering.
const EVENT_ID_PROCESS_TAMPERING: u16 = 25;

/// Attach the probes, or record why there are none: without the offsets they
/// cannot tell one kind of memory from another.
pub(super) fn attach(bpf: &mut LoadedEbpf, offsets: &Result<SelfInjectionOffsets>) -> Result<()> {
    let offsets = match offsets {
        Ok(offsets) => offsets,
        Err(error) => {
            let reason = format!("{error:#}");
            bpf.counters()
                .record_hook("process_tampering", "runtime_btf", false, Some(&reason));
            warn!(%reason, "Processes that make their memory executable will not be reported");
            return Ok(());
        }
    };
    Array::<_, SelfInjectionOffsets>::try_from(
        bpf.map_mut("SELF_INJECTION_OFFSETS")
            .context("missing self-injection offsets map")?,
    )?
    .set(0, offsets, 0)?;
    attach_kprobe(bpf, "handle_exec_change", "security_file_mprotect")?;
    attach_kprobe(bpf, "handle_exec_map", "security_mmap_file")
}

/// The process ring carries more than one record type; the length names it.
pub(super) fn parse(bytes: &[u8]) -> Option<SelfInjectionEvent> {
    (bytes.len() == size_of::<SelfInjectionEvent>())
        .then(|| parse_event(bytes))
        .flatten()
}

fn memory_type(kind: u32) -> Option<&'static str> {
    Some(match kind {
        MEMORY_ANONYMOUS => "anonymous",
        MEMORY_MEMFD => "memfd",
        MEMORY_FILE => "file",
        MEMORY_HEAP => "heap",
        MEMORY_STACK => "stack",
        MEMORY_MODIFIED_FILE => "modified_file",
        _ => return None,
    })
}

pub(super) fn build_event(ev: &SelfInjectionEvent, time_converter: BootTimeConverter) -> RawEvent {
    let set = |flag, yes: &str, no: &str| if ev.flags & flag != 0 { yes } else { no }.to_string();
    RawEvent {
        process_name: Some(bytes_to_string(&ev.comm)).filter(|name| !name.is_empty()),
        provenance: Default::default(),
        platform: Platform::Linux,
        provider: "ebpf",
        action: SensorAction::Access,
        normalization: SensorNormalization {
            event_id: EVENT_ID_PROCESS_TAMPERING,
            action_code: 0,
        },
        pid: Some(ev.pid),
        timestamp: time_converter.system_time(ev.event_time_ns),
        source_seq: Some(ev.source_seq),
        process_start_key: process_start_key(ev.pid, ev.process_start_time),
        parent_process_start_key: None,
        payload: RawPayload::ProcessTampering(ProcessTamperingFields {
            process_id: Some(ev.pid.to_string()),
            image: None,
            user: linux_user_id(ev.uid),
            memory: ProcessMemoryFields {
                memory_type: memory_type(ev.kind).map(str::to_string),
                memory_protection: Some(set(FLAG_WRITABLE, "rwx", "r-x")),
                operation: Some(set(FLAG_MMAP, "mmap", "mprotect")),
                memory_address: (ev.size != 0).then(|| format!("{:#x}", ev.address)),
                memory_size: (ev.size != 0).then_some(ev.size),
            },
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::EventFields;
    use crate::normalizer::Normalizer;
    use crate::state::HostState;
    use std::sync::Arc;

    fn event(kind: u32, flags: u32) -> SelfInjectionEvent {
        let mut comm = [0; 16];
        comm[..6].copy_from_slice(b"loader");
        let mapped = flags & FLAG_MMAP != 0;
        SelfInjectionEvent {
            event_time_ns: 1,
            source_seq: 7,
            process_start_time: 42,
            address: if mapped { 0 } else { 0x7f00_1000 },
            size: if mapped { 0 } else { 8192 },
            pid: u32::MAX - 1,
            uid: 0,
            kind,
            flags,
            comm,
        }
    }

    fn normalized(ev: &SelfInjectionEvent) -> crate::models::NormalizedEvent {
        Normalizer::new(Arc::new(HostState::default()))
            .normalize(&build_event(ev, BootTimeConverter::capture()))
            .unwrap()
    }

    #[test]
    fn a_change_names_the_process_and_its_memory() {
        let event = normalized(&event(MEMORY_HEAP, 0));
        assert_eq!(event.event_id, 25);
        for (field, value) in [
            ("ProcessId", "4294967294"),
            ("User", "root"),
            ("MemoryType", "heap"),
            ("MemoryProtection", "r-x"),
            ("Operation", "mprotect"),
        ] {
            assert_eq!(event.get_field(field), Some(value), "{field}");
        }
        let EventFields::ProcessTampering(fields) = &event.fields else {
            panic!("{:?}", event.fields);
        };
        assert_eq!(fields.memory.memory_address.as_deref(), Some("0x7f001000"));
        assert_eq!(fields.memory.memory_size, Some(8192));
    }

    #[test]
    fn a_new_mapping_has_no_address_yet() {
        let event = normalized(&event(MEMORY_ANONYMOUS, FLAG_MMAP | FLAG_WRITABLE));
        assert_eq!(event.get_field("Operation"), Some("mmap"));
        assert_eq!(event.get_field("MemoryProtection"), Some("rwx"));
        let EventFields::ProcessTampering(fields) = &event.fields else {
            panic!("{:?}", event.fields);
        };
        assert_eq!(fields.memory.memory_address, None);
        assert_eq!(fields.memory.memory_size, None);
    }

    #[test]
    fn every_kind_of_memory_has_a_name() {
        let names: Vec<_> = (MEMORY_ANONYMOUS..=MEMORY_MODIFIED_FILE)
            .map(|kind| memory_type(kind).unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "anonymous",
                "memfd",
                "file",
                "heap",
                "stack",
                "modified_file"
            ]
        );
        assert_eq!(memory_type(0), None);
    }

    #[test]
    fn a_linux_process_tampering_rule_matches() {
        let rule = r#"
title: Heap or stack made executable
id: 5b0b8a5a-9a0f-4f0b-8f0e-0a4d2c1f7e21
logsource:
  product: linux
  category: process_tampering
detection:
  selection:
    MemoryType:
      - heap
      - stack
  condition: selection
level: high
"#;
        let mut engine = crate::engine::Engine::new_for_platform(Platform::Linux);
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(rules.path().join("memory.yml"), rule).unwrap();
        engine.load_rules(rules.path()).unwrap();
        assert!(engine.stats().failed_rules.is_empty());
        let matches = |kind| engine.check_event(&normalized(&event(kind, 0))).len();
        assert_eq!(matches(MEMORY_STACK), 1);
        assert_eq!(matches(MEMORY_ANONYMOUS), 0);
    }

    #[test]
    fn only_a_record_of_the_exact_length_is_a_self_injection() {
        use rustinel_ebpf_common::agent_access_abi::AgentAccessEvent;
        use rustinel_ebpf_common::process_access_abi::ProcessAccessEvent;
        assert!(parse(&[0; size_of::<SelfInjectionEvent>()]).is_some());
        assert!(parse(&[0; size_of::<AgentAccessEvent>()]).is_none());
        assert!(parse(&[0; size_of::<ProcessAccessEvent>()]).is_none());
        assert!(parse(&[0; size_of::<super::super::ProcessEvent>()]).is_none());
    }
}
