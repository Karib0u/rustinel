//! Attaches the kernel module hooks and decodes their events.

use std::path::Path;

use anyhow::Result;
use tracing::debug;

use super::super::events::{bytes_to_string, parse_event, BootTimeConverter};
use super::super::module_load_abi::{ModuleLoadEvent, MODULE_FROM_MEMFD, MODULE_FROM_MEMORY};
use super::{attach_kprobe, attach_tracepoint, linux_user_id, process_start_key, LoadedEbpf};
use crate::models::{ImageLoadFields, KernelModuleFields};
use crate::sensor::{Platform, RawEvent, RawPayload, SensorAction, SensorNormalization};

/// Sysmon's DriverLoad.
const EVENT_ID_DRIVER_LOAD: u16 = 6;
const ACTION_CODE_LOAD: u8 = 10;

/// `module_flags_taint` letters, indexed by `TAINT_*` bit.
const TAINT_LETTERS: &[u8] = b"PFSRMBUDAWCIOELKXTNJ";

pub(super) fn attach(bpf: &mut LoadedEbpf) -> Result<()> {
    if !Path::new("/proc/modules").exists() {
        debug!("kernel built without loadable modules; module hooks skipped");
        return Ok(());
    }
    // The source notes go first, so no load is reported without its path.
    attach_kprobe(bpf, "handle_module_memory", "security_kernel_load_data")?;
    attach_kprobe(bpf, "handle_module_file", "security_kernel_read_file")?;
    attach_tracepoint(bpf, "handle_module_load", "module", "module_load")
}

/// The process ring carries more than one record type; the length names it.
pub(super) fn parse(bytes: &[u8]) -> Option<ModuleLoadEvent> {
    (bytes.len() == size_of::<ModuleLoadEvent>())
        .then(|| parse_event(bytes))
        .flatten()
}

pub(super) fn build_event(ev: &ModuleLoadEvent, time_converter: BootTimeConverter) -> RawEvent {
    let path = Some(bytes_to_string(&ev.path)).filter(|path| !path.is_empty());
    let source = if ev.flags & MODULE_FROM_MEMORY != 0 {
        Some("memory")
    } else if ev.flags & MODULE_FROM_MEMFD != 0 {
        Some("memfd")
    } else {
        path.is_some().then_some("file")
    };
    RawEvent {
        process_name: Some(bytes_to_string(&ev.comm)).filter(|name| !name.is_empty()),
        provenance: Default::default(),
        platform: Platform::Linux,
        provider: "ebpf",
        action: SensorAction::Load,
        normalization: SensorNormalization {
            event_id: EVENT_ID_DRIVER_LOAD,
            action_code: ACTION_CODE_LOAD,
        },
        pid: Some(ev.pid),
        timestamp: time_converter.system_time(ev.event_time_ns),
        source_seq: Some(ev.source_seq),
        process_start_key: process_start_key(ev.pid, ev.process_start_time),
        parent_process_start_key: None,
        payload: RawPayload::DriverLoad(ImageLoadFields {
            image_loaded: path,
            process_id: Some(ev.pid.to_string()),
            image: None,
            original_file_name: None,
            product: None,
            description: None,
            company: None,
            file_version: None,
            hashes: None,
            imphash: None,
            signed: None,
            signature: None,
            signature_status: None,
            user: linux_user_id(ev.uid),
            kernel_module: Some(Box::new(KernelModuleFields {
                name: bytes_to_string(&ev.name),
                source: source.map(str::to_string),
                taints: taint_letters(ev.taints),
                container: Default::default(),
                cgroup_id: (ev.cgroup_id != 0).then_some(ev.cgroup_id),
            })),
        }),
    }
}

fn taint_letters(taints: u32) -> Option<String> {
    let letters: String = TAINT_LETTERS
        .iter()
        .enumerate()
        .filter(|(bit, _)| taints & (1 << bit) != 0)
        .map(|(_, letter)| char::from(*letter))
        .collect();
    (!letters.is_empty()).then_some(letters)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalizer::Normalizer;
    use crate::state::HostState;
    use std::sync::Arc;

    fn event(path: &str, flags: u32, taints: u32) -> ModuleLoadEvent {
        fn fixed<const N: usize>(value: &str) -> [u8; N] {
            let mut bytes = [0; N];
            bytes[..value.len()].copy_from_slice(value.as_bytes());
            bytes
        }
        ModuleLoadEvent {
            event_time_ns: 1,
            source_seq: 7,
            process_start_time: 42,
            cgroup_id: 0,
            pid: u32::MAX - 1,
            uid: 0,
            taints,
            flags,
            comm: fixed("insmod"),
            name: fixed("rootkit"),
            path: fixed(path),
        }
    }

    fn normalized(ev: &ModuleLoadEvent) -> crate::models::NormalizedEvent {
        Normalizer::new(Arc::new(HostState::default()))
            .normalize(&build_event(ev, BootTimeConverter::capture()))
            .unwrap()
    }

    #[test]
    fn a_module_file_load_names_the_file_and_the_loader() {
        let event = normalized(&event("/tmp/rootkit.ko", 0, 1 << 12 | 1 << 13));
        assert_eq!(event.get_field("ImageLoaded"), Some("/tmp/rootkit.ko"));
        assert_eq!(event.get_field("ModuleName"), Some("rootkit"));
        assert_eq!(event.get_field("ModuleSource"), Some("file"));
        assert_eq!(event.get_field("ModuleTaints"), Some("OE"));
        assert_eq!(event.get_field("User"), Some("root"));
        assert_eq!(event.event_id, 6);
    }

    #[test]
    fn a_module_from_memory_has_no_path() {
        let event = normalized(&event("", MODULE_FROM_MEMORY, 0));
        assert_eq!(event.get_field("ImageLoaded"), None);
        assert_eq!(event.get_field("ModuleSource"), Some("memory"));
        assert_eq!(event.get_field("ModuleTaints"), None);
    }

    #[test]
    fn a_module_from_a_memfd_carries_its_name() {
        let event = normalized(&event("memfd:rk", MODULE_FROM_MEMFD, 0));
        assert_eq!(event.get_field("ImageLoaded"), Some("memfd:rk"));
        assert_eq!(event.get_field("ModuleSource"), Some("memfd"));
    }

    #[test]
    fn an_unresolved_path_is_not_mistaken_for_a_memory_load() {
        let event = normalized(&event("", 0, 0));
        assert_eq!(event.get_field("ImageLoaded"), None);
        assert_eq!(event.get_field("ModuleSource"), None);
        assert_eq!(event.get_field("ModuleName"), Some("rootkit"));
    }

    #[test]
    fn a_recorded_module_load_replays_with_the_same_fields() {
        let event = normalized(&event("/tmp/rootkit.ko", 0, 1 << 12));
        let recorded = serde_json::to_value(&event).unwrap();
        let replayed: crate::models::NormalizedEvent = serde_json::from_value(recorded).unwrap();
        for field in ["ImageLoaded", "ModuleName", "ModuleSource", "ModuleTaints"] {
            assert_eq!(replayed.get_field(field), event.get_field(field), "{field}");
        }
    }

    #[test]
    fn a_linux_driver_load_rule_matches() {
        let rule = r#"
title: Module loaded from a temporary folder
id: 5c9e2a86-6f0a-4d0e-9d0e-0a7f3f1f5b11
logsource:
  product: linux
  category: driver_load
detection:
  selection:
    ImageLoaded|startswith: '/tmp/'
    ModuleTaints|contains: 'E'
  condition: selection
level: high
"#;
        let mut engine = crate::engine::Engine::new_for_platform(Platform::Linux);
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(rules.path().join("module.yml"), rule).unwrap();
        engine.load_rules(rules.path()).unwrap();
        assert!(engine.stats().failed_rules.is_empty());
        assert_eq!(
            engine
                .check_event(&normalized(&event("/tmp/rootkit.ko", 0, 1 << 13)))
                .len(),
            1
        );
        assert!(engine
            .check_event(&normalized(&event("/usr/lib/modules/x.ko", 0, 1 << 13)))
            .is_empty());
    }

    #[test]
    fn only_a_record_of_the_exact_length_is_a_module_load() {
        assert!(parse(&[0; size_of::<ModuleLoadEvent>()]).is_some());
        assert!(parse(&[0; size_of::<ModuleLoadEvent>() - 1]).is_none());
        assert!(parse(&[0; size_of::<super::super::ProcessEvent>()]).is_none());
    }
}
