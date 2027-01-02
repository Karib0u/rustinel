//! Windows ETW compatibility mapping.
//!
//! Keeps the ETW-to-Sysmon compatibility layer on the Windows side of the
//! sensor boundary so shared normalization stays platform-agnostic.

use super::etw::props::EtwHeader;

use crate::models::EventCategory;
use crate::sensor::event_actions;
use crate::sensor::{SensorAction, SensorNormalization};

pub(crate) fn normalization_for_record(
    category: EventCategory,
    action: SensorAction,
    record: &impl EtwHeader,
) -> SensorNormalization {
    let action_code = action_code_for_record(category, action, record);
    let raw_event_id = raw_event_id_for_record(category, action_code, record);

    SensorNormalization {
        event_id: map_to_sysmon_id(category, action_code, raw_event_id),
        action_code,
    }
}

fn action_code_for_record(
    category: EventCategory,
    action: SensorAction,
    record: &impl EtwHeader,
) -> u8 {
    match category {
        EventCategory::Process => match action {
            SensorAction::Start => 1,
            SensorAction::Stop => 2,
            _ => record.opcode(),
        },
        EventCategory::RemoteThread => 1,
        // Manifest Kernel-Process event 5 carries opcode 0. Normalize both it
        // and the classic opcode-10 shape to the established `7 / load` key.
        EventCategory::ImageLoad => 10,
        // Sysmon event 6, keyed the same way as the image load it was split from.
        EventCategory::DriverLoad => 10,
        EventCategory::Network => match action {
            SensorAction::Connect => 12,
            SensorAction::Disconnect => 13,
            SensorAction::Accept => 15,
            other => event_actions::row_for_action(EventCategory::Network, other)
                .map_or(0, |row| row.action_code),
        },
        // The manifest-based Kernel-File provider emits events with opcode 0,
        // so the action code comes from the routed action, not the opcode.
        EventCategory::File => file_action_code(action),
        // Kernel-Registry emits opcode 0 as well, and the manifest opcodes it
        // *declares* are not the values this mapping ever used (36 is
        // `SetValueKey`, not `CreateKey`), so reading the opcode could only
        // ever produce a wrong answer. The routed action is the truth (#279).
        EventCategory::Registry => registry_action_code(action),
        EventCategory::Dns | EventCategory::ProcessAccess => 0,
        EventCategory::Scripting => 0,
        EventCategory::PowerShellModule => 0,
        EventCategory::PowerShellClassicStart => 0,
        EventCategory::Wmi => 0,
        EventCategory::Service => 0,
        EventCategory::Task => 0,
        // Event Log sources decode their own normalization; no ETW record
        // reaches this mapping with a Security category.
        EventCategory::Security => 0,
        EventCategory::Defender => 0,
        EventCategory::Application => 0,
        // Linux journal records never reach the ETW mapping.
        EventCategory::AuthLog | EventCategory::TlsHandshake | EventCategory::SshHandshake => 0,
    }
}

/// Maps a routed file action to its action code (64 = create, 65 = modify,
/// 70 = delete, 71 = rename), read from the shared
/// [`crate::models::event_actions::EVENT_ACTIONS`] table the Linux and macOS
/// sensors use.
fn file_action_code(action: SensorAction) -> u8 {
    event_actions::row_for_action(EventCategory::File, action).map_or(0, |row| row.action_code)
}

/// Maps a routed registry action to its action code (36 = key created, 38 =
/// key or value deleted, 39 = value set), from the same table. The engine
/// turns these into `registry_add`, `registry_delete` and `registry_set`.
fn registry_action_code(action: SensorAction) -> u8 {
    event_actions::row_for_action(EventCategory::Registry, action).map_or(0, |row| row.action_code)
}

fn raw_event_id_for_record(
    category: EventCategory,
    action_code: u8,
    record: &impl EtwHeader,
) -> u16 {
    match category {
        EventCategory::Process | EventCategory::ImageLoad | EventCategory::DriverLoad => {
            record.event_id()
        }
        EventCategory::Network | EventCategory::RemoteThread => record.event_id(),
        EventCategory::File => u16::from(action_code),
        EventCategory::Registry => u16::from(action_code),
        EventCategory::Dns | EventCategory::ProcessAccess => record.event_id(),
        EventCategory::Scripting => record.event_id(),
        EventCategory::PowerShellModule => record.event_id(),
        EventCategory::PowerShellClassicStart => record.event_id(),
        EventCategory::Wmi => record.event_id(),
        EventCategory::Service => record.event_id(),
        EventCategory::Task => record.event_id(),
        EventCategory::Security => record.event_id(),
        EventCategory::Defender => record.event_id(),
        EventCategory::Application => record.event_id(),
        EventCategory::AuthLog | EventCategory::TlsHandshake | EventCategory::SshHandshake => {
            record.event_id()
        }
    }
}

/// Maps Windows ETW opcodes/event IDs to the existing Sysmon-compatible IDs.
///
/// Provider-native event IDs are preserved when the Sigma logsource is keyed
/// by a Windows service rather than a Sysmon category. In particular, DNS
/// Client rules select events 3006 and 3008 directly; the engine supplies the
/// Sysmon 22 compatibility alias when evaluating `dns_query` rules.
pub fn map_to_sysmon_id(category: EventCategory, action_code: u8, raw_event_id: u16) -> u16 {
    match category {
        EventCategory::Process => match action_code {
            1 => 1,
            2 => 5,
            10 => 7,
            _ => raw_event_id,
        },
        EventCategory::RemoteThread => 8,
        EventCategory::ImageLoad => match action_code {
            10 => 7,
            _ => raw_event_id,
        },
        EventCategory::DriverLoad => match action_code {
            10 => 6,
            _ => raw_event_id,
        },
        // The table also claims alias codes (72 for delete, 41 for a registry
        // delete) that no sensor emits, so every consumer agrees on them.
        EventCategory::File | EventCategory::Registry => {
            event_actions::row_for_code(category, action_code)
                .map_or(raw_event_id, |row| row.event_id)
        }
        EventCategory::Network => match action_code {
            12 | 15 => 3,
            code => {
                event_actions::row_for_code(category, code).map_or(raw_event_id, |row| row.event_id)
            }
        },
        EventCategory::Dns
        | EventCategory::ProcessAccess
        | EventCategory::Wmi
        | EventCategory::Scripting
        | EventCategory::PowerShellModule
        | EventCategory::PowerShellClassicStart
        | EventCategory::Service
        | EventCategory::Task
        | EventCategory::Security
        | EventCategory::Defender
        | EventCategory::Application
        | EventCategory::AuthLog
        | EventCategory::TlsHandshake
        | EventCategory::SshHandshake => raw_event_id,
    }
}

#[cfg(test)]
mod tests {
    use super::{file_action_code, map_to_sysmon_id, registry_action_code};
    use crate::models::EventCategory;
    use crate::sensor::event_actions::rows_for;
    use crate::sensor::SensorAction;

    #[test]
    fn process_start_maps_to_sysmon_1() {
        assert_eq!(map_to_sysmon_id(EventCategory::Process, 1, 999), 1);
    }

    #[test]
    fn image_load_maps_to_the_sysmon_7_contract() {
        assert_eq!(map_to_sysmon_id(EventCategory::ImageLoad, 10, 5), 7);
    }

    #[test]
    fn driver_load_maps_to_the_sysmon_6_contract() {
        assert_eq!(map_to_sysmon_id(EventCategory::DriverLoad, 10, 5), 6);
    }

    #[test]
    fn file_create_maps_to_sysmon_11() {
        assert_eq!(map_to_sysmon_id(EventCategory::File, 64, 999), 11);
    }

    #[test]
    fn file_actions_map_to_shared_action_codes() {
        for row in rows_for(EventCategory::File) {
            let action = row.action;
            let code = file_action_code(action);
            assert_eq!(code, row.action_code, "action code for {action:?}");
            assert_eq!(
                map_to_sysmon_id(EventCategory::File, code, u16::from(code)),
                row.event_id,
                "event id for {action:?}"
            );
        }
    }

    #[test]
    fn file_delete_action_maps_to_sysmon_23() {
        let code = file_action_code(SensorAction::Delete);
        assert_eq!(
            map_to_sysmon_id(EventCategory::File, code, u16::from(code)),
            23
        );
    }

    #[test]
    fn file_rename_action_keeps_event_id_71() {
        let code = file_action_code(SensorAction::Rename);
        assert_eq!(
            map_to_sysmon_id(EventCategory::File, code, u16::from(code)),
            71
        );
    }

    #[test]
    fn registry_setvalue_maps_to_sysmon_13() {
        assert_eq!(map_to_sysmon_id(EventCategory::Registry, 39, 999), 13);
    }

    #[test]
    fn registry_actions_map_to_sysmon_ids_without_an_opcode() {
        // Kernel-Registry records carry opcode 0, so every one of these has to
        // come from the routed action alone. Before #279 all four collapsed to
        // action code 0 and event ID 0, which is neither Sysmon 12 nor 13 and
        // matches no `registry_add`/`registry_set`/`registry_delete` rule.
        for (action, expected_code, expected_id) in [
            (SensorAction::Create, 36, 12),
            (SensorAction::Delete, 38, 12),
            (SensorAction::Set, 39, 13),
        ] {
            let code = registry_action_code(action);
            assert_eq!(code, expected_code, "action code for {action:?}");
            assert_eq!(
                map_to_sysmon_id(EventCategory::Registry, code, u16::from(code)),
                expected_id,
                "event id for {action:?}"
            );
        }
    }

    #[test]
    fn registry_modify_is_not_a_registry_action() {
        // `Modify` was the old catch-all. Nothing routes to it now, and if
        // something ever does it must not silently claim to be a value set.
        let code = registry_action_code(SensorAction::Modify);
        assert_eq!(code, 0);
        assert_ne!(map_to_sysmon_id(EventCategory::Registry, code, 0), 13);
    }

    #[test]
    fn network_udp_connect_maps_to_sysmon_3() {
        assert_eq!(map_to_sysmon_id(EventCategory::Network, 15, 999), 3);
    }

    #[test]
    fn file_modify_does_not_map_to_sysmon_11() {
        let code = file_action_code(SensorAction::Modify);
        assert_eq!(code, 65);
        // Modify must NOT map to Sysmon ID 11 (FileCreate); the shared table
        // gives a write its own event ID 65, which routes to the base
        // `file_event` family. Reporting it under 11 was the macOS bug from
        // issue #239; routing it to `file_change` was the mis-categorisation
        // settled in #238.
        assert_eq!(
            map_to_sysmon_id(EventCategory::File, code, u16::from(code)),
            65
        );
    }

    #[test]
    fn native_provider_event_ids_are_not_relabelled() {
        for (category, raw_event_id) in [
            (EventCategory::Dns, 3008),
            (EventCategory::Scripting, 4104),
            (EventCategory::PowerShellModule, 4103),
            (EventCategory::Wmi, 23),
            (EventCategory::Service, 7045),
            (EventCategory::Task, 106),
        ] {
            assert_eq!(map_to_sysmon_id(category, 0, raw_event_id), raw_event_id);
        }
    }
}
