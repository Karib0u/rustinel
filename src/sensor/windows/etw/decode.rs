//! ETW record decoding into sensor events.

use super::super::registry_paths::PathSource;
use super::super::{field_maps, mapper, registry_value_data};
use super::parser::{
    filetime_to_system_time, parse_optional_u32, try_get_ip, try_get_ip_addr, try_get_port,
    try_get_port_u16, try_get_string, try_get_string_any, try_get_uint, try_get_uint_as_u64,
};
use super::props::{EtwHeader, EtwProperties, LiveProperties};
use super::routing::{
    kernel_file_route, kernel_registry_route, refine_file_create_action,
    refine_registry_create_action, set_information_action, KernelFileRoute, KernelRegistryRoute,
    KERNEL_PROCESS_EVENT_IMAGE_LOAD, KERNEL_PROCESS_EVENT_IMAGE_UNLOAD,
    KERNEL_PROCESS_EVENT_THREAD_START,
};
use super::state::{EtwState, PendingRegistryEvent};
use crate::models::{
    DnsQueryFields, EventCategory, FileEventFields, ImageLoadFields, NetworkConnectionFields,
    PowerShellModuleFields, PowerShellScriptFields, RegistryEventFields, RemoteThreadFields,
    TaskCreationFields, WmiEventFields,
};
use crate::sensor::integrity_level::integrity_level_from_sid;
use crate::sensor::network_events::{
    classify_kernel_network_event, NetworkOperation, NetworkProtocol,
};
use crate::sensor::windows::telemetry::{EtwDecodeFailure, EtwDecodeFailureKey};
use crate::sensor::windows_thread::ThreadStart;
use crate::sensor::windows_udp_flows::{UdpDirection, UdpFlowDecision, UdpFlowKey};
use crate::sensor::{
    Platform, ProcessStartKey, RawEvent, RawPayload, RawProcessEvent, RawProcessPlatform,
    RawWindowsProcess, SensorAction,
};
use crate::utils::convert_nt_to_dos;
use ferrisetw::parser::Parser;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::EventRecord;
use std::time::Instant;
use tracing::{debug, trace};

/// How many unresolved registry writes are logged individually before the
/// line becomes a periodic volume report.
///
/// Enough PIDs to tell "the protected processes the key rundown cannot open",
/// which is expected, from "keys the rundown should have covered", which is a
/// bug, and few enough that a blind endpoint does not flood its own log.
pub(super) const UNRESOLVED_REGISTRY_SAMPLE: u64 = 20;

#[derive(Default)]
pub(super) struct DecodedEtwEvents {
    pub(super) primary: Option<RawEvent>,
    pub(super) replayed: Vec<RawEvent>,
}

impl DecodedEtwEvents {
    pub(super) fn single(primary: Option<RawEvent>) -> Self {
        Self {
            primary,
            replayed: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub(super) struct DecodedEtwEvent {
    pub(super) pid: Option<u32>,
    pub(super) process_start_key: Option<ProcessStartKey>,
    pub(super) payload: RawPayload,
}

/// Attribute a decode failure to a bounded provider/event/version key.
///
/// The provider comes from the subscription table rather than the record's
/// GUID, so the key space is bounded by what this build enables; see
/// [`crate::telemetry::EtwDecodeFailureKey`].
fn record_failure(record: &impl EtwHeader, state: &EtwState, failure: EtwDecodeFailure) {
    if is_thread_start(record, state) {
        state.counters().thread_starts.record_failure();
    }
    state
        .counters()
        .etw_decode
        .record_failure(EtwDecodeFailureKey {
            provider: state.routing.provider_name(record.provider_id()),
            event_id: record.event_id(),
            version: record.version(),
            failure,
        });
}

/// Decode one ETW record, accounting for what became of it.
///
/// Every record is classified into exactly one outcome. The paths that produce
/// no event record their own reason - filtered, indexed, unattributed, or one
/// of the three failures - and this function records the ones that do, so the
/// totals reconcile against `records_received` and a decoder that quietly
/// stops producing events cannot hide behind healthy channel counters (#394).
pub(super) fn decode_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    state: &EtwState,
) -> DecodedEtwEvents {
    state.counters().etw_decode.record_received();
    if record.provider_id() == state.routing.audit_api_calls_guid
        && record.event_id() == crate::sensor::windows_process_access::OPEN_PROCESS_ID
    {
        state.counters().process_access.record_received();
    }
    let thread_started = is_thread_start(record, state).then(Instant::now);

    let mut decoded = if record.provider_id() == state.routing.kernel_registry_guid {
        decode_kernel_registry_record(record, schema_locator, state)
    } else {
        DecodedEtwEvents::single(decode_single_record(record, schema_locator, state))
    };

    for event in decoded
        .replayed
        .iter_mut()
        .chain(decoded.primary.iter_mut())
    {
        state.attribute_process_identity(event);
    }

    let produced = decoded.replayed.len() + usize::from(decoded.primary.is_some());
    if produced > 0 {
        state.counters().etw_decode.record_decoded(produced);
    }
    if let Some(started) = thread_started {
        let thread = decoded
            .primary
            .as_ref()
            .and_then(|event| match &event.payload {
                RawPayload::RemoteThread(fields) => Some(fields),
                _ => None,
            });
        state
            .counters()
            .thread_starts
            .record(started.elapsed(), thread);
    }
    decoded
}

fn is_thread_start(record: &impl EtwHeader, state: &EtwState) -> bool {
    record.provider_id() == state.routing.kernel_process_guid
        && record.event_id() == KERNEL_PROCESS_EVENT_THREAD_START
}

pub(super) fn decode_single_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    state: &EtwState,
) -> Option<RawEvent> {
    if record.provider_id() == state.routing.kernel_file_guid {
        return decode_kernel_file_record(record, schema_locator, state);
    }

    let unload = record.provider_id() == state.routing.kernel_process_guid
        && record.event_id() == KERNEL_PROCESS_EVENT_IMAGE_UNLOAD;
    let route = state.routing.route(record);
    if route.is_none() && !unload {
        // Intentional: the router declined this record. Volume here is the
        // provider allowlist working, not a gap, so it is never a failure.
        state.counters().etw_decode.record_filtered();
        return None;
    }
    let schema = match schema_locator.event_schema(record) {
        Ok(schema) => schema,
        Err(err) => {
            record_failure(record, state, EtwDecodeFailure::Schema);
            trace!(
                "Failed to get ETW schema for provider {:?} event {}: {:?}",
                record.provider_id(),
                record.event_id(),
                err
            );
            return None;
        }
    };
    let parser = Parser::create(record, &schema);
    let props = LiveProperties::new(&parser);
    let event = if unload {
        if observe_module(&props, record, state, None) {
            state.counters().etw_decode.record_indexed();
        } else {
            record_failure(record, state, EtwDecodeFailure::UnsupportedLayout);
        }
        None
    } else {
        route.and_then(|(category, action)| decode_routed(&props, record, category, action, state))
    };
    if event
        .as_ref()
        .is_some_and(|event| matches!(event.payload, RawPayload::ProcessAccess(_)))
    {
        state.counters().process_access.record_decoded();
    }
    props.finish(record);
    event
}

/// Decode one routed record from its properties.
///
/// Everything after the schema lookup, so that fixtures recorded from a real
/// host can drive it without a live ETW session.
pub(super) fn decode_routed(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    category: EventCategory,
    action: SensorAction,
    state: &EtwState,
) -> Option<RawEvent> {
    let decoded = match category {
        EventCategory::Process => decode_process(parser, record, action),
        EventCategory::ProcessAccess => {
            let pid = header_actor_pid(record);
            crate::sensor::windows_process_access::decode(pid, |name| {
                parser
                    .get_u32(name)
                    .or_else(|| u32::try_from(parser.get_u64(name)?).ok())
            })
            .map(|access| DecodedEtwEvent {
                pid,
                process_start_key: None,
                payload: RawPayload::ProcessAccess(access),
            })
        }
        EventCategory::RemoteThread => {
            let target = parser.get_u32("ProcessID");
            match ThreadStart::classify(record.process_id(), target) {
                ThreadStart::SameProcess => {
                    state.counters().thread_starts.record_same_process();
                    state.counters().etw_decode.record_filtered();
                    return None;
                }
                ThreadStart::MissingProcess => None,
                ThreadStart::Remote { source, target } => Some(DecodedEtwEvent {
                    pid: Some(source),
                    process_start_key: None,
                    payload: RawPayload::RemoteThread(RemoteThreadFields::from_thread_start(
                        source,
                        target,
                        parser.get_u32("ThreadID"),
                        try_get_uint_as_u64(parser, "Win32StartAddr"),
                    )),
                }),
            }
        }
        EventCategory::Network => match decode_network(parser, record, state) {
            NetworkDecodeOutcome::Event(event) => Some(*event),
            NetworkDecodeOutcome::Filtered => {
                state.counters().etw_decode.record_filtered();
                return None;
            }
            NetworkDecodeOutcome::UnsupportedLayout => None,
        },
        EventCategory::File => unreachable!("kernel-file records are diverted above"),
        EventCategory::Registry => unreachable!("kernel-registry records are diverted above"),
        EventCategory::Dns => decode_dns(parser, record),
        // `DriverLoad` is never routed: `decode_image_load` splits it off an
        // image load once the loading process is known.
        EventCategory::ImageLoad | EventCategory::DriverLoad => decode_image_load(parser, record)
            .inspect(|event| {
                if record.event_id() == KERNEL_PROCESS_EVENT_IMAGE_LOAD {
                    if let RawPayload::ImageLoad(fields) = &event.payload {
                        observe_module(parser, record, state, fields.image_loaded.as_deref());
                    }
                }
            }),
        EventCategory::Scripting => decode_powershell(parser, record),
        EventCategory::PowerShellModule => decode_powershell_module(parser, record),
        EventCategory::PowerShellClassicStart => {
            unreachable!("classic PowerShell events use the event log source")
        }
        EventCategory::Wmi => decode_wmi(parser, record),
        EventCategory::Service
        | EventCategory::Security
        | EventCategory::Defender
        | EventCategory::Application => {
            unreachable!("event log categories use the event log sources")
        }
        EventCategory::Task => decode_task(parser, record),
        EventCategory::AuthLog => unreachable!("auth log records come from the Linux journal"),
        EventCategory::TlsHandshake | EventCategory::SshHandshake => {
            unreachable!("handshakes come from packets")
        }
    };

    // A payload the template could not fill is a template this build does not
    // know, not an empty event: the record arrived, and its version says which
    // layout it used.
    let Some(decoded) = decoded else {
        record_failure(record, state, EtwDecodeFailure::UnsupportedLayout);
        return None;
    };

    // A payload without fields cannot satisfy a Sigma selection. Provider
    // allowlists should prevent these records, but keep this loss-free guard at
    // the decode boundary so manifest drift cannot reintroduce fieldless noise.
    if !has_matchable_fields(&decoded.payload) {
        record_failure(record, state, EtwDecodeFailure::Fieldless);
        return None;
    }

    // The payload, not the route, has the last word: a kernel image load is
    // routed as an image load and only recognised once its actor is decoded.
    let category = decoded.payload.category();
    let normalization = mapper::normalization_for_record(category, action, record);

    Some(RawEvent {
        process_name: None,
        provenance: Default::default(),
        platform: Platform::Windows,
        provider: if record.provider_id() == state.routing.powershell_core_guid {
            crate::field_availability::POWERSHELL_CORE_ETW_PROVIDER
        } else {
            "etw"
        },
        action,
        normalization,
        pid: decoded.pid,
        timestamp: filetime_to_system_time(record.raw_timestamp()),
        source_seq: None,
        process_start_key: decoded.process_start_key,
        parent_process_start_key: None,
        payload: decoded.payload,
    })
}

/// Keep a module range only when the payload names its process and base.
fn observe_module(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    state: &EtwState,
    load_path: Option<&str>,
) -> bool {
    let (Some(pid), Some(base), Ok(at)) = (
        parser.get_u32("ProcessID"),
        try_get_uint_as_u64(parser, "ImageBase"),
        u64::try_from(record.raw_timestamp()),
    ) else {
        return false;
    };

    let process = state.process_identities().resolve(pid, at);
    if let Some(process) = process {
        let mut index = state.modules();
        if record.event_id() == KERNEL_PROCESS_EVENT_IMAGE_UNLOAD {
            index.unload(process, at, base);
        } else {
            index.load(
                process,
                at,
                base,
                try_get_uint_as_u64(parser, "ImageSize"),
                load_path.map(str::to_owned),
            );
        }
    }
    true
}

/// The actor PID the event header names, when it names one.
///
/// Header PID 0 and `u32::MAX` are the ETW "no process" markers, so they are
/// never serialized as an actor. A payload-supplied PID always wins over this
/// fallback, and emitter-versus-actor distinctions stay with the decoders that
/// read a dedicated client PID (Security 4698, WMI).
fn header_actor_pid(record: &impl EtwHeader) -> Option<u32> {
    match record.process_id() {
        0 | u32::MAX => None,
        pid => Some(pid),
    }
}

/// Payload `ProcessId` text, falling back to the validated header actor.
fn actor_process_id(payload: Option<String>, record: &impl EtwHeader) -> Option<String> {
    payload.or_else(|| header_actor_pid(record).map(|pid| pid.to_string()))
}

pub(super) fn has_matchable_fields(payload: &RawPayload) -> bool {
    match payload {
        RawPayload::Dns(fields) => {
            fields.query_name.is_some()
                || fields.query_results.is_some()
                || fields.record_type.is_some()
                || fields.query_status.is_some()
                || fields.process_id.is_some()
                || fields.image.is_some()
        }
        RawPayload::Scripting(fields) => {
            fields.script_block_text.is_some()
                || fields.script_block_id.is_some()
                || fields.message_number.is_some()
                || fields.message_total.is_some()
                || fields.path.is_some()
                || fields.process_id.is_some()
                || fields.image.is_some()
                || fields.user.is_some()
        }
        RawPayload::PowerShellModule(fields) => {
            fields.context_info.is_some()
                || fields.payload.is_some()
                || fields.process_id.is_some()
                || fields.image.is_some()
                || fields.user.is_some()
        }
        RawPayload::Wmi(fields) => {
            fields.operation.is_some()
                || fields.user.is_some()
                || fields.query.is_some()
                || fields.process_id.is_some()
                || fields.image.is_some()
                || fields.event_namespace.is_some()
                || fields.event_type.is_some()
                || fields.destination_hostname.is_some()
                || fields.consumer_class.is_some()
                || fields.consumer_name.is_some()
                || fields.consumer_text.is_some()
                || fields.filter_name.is_some()
                || fields.possible_cause.is_some()
                || fields.provider_name.is_some()
                || fields.provider_path.is_some()
                || fields.host_process.is_some()
                || fields.component.is_some()
                || fields.result_code.is_some()
        }
        RawPayload::Service(fields) => {
            fields.service_name.is_some()
                || fields.service_file_name.is_some()
                || fields.service_type.is_some()
                || fields.start_type.is_some()
                || fields.account_name.is_some()
                || fields.user.is_some()
                || fields.process_id.is_some()
                || fields.image.is_some()
        }
        RawPayload::Task(fields) => {
            fields.task_name.is_some()
                || fields.task_content.is_some()
                || fields.user_name.is_some()
                || fields.user.is_some()
                || fields.process_id.is_some()
                || fields.image.is_some()
        }
        _ => true,
    }
}

pub(super) fn decode_process(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    action: SensorAction,
) -> Option<DecodedEtwEvent> {
    let mappings = field_maps::process_creation_mappings();

    let pid = try_get_uint_as_u64(parser, mappings.get_etw_field("ProcessId")?)
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or_else(|| record.process_id());

    let creation_time_opt = try_get_uint_as_u64(parser, "CreateTime")
        .or_else(|| try_get_uint_as_u64(parser, "ProcessStartTime"));

    let creation_time_with_fallback =
        creation_time_opt.or_else(|| try_get_uint_as_u64(parser, "TimeStamp"));

    let image = try_get_string_any(
        parser,
        &[
            mappings.get_etw_field("Image")?,
            "ImageFileName",
            "ProcessName",
        ],
    );
    let parent_image = try_get_string_any(
        parser,
        &[mappings.get_etw_field("ParentImage")?, "ParentProcessName"],
    );

    let fields = raw_windows_process(
        pid,
        try_get_uint_as_u64(parser, mappings.get_etw_field("ParentProcessId")?)
            .and_then(|value| u32::try_from(value).ok()),
        creation_time_with_fallback,
        image.clone(),
        parent_image,
        try_get_string(parser, mappings.get_etw_field("ParentCommandLine")?),
        // `MandatoryLabel` is a SID; Sigma matches on Sysmon's level name.
        try_get_string(parser, mappings.get_etw_field("IntegrityLevel")?)
            .and_then(|sid| integrity_level_from_sid(&sid)),
    );

    let process_start_key = match action {
        SensorAction::Start => {
            creation_time_opt.map(|start_time| ProcessStartKey { pid, start_time })
        }
        SensorAction::Stop => {
            creation_time_opt.map(|start_time| ProcessStartKey { pid, start_time })
        }
        _ => None,
    };

    Some(DecodedEtwEvent {
        pid: Some(pid),
        process_start_key,
        payload: RawPayload::Process(fields),
    })
}

/// Assemble only the facts carried by Kernel-Process itself.
///
/// In particular, this boundary does not accept a command line: the provider
/// does not carry one, and the lifetime-checked process query belongs to
/// `HostState` after the sensor channel.
fn raw_windows_process(
    process_id: u32,
    parent_process_id: Option<u32>,
    process_start_time: Option<u64>,
    image: Option<String>,
    parent_image: Option<String>,
    parent_command_line: Option<String>,
    integrity_level: Option<String>,
) -> RawProcessEvent {
    RawProcessEvent {
        process_id,
        parent_process_id,
        process_start_time,
        image,
        command_line: None,
        parent_image,
        parent_command_line,
        current_directory: None,
        integrity_level,
        logon_id: None,
        user: None,
        original_file_name: None,
        product: None,
        description: None,
        company: None,
        file_version: None,
        target_image: None,
        platform: Box::new(RawProcessPlatform::Windows(RawWindowsProcess::default())),
    }
}

/// Decode a Microsoft-Windows-Kernel-File record, resolving its path.
///
/// Kernel-File is handled apart from the other providers because it is the
/// only one whose events cannot be understood in isolation: the write events
/// name their target by kernel pointer and rely on an index the consumer
/// builds from earlier naming events.
pub(super) fn decode_kernel_file_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    state: &EtwState,
) -> Option<RawEvent> {
    // Checked before the schema lookup: the FILEIO keyword needed for Close
    // and SetInformation also delivers every read and query on the machine,
    // and decoding those would be pure overhead.
    let Some(route) = kernel_file_route(record.event_id()) else {
        state.counters().etw_decode.record_filtered();
        return None;
    };

    let schema = match schema_locator.event_schema(record) {
        Ok(schema) => schema,
        Err(err) => {
            record_failure(record, state, EtwDecodeFailure::Schema);
            trace!(
                "Failed to get Kernel-File schema for event {}: {:?}",
                record.event_id(),
                err
            );
            return None;
        }
    };
    let parser = Parser::create(record, &schema);
    let props = LiveProperties::new(&parser);
    let event = decode_kernel_file(&props, record, route, state);
    props.finish(record);
    event
}

/// The state-dependent half of [`decode_kernel_file_record`]: everything after
/// the routing check and the schema lookup.
pub(super) fn decode_kernel_file(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    route: KernelFileRoute,
    state: &EtwState,
) -> Option<RawEvent> {
    let file_object = try_get_uint_as_u64(parser, "FileObject");
    let file_key = try_get_uint_as_u64(parser, "FileKey");
    // DeletePath, RenamePath, and SetLinkPath carry `FilePath`; Create and the
    // name-cache events carry `FileName`.
    let named_path = try_get_string_any(parser, &["FilePath", "FileName"]);

    // Any event carrying a name feeds the index, including the ones that also
    // produce telemetry - a Create both reports a creation and teaches us the
    // path for the writes that follow on that handle.
    if let Some(path) = named_path.as_deref() {
        let mut paths = state.paths();
        paths.learn_at_for_pid(
            file_object,
            file_key,
            path,
            record.raw_timestamp(),
            Some(record.process_id()),
        );
        // Republished on the naming path only: evictions can only happen on an
        // insert, and this keeps the pathless hot path free of the extra load.
        state
            .counters()
            .file_attribution
            .set_index_capacity_evictions(paths.capacity_evictions());
    }

    let action = match route {
        KernelFileRoute::Index => {
            state.counters().etw_decode.record_indexed();
            return None;
        }
        KernelFileRoute::EvictObject => {
            if let Some(object) = file_object {
                state.paths().forget_object(object);
            }
            state.counters().etw_decode.record_indexed();
            return None;
        }
        KernelFileRoute::EvictKey => {
            if let Some(key) = file_key {
                state.paths().forget_key_at(key, record.raw_timestamp());
            }
            state.counters().etw_decode.record_indexed();
            return None;
        }
        // Event ID 12 fires for every handle request, including plain opens;
        // the disposition says whether anything was actually created.
        KernelFileRoute::Emit(SensorAction::Create) => {
            // A disposition that reports an open rather than a creation is the
            // filter doing its job, not a decode failure.
            match refine_file_create_action(parser, SensorAction::Create) {
                Some(action) => action,
                None => {
                    state.counters().etw_decode.record_filtered();
                    return None;
                }
            }
        }
        KernelFileRoute::Emit(action) => action,
        // An information class this build does not report on is filtered, not
        // an unsupported layout: the property was read, it just said "read" or
        // "rename target" rather than a state change worth an event.
        KernelFileRoute::SetInformation => match set_information_action(parser) {
            Some(action) => action,
            None => {
                state.counters().etw_decode.record_filtered();
                return None;
            }
        },
    };

    // A file event with no path cannot match a rule - essentially every file
    // rule keys on TargetFilename - so an unresolvable event is dropped rather
    // than sent on to occupy space in a bounded channel.
    let path_derived = named_path.is_none();
    let raw_path = match named_path {
        Some(path) => {
            state.counters().file_attribution.record_resolved(false);
            path
        }
        None => match state
            .paths()
            .resolve_at(file_object, file_key, record.raw_timestamp())
        {
            Some(path) => {
                state.counters().file_attribution.record_resolved(true);
                path.to_string()
            }
            None => {
                // Counted rather than silently discarded: this is the sensor's
                // blind spot, and its size is the only way to know whether an
                // endpoint is quiet or unobserved. The persistent count lives
                // in `telemetry.json` and also spaces the log.
                state.counters().etw_decode.record_unattributed();
                let unresolved = state.counters().file_attribution.record_unresolved();
                if unresolved == 1 || unresolved.is_multiple_of(1000) {
                    debug!(
                        unresolved_file_events = unresolved,
                        "Dropping file event whose path could not be resolved"
                    );
                }
                return None;
            }
        },
    };

    let Some(fields) = file_event_fields(parser, record, &raw_path) else {
        record_failure(record, state, EtwDecodeFailure::UnsupportedLayout);
        return None;
    };

    let pid = parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id()));
    let normalization = mapper::normalization_for_record(EventCategory::File, action, record);

    Some(RawEvent {
        process_name: None,
        provenance: {
            let mut provenance = crate::models::Provenance::default();
            if path_derived {
                provenance.mark_derived("TargetFilename");
            }
            provenance
        },
        platform: Platform::Windows,
        provider: "etw",
        action,
        normalization,
        pid,
        timestamp: filetime_to_system_time(record.raw_timestamp()),
        source_seq: None,
        process_start_key: None,
        parent_process_start_key: None,
        payload: RawPayload::File(fields),
    })
}

/// Build the file payload for an event whose path is already resolved.
///
/// Extracted so a missing field mapping is one `None` the caller can attribute
/// as an unsupported layout, rather than a `?` that returns from the middle of
/// the decode with no record of why.
fn file_event_fields(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    raw_path: &str,
) -> Option<FileEventFields> {
    let mappings = field_maps::file_event_mappings();
    Some(FileEventFields {
        link_type: None,
        link_target: None,
        source_filename: None,
        target_filename: Some(convert_nt_to_dos(raw_path)),
        process_id: actor_process_id(
            try_get_uint(parser, mappings.get_etw_field("ProcessId")?),
            record,
        ),
        image: try_get_string(parser, mappings.get_etw_field("Image")?)
            .map(|path| convert_nt_to_dos(&path)),
        // Kernel-File reports which information class was set, never the
        // values, so unlike Sysmon Event ID 2 these stay empty on Windows.
        creation_utc_time: try_get_string(parser, mappings.get_etw_field("CreationUtcTime")?),
        previous_creation_utc_time: try_get_string(
            parser,
            mappings.get_etw_field("PreviousCreationUtcTime")?,
        ),
        user: try_get_string(parser, mappings.get_etw_field("User")?),
        file_identity: None,
        // ETW delivers whole paths or none at all; there is no capture buffer
        // to overflow on Windows.
        path_truncated: None,
    })
}

/// Decode a Microsoft-Windows-Kernel-Registry record, maintaining the key-path
/// index the pathless write events depend on.
///
/// Mirrors [`decode_kernel_file_record`]. `SetValueKey`, `DeleteValueKey` and
/// `DeleteKey` deliver an empty `KeyName` and identify their target only by
/// `KeyObject`, so the naming events (`CreateKey`, `OpenKey`) have to be joined
/// to them. Before #279 none of this existed: the action came from an opcode
/// that is always 0, and every registry event reached the detectors as an
/// unclassified `registry_event` with `event.code = 0`.
pub(super) fn decode_kernel_registry_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    state: &EtwState,
) -> DecodedEtwEvents {
    // Checked before the schema lookup so unrouted events cost only an
    // integer match.
    let Some(route) = kernel_registry_route(record.event_id()) else {
        state.counters().etw_decode.record_filtered();
        return DecodedEtwEvents::default();
    };

    let schema = match schema_locator.event_schema(record) {
        Ok(schema) => schema,
        Err(err) => {
            record_failure(record, state, EtwDecodeFailure::Schema);
            trace!(
                "Failed to get Kernel-Registry schema for event {}: {:?}",
                record.event_id(),
                err
            );
            return DecodedEtwEvents::default();
        }
    };
    let parser = Parser::create(record, &schema);
    let props = LiveProperties::new(&parser);
    let decoded = decode_kernel_registry(&props, record, route, state);
    props.finish(record);
    decoded
}

/// The state-dependent half of [`decode_kernel_registry_record`]: everything
/// after the routing check and the schema lookup.
pub(super) fn decode_kernel_registry(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    route: KernelRegistryRoute,
    state: &EtwState,
) -> DecodedEtwEvents {
    let key_object = try_get_uint_as_u64(parser, "KeyObject");
    let event_at = record.raw_timestamp();

    match route {
        KernelRegistryRoute::Name { creates } => {
            let base_object = try_get_uint_as_u64(parser, "BaseObject");
            let base_name = try_get_string(parser, "BaseName").unwrap_or_default();
            let relative_name = try_get_string(parser, "RelativeName").unwrap_or_default();

            // Indexing happens for both CreateKey and OpenKey, including the
            // creates that also emit: a key that is created is then written
            // through, and those writes carry only its `KeyObject`.
            let path = state.registry_paths().learn_at_for_pid(
                base_object,
                key_object,
                &base_name,
                &relative_name,
                event_at,
                Some(record.process_id()),
            );

            // A failed open names nothing. 39% of `OpenKey` events on a
            // measured idle desktop are failures carrying `KeyObject = 0`.
            match key_object {
                Some(object) if object != 0 && path.is_some() => {
                    state.counters().registry.record_naming(creates)
                }
                _ => state.counters().registry.record_naming_failed(),
            }

            let (replayed, dropped) = match (key_object, path.as_deref()) {
                (Some(object), Some(path)) if object != 0 => state
                    .pending_registry_events()
                    .resolve(object, path, event_at),
                _ => (Vec::new(), 0),
            };
            record_unresolved_registry_events(state, dropped, record.process_id());
            for _ in &replayed {
                state
                    .counters()
                    .registry
                    .record_resolved(PathSource::Session);
            }

            // `NtCreateKey` opens existing keys just as readily as it makes new
            // ones - the same trap as `IRP_MJ_CREATE` on the file side. Without
            // the disposition check every key open would surface as a
            // `registry_add`.
            let primary = if creates && refine_registry_create_action(parser).is_some() {
                path.and_then(|path| {
                    pending_registry_event(parser, record, SensorAction::Create, None).map(
                        |event| {
                            let mut event = event.into_sensor_event(&path);
                            if !base_name.is_empty() || relative_name.starts_with('\\') {
                                event.provenance = Default::default();
                            }
                            event
                        },
                    )
                })
            } else {
                None
            };

            // A naming event that emitted nothing did its real job: it taught
            // the index a path, and possibly replayed writes waiting on it.
            if primary.is_none() && replayed.is_empty() {
                state.counters().etw_decode.record_indexed();
            }

            DecodedEtwEvents { primary, replayed }
        }
        KernelRegistryRoute::Evict => {
            if let Some(object) = key_object {
                state.registry_paths().forget_at(object, event_at);
            }
            state.counters().etw_decode.record_indexed();
            DecodedEtwEvents::default()
        }
        KernelRegistryRoute::Emit(action) => {
            let value_name = try_get_string(parser, "ValueName");
            // `KeyName` is declared on these events but measured empty on
            // Windows 11, so the index is the real source of the path.
            let mut source = PathSource::Session;
            let mut path_derived = false;
            let path = try_get_string(parser, "KeyName")
                .filter(|name| !name.is_empty())
                .or_else(|| {
                    state
                        .registry_paths()
                        .resolve_at(key_object, event_at)
                        .map(|resolved| {
                            path_derived = true;
                            source = resolved.source;
                            resolved.path.to_string()
                        })
                });

            let Some(event) = pending_registry_event(parser, record, action, value_name) else {
                record_failure(record, state, EtwDecodeFailure::UnsupportedLayout);
                return DecodedEtwEvents::default();
            };

            match path.as_deref() {
                Some(path) => {
                    state.counters().registry.record_resolved(source);
                    let mut event = event.into_sensor_event(path);
                    if !path_derived {
                        event.provenance = Default::default();
                    }
                    DecodedEtwEvents::single(Some(event))
                }
                None => {
                    if let Some(object) = key_object.filter(|object| *object != 0) {
                        // Held for the naming event that has not arrived yet:
                        // deferred, not lost. Whatever the queue had to shed to
                        // make room is what the registry counters record.
                        let dropped = state.pending_registry_events().insert(object, event);
                        record_unresolved_registry_events(state, dropped, record.process_id());
                        state.counters().etw_decode.record_indexed();
                    } else {
                        // No key object at all, so nothing can ever name it.
                        record_unresolved_registry_events(state, 1, record.process_id());
                        state.counters().etw_decode.record_unattributed();
                    }
                    DecodedEtwEvents::default()
                }
            }
        }
    }
}

pub(super) fn pending_registry_event(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    action: SensorAction,
    value_name: Option<String>,
) -> Option<PendingRegistryEvent> {
    let mappings = field_maps::registry_event_mappings();
    let fields = RegistryEventFields {
        target_object: None,
        details: registry_details(parser),
        process_id: actor_process_id(
            try_get_uint(parser, mappings.get_etw_field("ProcessId")?),
            record,
        ),
        image: try_get_string(parser, mappings.get_etw_field("Image")?)
            .map(|path| convert_nt_to_dos(&path)),
        event_type: try_get_string(parser, "EventType"),
        user: try_get_string(parser, mappings.get_etw_field("User")?),
        new_name: try_get_string(parser, "NewName"),
    };

    let pid = parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id()));
    let normalization = mapper::normalization_for_record(EventCategory::Registry, action, record);

    Some(PendingRegistryEvent {
        action,
        value_name,
        fields,
        pid,
        normalization,
        timestamp: filetime_to_system_time(record.raw_timestamp()),
        event_at: record.raw_timestamp(),
    })
}

pub(super) fn record_unresolved_registry_events(state: &EtwState, count: usize, pid: u32) {
    for _ in 0..count {
        let unresolved = state.counters().registry.record_unresolved();
        if unresolved <= UNRESOLVED_REGISTRY_SAMPLE || unresolved.is_multiple_of(10_000) {
            debug!(
                unresolved_registry_events = unresolved,
                pid, "Dropping registry event whose key path could not be resolved"
            );
        }
    }
}

/// `Details` for a registry event: the value *data*, as Sysmon Event ID 13
/// defines it. If captured data is unavailable or cannot be rendered, the
/// field stays absent rather than carrying the semantically different value
/// name.
pub(super) fn registry_details(parser: &impl EtwProperties) -> Option<String> {
    let captured = parser
        .get_bytes(field_maps::registry_event_mappings().get_etw_field("Details")?)
        .unwrap_or_default();
    let value_type =
        try_get_uint_as_u64(parser, registry_value_data::VALUE_TYPE_PROPERTY).unwrap_or(0);

    registry_value_data::format_value_data(value_type as u32, &captured)
}

pub(super) enum NetworkDecodeOutcome {
    Event(Box<DecodedEtwEvent>),
    Filtered,
    UnsupportedLayout,
}

pub(super) fn decode_network(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
    state: &EtwState,
) -> NetworkDecodeOutcome {
    let Some(route) = classify_kernel_network_event(record.event_id()) else {
        return NetworkDecodeOutcome::UnsupportedLayout;
    };
    let mappings = field_maps::network_connection_mappings();
    let Some(pid_prop) = mappings.get_etw_field("ProcessId") else {
        return NetworkDecodeOutcome::UnsupportedLayout;
    };

    if route.protocol == NetworkProtocol::Udp {
        state.counters().udp_flows.record_received();

        let direction = match route.operation {
            NetworkOperation::Send => UdpDirection::Send,
            NetworkOperation::Receive => UdpDirection::Receive,
            _ => return NetworkDecodeOutcome::UnsupportedLayout,
        };

        let dst_ip = try_get_ip_addr(parser, "daddr", route.address_family)
            .or_else(|| try_get_ip_addr(parser, "DestinationAddress", route.address_family))
            .or_else(|| try_get_ip_addr(parser, "RemoteAddress", route.address_family))
            .or_else(|| try_get_ip_addr(parser, "dstaddr", route.address_family));
        let src_ip = try_get_ip_addr(parser, "saddr", route.address_family)
            .or_else(|| try_get_ip_addr(parser, "SourceAddress", route.address_family))
            .or_else(|| try_get_ip_addr(parser, "LocalAddress", route.address_family))
            .or_else(|| try_get_ip_addr(parser, "srcaddr", route.address_family));
        let dst_port = try_get_port_u16(parser, "dport")
            .or_else(|| try_get_port_u16(parser, "DestinationPort"))
            .or_else(|| try_get_port_u16(parser, "RemotePort"))
            .or_else(|| try_get_port_u16(parser, "dstport"));
        let src_port = try_get_port_u16(parser, "sport")
            .or_else(|| try_get_port_u16(parser, "SourcePort"))
            .or_else(|| try_get_port_u16(parser, "LocalPort"))
            .or_else(|| try_get_port_u16(parser, "srcport"));

        // Kernel-Network UDP records carry the owning socket's PID in the
        // payload `PID` property. On UDP receives, the ETW header PID is the
        // interrupted/DPC thread (PID 4) or loopback sender rather than the
        // receiver, so never fall back to `record.process_id()`.
        let pid = parser
            .get_u32(pid_prop)
            .filter(|&pid| pid != 0 && pid != u32::MAX);

        let key = match direction {
            UdpDirection::Send => UdpFlowKey {
                direction,
                pid,
                peer_ip: dst_ip,
                port: dst_port,
            },
            UdpDirection::Receive => UdpFlowKey {
                direction,
                pid,
                peer_ip: src_ip,
                port: dst_port,
            },
        };

        match state.udp_flows().admit(key, record.raw_timestamp()) {
            UdpFlowDecision::Deduplicated => {
                state.counters().udp_flows.record_deduplicated();
                return NetworkDecodeOutcome::Filtered;
            }
            UdpFlowDecision::RateLimited => {
                state.counters().udp_flows.record_rate_limited();
                return NetworkDecodeOutcome::Filtered;
            }
            UdpFlowDecision::Emit {
                tracked_flows,
                evicted,
            } => {
                state
                    .counters()
                    .udp_flows
                    .record_emitted(pid.is_none(), tracked_flows, evicted);
            }
        }

        let Some(image_prop) = mappings.get_etw_field("Image") else {
            return NetworkDecodeOutcome::UnsupportedLayout;
        };
        let Some(user_prop) = mappings.get_etw_field("User") else {
            return NetworkDecodeOutcome::UnsupportedLayout;
        };
        let Some(hostname_prop) = mappings.get_etw_field("DestinationHostname") else {
            return NetworkDecodeOutcome::UnsupportedLayout;
        };

        let fields = NetworkConnectionFields {
            destination_ip: dst_ip.map(|ip| ip.to_string()),
            source_ip: src_ip.map(|ip| ip.to_string()),
            destination_port: dst_port.map(|port| port.to_string()),
            source_port: src_port.map(|port| port.to_string()),
            process_id: pid.map(|pid| pid.to_string()),
            image: try_get_string(parser, image_prop).map(|path| convert_nt_to_dos(&path)),
            user: try_get_string(parser, user_prop),
            destination_hostname: try_get_string(parser, hostname_prop),
            protocol: Some(route.protocol.as_str().to_string()),
            // UDP datagrams do not establish a TCP-style connection; never
            // fabricate `Initiated`.
            initiated: route.initiated(),
            http: None,
        };

        return NetworkDecodeOutcome::Event(Box::new(DecodedEtwEvent {
            pid,
            process_start_key: None,
            payload: RawPayload::Network(fields),
        }));
    }

    let Some(image_prop) = mappings.get_etw_field("Image") else {
        return NetworkDecodeOutcome::UnsupportedLayout;
    };
    let Some(user_prop) = mappings.get_etw_field("User") else {
        return NetworkDecodeOutcome::UnsupportedLayout;
    };
    let Some(hostname_prop) = mappings.get_etw_field("DestinationHostname") else {
        return NetworkDecodeOutcome::UnsupportedLayout;
    };

    let fields = NetworkConnectionFields {
        destination_ip: try_get_ip(parser, "daddr", route.address_family)
            .or_else(|| try_get_ip(parser, "DestinationAddress", route.address_family))
            .or_else(|| try_get_ip(parser, "RemoteAddress", route.address_family))
            .or_else(|| try_get_ip(parser, "dstaddr", route.address_family)),
        source_ip: try_get_ip(parser, "saddr", route.address_family)
            .or_else(|| try_get_ip(parser, "SourceAddress", route.address_family))
            .or_else(|| try_get_ip(parser, "LocalAddress", route.address_family))
            .or_else(|| try_get_ip(parser, "srcaddr", route.address_family)),
        destination_port: try_get_port(parser, "dport")
            .or_else(|| try_get_port(parser, "DestinationPort"))
            .or_else(|| try_get_port(parser, "RemotePort"))
            .or_else(|| try_get_port(parser, "dstport")),
        source_port: try_get_port(parser, "sport")
            .or_else(|| try_get_port(parser, "SourcePort"))
            .or_else(|| try_get_port(parser, "LocalPort"))
            .or_else(|| try_get_port(parser, "srcport")),
        process_id: try_get_uint(parser, pid_prop)
            .or_else(|| Some(record.process_id().to_string())),
        image: try_get_string(parser, image_prop).map(|path| convert_nt_to_dos(&path)),
        user: try_get_string(parser, user_prop),
        destination_hostname: try_get_string(parser, hostname_prop),
        protocol: Some(route.protocol.as_str().to_string()),
        // Direction comes from the operation the event ID encodes, not from a
        // payload property: Kernel-Network has no equivalent of Sysmon's
        // `Initiated`. Only Connect and Accept set this to `Some`.
        initiated: route.initiated(),
        http: None,
    };

    NetworkDecodeOutcome::Event(Box::new(DecodedEtwEvent {
        pid: parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id())),
        process_start_key: None,
        payload: RawPayload::Network(fields),
    }))
}

pub(super) fn decode_dns(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
) -> Option<DecodedEtwEvent> {
    let mappings = field_maps::dns_query_mappings();
    let fields = DnsQueryFields {
        query_truncated: None,
        user: None,
        query_name: try_get_string(parser, mappings.get_etw_field("QueryName")?),
        query_results: try_get_string(parser, mappings.get_etw_field("QueryResults")?),
        record_type: None,
        query_status: try_get_uint(parser, mappings.get_etw_field("QueryStatus")?),
        process_id: actor_process_id(
            try_get_uint(parser, mappings.get_etw_field("ProcessId")?),
            record,
        ),
        image: try_get_string(parser, mappings.get_etw_field("Image")?)
            .map(|path| convert_nt_to_dos(&path)),
    };

    Some(DecodedEtwEvent {
        pid: parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id())),
        process_start_key: None,
        payload: RawPayload::Dns(fields),
    })
}

pub(super) fn decode_image_load(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
) -> Option<DecodedEtwEvent> {
    let mappings = field_maps::image_load_mappings();
    let image_loaded = try_get_string(parser, mappings.get_etw_field("ImageLoaded")?)
        .map(|path| convert_nt_to_dos(&path));

    let payload_pid = try_get_uint(parser, mappings.get_etw_field("ProcessId")?);
    let kernel_image = is_kernel_actor(payload_pid.as_deref(), record);
    let fields = ImageLoadFields {
        hashes: None,
        imphash: None,
        image_loaded,
        process_id: actor_process_id(payload_pid, record),
        image: try_get_string(parser, mappings.get_etw_field("Image")?)
            .map(|path| convert_nt_to_dos(&path)),
        original_file_name: None,
        product: None,
        description: None,
        company: None,
        file_version: None,
        signed: None,
        signature: None,
        signature_status: None,
        user: None,
        kernel_module: None,
    };

    Some(DecodedEtwEvent {
        pid: parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id())),
        process_start_key: None,
        payload: if kernel_image {
            RawPayload::DriverLoad(fields)
        } else {
            RawPayload::ImageLoad(fields)
        },
    })
}

/// Whether an image load belongs to the kernel rather than a user process.
///
/// Drivers load into the System process (PID 4) and early boot images report
/// the idle process (PID 0). A user-mode DLL always names the process it was
/// mapped into. The payload `ProcessID` wins over the header, which on a
/// manifest record names the emitting thread's process.
fn is_kernel_actor(payload_pid: Option<&str>, record: &impl EtwHeader) -> bool {
    let pid = payload_pid
        .and_then(|pid| pid.parse::<u32>().ok())
        .unwrap_or_else(|| record.process_id());
    matches!(pid, 0 | 4)
}

pub(super) fn decode_powershell(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
) -> Option<DecodedEtwEvent> {
    let mappings = field_maps::powershell_script_mappings();
    let fields = PowerShellScriptFields {
        script_block_text: try_get_string(parser, mappings.get_etw_field("ScriptBlockText")?),
        script_block_id: try_get_string(parser, mappings.get_etw_field("ScriptBlockId")?),
        message_number: try_get_uint(parser, mappings.get_etw_field("MessageNumber")?),
        message_total: try_get_uint(parser, mappings.get_etw_field("MessageTotal")?),
        path: try_get_string(parser, mappings.get_etw_field("Path")?)
            .map(|path| convert_nt_to_dos(&path)),
        process_id: actor_process_id(
            try_get_uint(parser, mappings.get_etw_field("ProcessId")?),
            record,
        ),
        image: try_get_string(parser, mappings.get_etw_field("Image")?)
            .map(|path| convert_nt_to_dos(&path)),
        user: try_get_string(parser, mappings.get_etw_field("User")?),
    };

    Some(DecodedEtwEvent {
        pid: parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id())),
        process_start_key: None,
        payload: RawPayload::Scripting(fields),
    })
}

pub(super) fn decode_powershell_module(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
) -> Option<DecodedEtwEvent> {
    let mappings = field_maps::powershell_module_mappings();
    let fields = PowerShellModuleFields {
        context_info: try_get_string(parser, mappings.get_etw_field("ContextInfo")?),
        payload: try_get_string(parser, mappings.get_etw_field("Payload")?),
        process_id: actor_process_id(
            try_get_uint(parser, mappings.get_etw_field("ProcessId")?),
            record,
        ),
        image: try_get_string(parser, mappings.get_etw_field("Image")?)
            .map(|path| convert_nt_to_dos(&path)),
        user: try_get_string(parser, mappings.get_etw_field("User")?),
    };

    Some(DecodedEtwEvent {
        pid: parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id())),
        process_start_key: None,
        payload: RawPayload::PowerShellModule(fields),
    })
}

pub(super) fn decode_wmi(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
) -> Option<DecodedEtwEvent> {
    let mappings = field_maps::wmi_event_mappings();
    let possible_cause = try_get_string(parser, "PossibleCause");
    let consumer = try_get_string(parser, "CONSUMER");
    let (consumer_class, consumer_name) = consumer
        .as_deref()
        .and_then(|value| value.split_once('='))
        .map(|(class, name)| {
            (
                Some(class.trim().to_string()),
                Some(name.trim().trim_matches('"').to_string()),
            )
        })
        .unwrap_or((None, None));
    let consumer_text = if record.event_id() == 5861 {
        possible_cause.as_deref().map(|text| {
            text.split_once("Perm. Consumer:")
                .map_or(text, |(_, consumer)| consumer)
                .trim()
                .to_string()
        })
    } else {
        None
    };
    let fields = WmiEventFields {
        operation: try_get_string(parser, mappings.get_etw_field("Operation")?),
        user: try_get_string(parser, mappings.get_etw_field("User")?),
        query: try_get_string(parser, mappings.get_etw_field("Query")?)
            .or_else(|| try_get_string(parser, "Commandline")),
        process_id: try_get_uint(parser, mappings.get_etw_field("ProcessId")?)
            .or_else(|| try_get_uint(parser, "ClientProcessId"))
            .or_else(|| try_get_uint(parser, "processid")),
        image: try_get_string(parser, mappings.get_etw_field("Image")?)
            .map(|path| convert_nt_to_dos(&path)),
        event_namespace: try_get_string(parser, mappings.get_etw_field("EventNamespace")?)
            .or_else(|| try_get_string(parser, "NamespaceName"))
            .or_else(|| try_get_string(parser, "Namespace")),
        event_type: try_get_string(parser, mappings.get_etw_field("EventType")?),
        destination_hostname: try_get_string(
            parser,
            mappings.get_etw_field("DestinationHostname")?,
        )
        .or_else(|| try_get_string(parser, "ClientMachine"))
        .or_else(|| try_get_string(parser, "MachineName")),
        consumer_class,
        consumer_name,
        destination: consumer_text.clone(),
        consumer_text,
        filter_name: try_get_string(parser, "ESS"),
        possible_cause,
        provider_name: try_get_string_any(parser, &["ProviderName", "providerName"]),
        provider_path: try_get_string(parser, "ProviderPath"),
        host_process: try_get_string(parser, "HostProcess"),
        component: try_get_string(parser, "Component"),
        result_code: try_get_uint_as_u64(parser, "ResultCode")
            .or_else(|| try_get_uint_as_u64(parser, "Code"))
            .map(|code| format!("0x{code:X}")),
    };

    Some(DecodedEtwEvent {
        pid: parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id())),
        process_start_key: None,
        payload: RawPayload::Wmi(fields),
    })
}

pub(super) fn decode_task(
    parser: &impl EtwProperties,
    record: &impl EtwHeader,
) -> Option<DecodedEtwEvent> {
    let mappings = field_maps::task_creation_mappings();
    let fields = TaskCreationFields {
        task_name: try_get_string(parser, mappings.get_etw_field("TaskName")?),
        task_content: None,
        user_name: try_get_string(parser, mappings.get_etw_field("UserName")?),
        user: None,
        process_id: None,
        image: None,
    };

    Some(DecodedEtwEvent {
        pid: parse_optional_u32(fields.process_id.as_deref()).or(Some(record.process_id())),
        process_start_key: None,
        payload: RawPayload::Task(fields),
    })
}

#[cfg(test)]
mod tests {
    use super::super::super::field_maps;
    use super::*;
    use crate::models::PowerShellModuleFields;
    use crate::models::PowerShellScriptFields;
    use crate::sensor::RawPayload;

    #[test]
    fn kernel_process_assembly_keeps_native_facts_and_does_not_enrich() {
        let fields = raw_windows_process(
            42,
            Some(7),
            Some(123_456),
            Some(r"C:\Windows\System32\cmd.exe".into()),
            None,
            None,
            Some("High".into()),
        );

        assert_eq!(fields.process_id, 42);
        assert_eq!(fields.parent_process_id, Some(7));
        assert_eq!(fields.process_start_time, Some(123_456));
        assert!(fields.command_line.is_none());
        assert!(matches!(*fields.platform, RawProcessPlatform::Windows(_)));
    }

    #[test]
    fn registry_details_maps_only_to_the_value_data_property() {
        // `Details` meant `ValueName` until #292, which made 180 SigmaHQ rules
        // match the name of the value instead of what was written into it.
        assert_eq!(
            field_maps::registry_event_mappings().get_etw_field("Details"),
            Some("CapturedData"),
            "Details must map only to the value data"
        );
    }

    #[test]
    fn fieldless_provider_payload_is_not_matchable() {
        let empty = RawPayload::Scripting(PowerShellScriptFields {
            script_block_text: None,
            script_block_id: None,
            message_number: None,
            message_total: None,
            path: None,
            process_id: None,
            image: None,
            user: None,
        });
        assert!(!has_matchable_fields(&empty));

        let populated = RawPayload::Scripting(PowerShellScriptFields {
            script_block_text: Some("Get-Process".to_string()),
            script_block_id: None,
            message_number: None,
            message_total: None,
            path: None,
            process_id: None,
            image: None,
            user: None,
        });
        assert!(has_matchable_fields(&populated));

        let empty_module = RawPayload::PowerShellModule(PowerShellModuleFields {
            context_info: None,
            payload: None,
            process_id: None,
            image: None,
            user: None,
        });
        assert!(!has_matchable_fields(&empty_module));

        let populated_module = RawPayload::PowerShellModule(PowerShellModuleFields {
            context_info: Some("Host Application = powershell.exe".to_string()),
            payload: None,
            process_id: None,
            image: None,
            user: None,
        });
        assert!(has_matchable_fields(&populated_module));
    }
}
