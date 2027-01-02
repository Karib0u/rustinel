//! Contract lookups, event validation, compatibility JSON, and generated docs.

use semver::Version;
use serde::Serialize;

use crate::models::{EventCategory, Fidelity, FieldViewName, NormalizedEvent};
use crate::vocab::{Platform, SensorAction};

use super::{Availability, EventFieldContract, FIELD_AVAILABILITY, SCHEMA_VERSION, UNRELEASED};

/// Canonical category name used by the compatibility table.
pub const fn category_name(category: EventCategory) -> &'static str {
    match category {
        EventCategory::Process => "process_creation",
        EventCategory::ProcessAccess => "process_access",
        EventCategory::Network => "network_connection",
        EventCategory::File => "file_event",
        EventCategory::Registry => "registry_event",
        EventCategory::Dns => "dns_query",
        EventCategory::ImageLoad => "image_load",
        EventCategory::DriverLoad => "driver_load",
        EventCategory::RemoteThread => "create_remote_thread",
        EventCategory::Scripting => "ps_script",
        EventCategory::PowerShellModule => "ps_module",
        EventCategory::PowerShellClassicStart => "ps_classic_start",
        EventCategory::Wmi => "wmi_event",
        EventCategory::Service => "service_creation",
        EventCategory::Task => "task_creation",
        EventCategory::Security => "security",
        EventCategory::Defender => "windefend",
        EventCategory::Application => "application",
        EventCategory::AuthLog => "auth_log",
        EventCategory::TlsHandshake => "tls_handshake",
        EventCategory::SshHandshake => "ssh_handshake",
    }
}

/// Inverse of [`category_name`]; `None` for shapes no sensor can emit.
pub fn category_from_name(name: &str) -> Option<EventCategory> {
    EventCategory::ALL
        .into_iter()
        .find(|category| category_name(*category) == name)
}

const fn same_platform(left: Platform, right: Platform) -> bool {
    matches!(
        (left, right),
        (Platform::Windows, Platform::Windows)
            | (Platform::Linux, Platform::Linux)
            | (Platform::MacOS, Platform::MacOS)
    )
}

/// The half-open range of one platform's rows in [`FIELD_AVAILABILITY`].
///
/// The table is grouped by platform, so a lookup scans only its own platform's
/// rows. Without this, every field a Sigma rule reads from a Linux or macOS
/// event walks past every Windows contract first, and adding Windows event
/// families slows down the other platforms' detection hot path.
const fn platform_range(platform: Platform) -> (usize, usize) {
    let mut start = 0;
    while start < FIELD_AVAILABILITY.len()
        && !same_platform(FIELD_AVAILABILITY[start].platform, platform)
    {
        start += 1;
    }
    let mut end = start;
    while end < FIELD_AVAILABILITY.len()
        && same_platform(FIELD_AVAILABILITY[end].platform, platform)
    {
        end += 1;
    }
    (start, end)
}

const WINDOWS_RANGE: (usize, usize) = platform_range(Platform::Windows);
const LINUX_RANGE: (usize, usize) = platform_range(Platform::Linux);
const MACOS_RANGE: (usize, usize) = platform_range(Platform::MacOS);

/// Each platform's rows must be one contiguous run, or [`platform_range`] would
/// silently hide the rows after a second run and their contracts would stop
/// being found.
const _: () = assert!(
    (WINDOWS_RANGE.1 - WINDOWS_RANGE.0)
        + (LINUX_RANGE.1 - LINUX_RANGE.0)
        + (MACOS_RANGE.1 - MACOS_RANGE.0)
        == FIELD_AVAILABILITY.len(),
    "FIELD_AVAILABILITY must be grouped by platform: keep each platform's contracts contiguous"
);

/// The contracts for one platform, as a subslice of [`FIELD_AVAILABILITY`].
fn platform_contracts(platform: Platform) -> &'static [EventFieldContract] {
    let (start, end) = match platform {
        Platform::Windows => WINDOWS_RANGE,
        Platform::Linux => LINUX_RANGE,
        Platform::MacOS => MACOS_RANGE,
    };
    &FIELD_AVAILABILITY[start..end]
}

/// Find an event contract when the native decoder has not yet assigned an
/// action. Event ID must make the key unique; this is used by the Security
/// channel decoder as its field allowlist.
pub fn contract_for_event_id(
    platform: Platform,
    category: &str,
    event_id: u16,
    provider: &str,
) -> Option<&'static EventFieldContract> {
    platform_contracts(platform).iter().find(|contract| {
        contract.view == FieldViewName::DEFAULT
            && contract.category == category
            && contract.event_id == Some(event_id)
            && contract.provider == provider
    })
}

/// Find an Application contract by both event ID and native provider.
pub fn application_contract(
    event_id: u16,
    native_provider: &str,
) -> Option<&'static EventFieldContract> {
    platform_contracts(Platform::Windows)
        .iter()
        .find(|contract| {
            contract.category == "application"
                && contract.event_id == Some(event_id)
                && application_source_matches(contract.source, native_provider)
        })
}

fn application_source_matches(source: &str, provider: &str) -> bool {
    if source == "MSSQL*" {
        provider.contains("MSSQL")
    } else {
        source == provider
    }
}

/// Availability of `field` within an already-resolved event contract.
///
/// Resolving the contract is a scan of the platform's table, so callers that
/// read many fields of one event resolve it once with [`event_contract`].
pub(crate) fn availability_in_contract(
    contract: Option<&'static EventFieldContract>,
    field: &str,
) -> Option<Availability> {
    contract.and_then(|contract| {
        let field = crate::models::field_view::contract_field_name(contract.view, field);
        contract
            .fields
            .iter()
            .find(|entry| entry.field == field || entry.field == "*")
            .map(|entry| entry.availability)
    })
}

pub(crate) fn event_contract(
    view: FieldViewName,
    event: &NormalizedEvent,
) -> Option<&'static EventFieldContract> {
    platform_contracts(event.platform).iter().find(|contract| {
        contract.view == view
            && contract.category == category_name(event.category)
            && contract.provider == event.provider
            && contract.presents_event_id(event.event_id)
            && (event.category != EventCategory::AuthLog
                || crate::models::auth_log::Program::from_code(event.opcode)
                    .is_some_and(|program| program.contract_source() == contract.source))
            && (event.category != EventCategory::Application
                || match &event.fields {
                    crate::models::EventFields::ApplicationEvent(fields) => fields
                        .get("Provider_Name")
                        .is_some_and(|provider| application_source_matches(contract.source, provider)),
                    _ => false,
                })
            // Event Log records identify their schema by event ID and do not
            // carry the synthetic action opcode used by native sensors.
            && (event.provider == "windows_event_log"
                || contract
                    .action
                    .is_none_or(|action| action_code_matches(action, event.opcode)))
    })
}

/// Native Windows channel recorded for this exact emitted event shape.
pub(crate) fn channel_for_event(
    view: FieldViewName,
    event: &NormalizedEvent,
) -> Option<&'static str> {
    event_contract(view, event).and_then(|contract| {
        contract
            .fields
            .iter()
            .find(|field| field.field == "Channel")
            .and_then(|field| field.value)
    })
}

const fn action_code_matches(action: SensorAction, opcode: u8) -> bool {
    match action {
        SensorAction::Start => opcode == 1,
        SensorAction::Stop => opcode == 2,
        SensorAction::Connect => opcode == 0 || opcode == 12,
        SensorAction::Accept => opcode == 15,
        SensorAction::Listen => opcode == crate::models::event_actions::NETWORK_LISTEN_CODE,
        SensorAction::UdpSend => opcode == crate::models::event_actions::NETWORK_UDP_SEND_CODE,
        SensorAction::UdpReceive => {
            opcode == crate::models::event_actions::NETWORK_UDP_RECEIVE_CODE
        }
        SensorAction::RawSocket => opcode == crate::models::event_actions::NETWORK_RAW_SOCKET_CODE,
        SensorAction::Create => opcode == 36 || opcode == 64,
        SensorAction::Modify => opcode == 65,
        SensorAction::Delete => opcode == 38 || opcode == 70,
        SensorAction::Rename => opcode == 71,
        SensorAction::Set => opcode == 2 || opcode == 39,
        SensorAction::Query
        | SensorAction::Load
        | SensorAction::Execute
        | SensorAction::Register => opcode == 0 || opcode == 10,
        SensorAction::Disconnect | SensorAction::Access | SensorAction::Fork => true,
    }
}

/// Look up a field exactly as one named view will expose the event.
pub fn availability_for_view(
    view: FieldViewName,
    event: &NormalizedEvent,
    field: &str,
) -> Option<Availability> {
    availability_in_contract(event_contract(view, event), field)
}

/// Look up a field in the default Sysmon compatibility view.
pub fn availability_for_event(event: &NormalizedEvent, field: &str) -> Option<Availability> {
    availability_for_view(FieldViewName::DEFAULT, event, field)
}

/// Always fields missing from an emitted normalized event.
pub fn missing_always_fields(event: &NormalizedEvent) -> Vec<&'static str> {
    missing_always_fields_for_view(FieldViewName::DEFAULT, event)
}

pub fn missing_always_fields_for_view(
    view: FieldViewName,
    event: &NormalizedEvent,
) -> Vec<&'static str> {
    event_contract(view, event)
        .into_iter()
        .flat_map(|contract| contract.fields)
        .filter(|entry| entry.availability == Availability::Always)
        .filter_map(|entry| (!field_is_populated(view, event, entry.field)).then_some(entry.field))
        .collect()
}

/// Populated fields which the matching event contract declares unavailable.
///
/// The detector accessor still filters these fields at read time. This check
/// makes the contradictory producer/contract state observable instead of
/// silently relying on that safety net forever.
pub fn populated_never_fields(event: &NormalizedEvent) -> Vec<&'static str> {
    populated_never_fields_for_view(FieldViewName::DEFAULT, event)
}

pub fn populated_never_fields_for_view(
    view: FieldViewName,
    event: &NormalizedEvent,
) -> Vec<&'static str> {
    event_contract(view, event)
        .into_iter()
        .flat_map(|contract| contract.fields)
        .filter(|entry| matches!(entry.availability, Availability::Never(_)))
        .filter_map(|entry| field_is_populated(view, event, entry.field).then_some(entry.field))
        .collect()
}

/// Count populated fields declared unavailable by the matching default-view
/// contract without allocating a field-name list.
pub fn count_populated_never_fields(event: &NormalizedEvent) -> usize {
    event_contract(FieldViewName::DEFAULT, event)
        .into_iter()
        .flat_map(|contract| contract.fields)
        .filter(|entry| {
            matches!(entry.availability, Availability::Never(_))
                && field_is_populated(FieldViewName::DEFAULT, event, entry.field)
        })
        .count()
}

fn field_is_populated(view: FieldViewName, event: &NormalizedEvent, field: &str) -> bool {
    event.field_view(view).get_unchecked(field).is_some()
}

/// Flattened compatibility artifact generated from [`FIELD_AVAILABILITY`].
#[derive(Serialize)]
struct Baseline<'a> {
    schema_version: u16,
    entries: Vec<BaselineEntry<'a>>,
}

#[derive(Serialize)]
struct BaselineEntry<'a> {
    view: FieldViewName,
    platform: Platform,
    category: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_id: Option<u16>,
    #[serde(skip_serializing_if = "<[u16]>::is_empty")]
    event_ids: &'a [u16],
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<SensorAction>,
    provider: &'a str,
    source: &'a str,
    field: &'a str,
    since: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<&'a str>,
    #[serde(skip_serializing_if = "<[&str]>::is_empty")]
    values: &'a [&'a str],
    #[serde(skip_serializing_if = "Option::is_none")]
    fidelity: Option<Fidelity>,
    #[serde(flatten)]
    availability: Availability,
}

pub fn compatibility_json() -> String {
    validate_since_versions();
    let entries = FIELD_AVAILABILITY
        .iter()
        .flat_map(|contract| {
            contract.fields.iter().map(|field| BaselineEntry {
                view: contract.view,
                platform: contract.platform,
                category: contract.category,
                event_id: contract.event_id,
                event_ids: contract.event_ids,
                action: contract.action,
                provider: contract.provider,
                source: contract.source,
                field: field.field,
                since: field.since,
                value: field.value,
                values: field.values,
                fidelity: field.fidelity,
                availability: field.availability,
            })
        })
        .collect();
    let mut json = serde_json::to_string_pretty(&Baseline {
        schema_version: SCHEMA_VERSION,
        entries,
    })
    .expect("static field availability serializes");
    json.push('\n');
    json
}

fn validate_since_versions() {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))
        .expect("the Rustinel package version must be valid semver");
    for field in FIELD_AVAILABILITY
        .iter()
        .flat_map(|contract| contract.fields)
    {
        if let Some(error) = field
            .since
            .and_then(|since| since_version_error(since, &current))
        {
            panic!("{} {error}", field.field);
        }
    }
}

/// Why `since` cannot be declared by a build of `current`, if it cannot.
///
/// A release candidate may already name the release it prepares, so the
/// comparison ignores the prerelease part of `current`.
pub(super) fn since_version_error(since: &str, current: &Version) -> Option<String> {
    if since == UNRELEASED {
        return None;
    }
    let version = match Version::parse(since) {
        Ok(version) => version,
        Err(error) => return Some(format!("has invalid since {since:?}: {error}")),
    };
    if !version.pre.is_empty() {
        return Some(format!("since {since:?} is not a released version"));
    }
    let release = Version::new(current.major, current.minor, current.patch);
    (version > release).then(|| format!("since {since:?} is newer than Rustinel {release}"))
}

fn key_label(contract: &EventFieldContract) -> String {
    let selector = match (contract.event_id, contract.action) {
        (Some(id), Some(action)) => format!("{id} / {action:?}"),
        (Some(id), None) => id.to_string(),
        (None, Some(action)) => format!("{action:?}"),
        (None, None) => "all".to_string(),
    };
    selector.to_ascii_lowercase()
}

/// Generated permanent-gap table embedded in `docs/field-availability.md`.
pub fn unavailable_fields_markdown() -> String {
    use std::collections::BTreeMap;
    type GapKey<'a> = (&'a str, &'a str, &'a str, &'a str, &'a str, &'a str);

    let mut output = String::from(
        "<!-- BEGIN GENERATED FIELD AVAILABILITY -->\n\
<!-- Generated from FIELD_AVAILABILITY in src/field_availability.rs. Edit that table and run `cargo run --bin generate-docs`. -->\n\n\
| View | Platform | Category | Event / action | Source | Unavailable field | Reason |\n\
| --- | --- | --- | --- | --- | --- | --- |\n",
    );
    let mut rows: BTreeMap<GapKey<'_>, Vec<String>> = BTreeMap::new();
    for contract in FIELD_AVAILABILITY {
        for field in contract.fields {
            let Availability::Never(reason) = field.availability else {
                continue;
            };
            rows.entry((
                contract.view.as_str(),
                contract.platform.as_str(),
                contract.category,
                contract.source,
                field.field,
                reason,
            ))
            .or_default()
            .push(key_label(contract));
        }
    }
    for ((view, platform, category, source, field, reason), mut selectors) in rows {
        selectors.sort();
        selectors.dedup();
        output.push_str(&format!(
            "| `{}` | {} | `{}` | `{}` | `{}` | `{}` | {} |\n",
            view,
            platform,
            category,
            selectors.join(", "),
            source,
            field,
            reason
        ));
    }
    output.push_str("<!-- END GENERATED FIELD AVAILABILITY -->\n");
    output
}

/// Generated availability summary embedded in `docs/coverage.md`.
pub fn coverage_markdown() -> String {
    let mut output = String::from(
        "<!-- BEGIN GENERATED FIELD AVAILABILITY -->\n\
<!-- Generated from FIELD_AVAILABILITY in src/field_availability.rs. -->\n\
These count fields, not rules: a rule that references a `Never` field inside an `or` branch can still fire.\n\n\
| View | Platform | Always | Conditional | Never |\n\
| --- | --- | ---: | ---: | ---: |\n",
    );
    for view in [FieldViewName::SYSMON, FieldViewName::AUDITD] {
        for platform in [Platform::Windows, Platform::Linux, Platform::MacOS] {
            let mut counts = [0usize; 3];
            for availability in FIELD_AVAILABILITY
                .iter()
                .filter(|contract| {
                    contract.view == view && contract.platform == platform && contract.is_live()
                })
                .flat_map(|contract| contract.fields.iter().map(|field| field.availability))
            {
                match availability {
                    Availability::Always => counts[0] += 1,
                    Availability::Conditional(_) => counts[1] += 1,
                    Availability::Never(_) => counts[2] += 1,
                }
            }
            if counts == [0; 3] {
                continue;
            }
            output.push_str(&format!(
                "| `{}` | {} | {} | {} | {} |\n",
                view.as_str(),
                platform.as_str(),
                counts[0],
                counts[1],
                counts[2]
            ));
        }
    }
    output.push_str(
        "\nThe complete machine-readable baseline is \
[`compatibility/field-availability.json`](https://github.com/Karib0u/rustinel/blob/main/compatibility/field-availability.json).\n\
<!-- END GENERATED FIELD AVAILABILITY -->\n",
    );
    output
}
