//! Machine-readable field availability for every view and sensor event shape.
//!
//! This is the source of truth for field-level compatibility. Keep limitations
//! here rather than in a decoder comment or a hand-maintained documentation
//! list: `doctor`, the generated compatibility baseline, and the generated
//! documentation all consume [`FIELD_AVAILABILITY`].

macro_rules! contract {
    ($platform:ident, $category:literal, $event:expr, $action:ident, $provider:expr, $source:expr, $fields:ident) => {
        crate::field_availability::EventFieldContract {
            view: crate::models::FieldViewName::SYSMON,
            platform: crate::vocab::Platform::$platform,
            category: $category,
            event_id: $event,
            event_ids: &[],
            action: Some(crate::vocab::SensorAction::$action),
            provider: $provider,
            source: $source,
            fields: $fields,
        }
    };
}

/// Shapes that only the replay of a capture file emits.
macro_rules! capture_contract {
    ($platform:ident, $category:literal, $event:expr, $action:ident, $fields:ident) => {
        contract!(
            $platform,
            $category,
            $event,
            $action,
            crate::field_availability::CAPTURE_FILE_PROVIDER,
            "capture file replay",
            $fields
        )
    };
}

/// A shape that presents `$ids` to Sigma in addition to its own `$event`.
macro_rules! contract_with_ids {
    ($platform:ident, $category:literal, $event:expr, $ids:expr, $action:ident, $provider:literal, $source:literal, $fields:ident) => {
        crate::field_availability::EventFieldContract {
            event_ids: $ids,
            ..contract!($platform, $category, $event, $action, $provider, $source, $fields)
        }
    };
}

mod linux;
mod macos;
mod network;
mod query;
#[cfg(test)]
mod tests;
mod windows;

use serde::Serialize;

use crate::models::{Fidelity, FieldViewName};
use crate::vocab::{Platform, SensorAction};

pub use self::query::{
    application_contract, availability_for_event, availability_for_view, category_from_name,
    category_name, compatibility_json, contract_for_event_id, count_populated_never_fields,
    coverage_markdown, missing_always_fields, missing_always_fields_for_view,
    populated_never_fields, populated_never_fields_for_view, unavailable_fields_markdown,
};
pub(crate) use self::query::{availability_in_contract, channel_for_event, event_contract};
pub use self::windows::WMI_TRACE_EVENT_IDS;

pub const SCHEMA_VERSION: u16 = 3;

/// The provider of events read from a `pcap` or `pcapng` file, which only
/// `rustinel replay` produces.
pub(crate) const CAPTURE_FILE_PROVIDER: &str = "pcap";

/// The field had its current availability at or before the oldest supported
/// Rustinel release. Keeping this explicit at every declaration prevents a new
/// capability from silently acquiring a version floor.
pub(super) const SINCE_BASELINE: Option<&str> = None;
pub(super) const SINCE_1_1_0: Option<&str> = Some("1.1.0");
pub(super) const SINCE_1_4_0: Option<&str> = Some("1.4.0");
pub(super) const SINCE_1_4_1: Option<&str> = Some("1.4.1");
pub(super) const SINCE_1_6_0: Option<&str> = Some("1.6.0");
pub(super) const SINCE_1_7_0: Option<&str> = Some("1.7.0");
/// Marks availability that has landed but is not in any release yet.
///
/// Use `Some(UNRELEASED)` for new work. During release preparation, stamp
/// each field with the release version. CI refuses tags whose contracts still
/// contain the marker.
pub const UNRELEASED: &str = "unreleased";
/// Linux DNS response decoding (#439).
pub(super) const SINCE_DNS_RESPONSES: Option<&str> = Some("1.8.0");
/// Additional Windows Security audit event families (#479).
pub(super) const SINCE_SECURITY_FAMILIES: Option<&str> = Some("1.8.0");
/// Windows `Hashes` and `Imphash` from artifact resolution (#319).
pub(super) const SINCE_ARTIFACT_HASHES: Option<&str> = Some("1.8.0");
/// Windows Authenticode `Signed`, `Signature` and `SignatureStatus` on image
/// loads from artifact resolution (#320).
pub(super) const SINCE_AUTHENTICODE: Option<&str> = Some("1.11.0");
/// Linux container context (#148).
pub(super) const SINCE_CONTAINER_CONTEXT: Option<&str> = Some("1.8.0");
/// Identity-checked Linux process path enrichment (#231).
pub(super) const SINCE_PROCESS_PATH_ENRICHMENT: Option<&str> = Some("1.8.0");
/// Windows process identity measured by classic-record correlation (#480).
pub(super) const SINCE_PROCESS_USER: Option<&str> = Some("1.8.0");
/// Native Windows Event Log or ETW manifest channel (#543).
pub(super) const SINCE_WINDOWS_CHANNEL: Option<&str> = Some("1.8.0");
/// Classic Windows PowerShell event 400 collection (#323).
pub(super) const SINCE_POWERSHELL_CLASSIC_START: Option<&str> = Some("1.9.0");
pub(super) const SINCE_REMOTE_THREAD: Option<&str> = Some("1.12.0");
pub(super) const SINCE_POWERSHELL_CORE: Option<&str> = Some("1.12.0");
pub(crate) const POWERSHELL_CORE_ETW_PROVIDER: &str = "etw_powershell_core";
/// Defender Operational event collection (#483).
pub(super) const SINCE_DEFENDER: Option<&str> = Some("1.9.0");
/// WMI-Activity Operational events (#481).
pub(super) const SINCE_WMI_OPERATIONAL: Option<&str> = Some("1.9.0");
/// Derived DNS name fields (#801).
pub(super) const SINCE_DNS_DERIVED: Option<&str> = Some("1.11.0");
/// Linux executed file and invoked path (#952).
pub(super) const SINCE_EXECUTED_FILE: Option<&str> = Some("1.13.0");
pub(super) const SINCE_PROCESS_ANCESTRY: Option<&str> = Some("1.12.0");
/// Application channel collection (#316).
pub(super) const SINCE_APPLICATION: Option<&str> = Some("1.9.0");
/// Security 4740 and the gated long-tail events 4672, 4799 and 5140 (#805).
pub(super) const SINCE_SECURITY_LONG_TAIL: Option<&str> = Some("1.11.0");
/// The domain-controller Security events and 5379 (#544).
pub(super) const SINCE_SECURITY_DOMAIN_CONTROLLER: Option<&str> = Some("1.11.0");
/// DNS messages cut at the capture limit keep the name they have (#804).
pub(super) const SINCE_DNS_TRUNCATION: Option<&str> = Some("1.10.0");
/// Linux auth and authpriv journal records (#644).
pub(super) const SINCE_AUTH_LOG: Option<&str> = Some("1.12.0");
pub(super) const SINCE_PROCESS_ACCESS: Option<&str> = Some("1.12.0");
/// Conversations read from a capture file.
pub(super) const SINCE_CAPTURE_FILE: Option<&str> = Some(UNRELEASED);
/// TLS and SSH handshakes read from live connections.
pub(super) const SINCE_NETWORK_INSPECTION: Option<&str> = Some(UNRELEASED);
/// Bounded Windows Kernel-Network UDP flow telemetry (#743).
pub(super) const SINCE_WINDOWS_UDP_FLOW: Option<&str> = Some(UNRELEASED);
pub(super) const SINCE_MACOS_UDP_FLOW: Option<&str> = Some(UNRELEASED);

/// Whether a field can be present for one precise sensor event shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "availability", content = "reason", rename_all = "snake_case")]
pub enum Availability {
    /// Every emitted event of this shape carries the field.
    Always,
    /// The field is populated only when the source or bounded enrichment can
    /// supply it. The reason describes that condition.
    Conditional(&'static str),
    /// No event of this shape can carry the field.
    Never(&'static str),
}

impl Availability {
    pub const fn status(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::Conditional(_) => "conditional",
            Self::Never(_) => "never",
        }
    }

    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::Always => None,
            Self::Conditional(reason) | Self::Never(reason) => Some(reason),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct FieldContract {
    pub field: &'static str,
    /// First released version where the field reached its current
    /// availability, or `None` when that predates the supported baseline.
    pub since: Option<&'static str>,
    /// Exact value for invariant fields such as a native Windows channel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<&'static str>,
    /// Every value a multi-valued field holds at once, such as the audit
    /// record types one exec stands for. A rule value matches when it equals
    /// any of them.
    #[serde(skip_serializing_if = "<[&str]>::is_empty")]
    pub values: &'static [&'static str],
    /// A fidelity limitation inherent to this field's source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fidelity: Option<Fidelity>,
    #[serde(flatten)]
    pub availability: Availability,
}

/// Availability for one `(view, platform, category, event id/action, provider)` key.
///
/// `provider` is the stable provider written to [`NormalizedEvent`]. `source`
/// names the native producer so ETW and Event Log contracts remain reviewable
/// without leaking provider-specific identifiers into the shared event model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct EventFieldContract {
    pub view: FieldViewName,
    pub platform: Platform,
    pub category: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_id: Option<u16>,
    /// Further `EventID` values this shape presents to Sigma, beyond `event_id`.
    ///
    /// A shape with no `event_id` and no further IDs leaves `EventID`
    /// unconstrained. A shape that spans several IDs (the WMI trace events) or
    /// presents an alias (Windows DNS also presents Sysmon 22) lists them here.
    #[serde(skip_serializing_if = "<[u16]>::is_empty")]
    pub event_ids: &'static [u16],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<SensorAction>,
    pub provider: &'static str,
    pub source: &'static str,
    pub fields: &'static [FieldContract],
}

impl EventFieldContract {
    /// Whether a sensor emits this shape, rather than only a capture replay.
    pub fn is_live(&self) -> bool {
        self.provider != CAPTURE_FILE_PROVIDER
    }

    /// Every `EventID` this shape presents to Sigma, or empty when unconstrained.
    pub fn presented_event_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.event_id
            .into_iter()
            .chain(self.event_ids.iter().copied())
    }

    /// Whether an event with `id` can be of this shape.
    pub fn presents_event_id(&self, id: u16) -> bool {
        (self.event_id.is_none() && self.event_ids.is_empty())
            || self.presented_event_ids().any(|candidate| candidate == id)
    }
}

pub(super) const fn always(field: &'static str, since: Option<&'static str>) -> FieldContract {
    FieldContract {
        field,
        since,
        value: None,
        values: &[],
        fidelity: None,
        availability: Availability::Always,
    }
}

pub(super) const fn always_value(
    field: &'static str,
    since: Option<&'static str>,
    value: &'static str,
) -> FieldContract {
    FieldContract {
        field,
        since,
        value: Some(value),
        values: &[],
        fidelity: None,
        availability: Availability::Always,
    }
}

pub(super) const fn always_values(
    field: &'static str,
    since: Option<&'static str>,
    values: &'static [&'static str],
) -> FieldContract {
    FieldContract {
        field,
        since,
        value: None,
        values,
        fidelity: None,
        availability: Availability::Always,
    }
}

pub(super) const fn conditional_values(
    field: &'static str,
    since: Option<&'static str>,
    values: &'static [&'static str],
    reason: &'static str,
) -> FieldContract {
    FieldContract {
        field,
        since,
        value: None,
        values,
        fidelity: None,
        availability: Availability::Conditional(reason),
    }
}

pub(super) const fn conditional(
    field: &'static str,
    since: Option<&'static str>,
    reason: &'static str,
) -> FieldContract {
    FieldContract {
        field,
        since,
        value: None,
        values: &[],
        fidelity: None,
        availability: Availability::Conditional(reason),
    }
}

pub(super) const fn never(
    field: &'static str,
    since: Option<&'static str>,
    reason: &'static str,
) -> FieldContract {
    FieldContract {
        field,
        since,
        value: None,
        values: &[],
        fidelity: None,
        availability: Availability::Never(reason),
    }
}

pub(super) const fn derived(
    field: &'static str,
    since: Option<&'static str>,
    reason: &'static str,
) -> FieldContract {
    FieldContract {
        fidelity: Some(Fidelity::Derived),
        ..conditional(field, since, reason)
    }
}

pub(super) const GRANDPARENT_IMAGE: FieldContract = derived(
    "GrandparentImage",
    SINCE_PROCESS_ANCESTRY,
    "two stable ancestor identities resolve in the process cache and the grandparent image is known",
);
pub(super) const GRANDPARENT_COMMAND_LINE: FieldContract = derived(
    "GrandparentCommandLine",
    SINCE_PROCESS_ANCESTRY,
    "two stable ancestor identities resolve in the process cache and the grandparent command line is known",
);
pub(super) const ANCESTOR_IMAGES: FieldContract = derived(
    "AncestorImages",
    SINCE_PROCESS_ANCESTRY,
    "the process cache can supply images from a chain of up to eight stable ancestor identities",
);

const TOTAL_CONTRACTS: usize =
    windows::CONTRACTS.len() + linux::CONTRACTS.len() + macos::CONTRACTS.len();

#[allow(clippy::large_const_arrays)]
const ALL_CONTRACTS: [EventFieldContract; TOTAL_CONTRACTS] = {
    let mut out = [windows::CONTRACTS[0]; TOTAL_CONTRACTS];
    let mut dst = 0;
    let mut i = 0;
    while i < windows::CONTRACTS.len() {
        out[dst] = windows::CONTRACTS[i];
        dst += 1;
        i += 1;
    }
    let mut i = 0;
    while i < linux::CONTRACTS.len() {
        out[dst] = linux::CONTRACTS[i];
        dst += 1;
        i += 1;
    }
    let mut i = 0;
    while i < macos::CONTRACTS.len() {
        out[dst] = macos::CONTRACTS[i];
        dst += 1;
        i += 1;
    }
    out
};

/// Complete event-field availability table.
pub const FIELD_AVAILABILITY: &[EventFieldContract] = &ALL_CONTRACTS;
