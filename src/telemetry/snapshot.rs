//! Persisted view of the pipeline telemetry counters.
//!
//! The running agent and `rustinel doctor` are separate processes, so the
//! counters have to cross a process boundary to be useful. The runtime writes
//! a snapshot next to the logs on a fixed interval and once more at shutdown;
//! doctor reads the last one written. That makes the drop totals answerable
//! after the fact, including for an agent that has since stopped.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use super::{ChannelId, PROCESS_START, TARGET_TELEMETRY};
use crate::alerts::AlertWriterMetrics;
use crate::utils::fs::restrict_file_permissions;
use crate::vocab::TARGET_CONSOLE;

fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// File name of the snapshot, written inside the configured log directory.
pub const SNAPSHOT_FILE_NAME: &str = "telemetry.json";

/// Where the snapshot for `logs_dir` lives.
pub fn snapshot_path(logs_dir: &Path) -> PathBuf {
    logs_dir.join(SNAPSHOT_FILE_NAME)
}

/// Counters for one bounded channel at a point in time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelSnapshot {
    pub channel: String,
    /// Configured channel capacity; 0 until the channel is first used.
    pub capacity: usize,
    /// Items the channel accepted.
    pub accepted: u64,
    /// Items shed because the channel was full — the detection gap.
    pub dropped: u64,
    /// Items dropped because the consumer had already stopped, which is
    /// shutdown rather than telemetry loss.
    pub dropped_channel_closed: u64,
    /// Deepest queue depth observed.
    pub high_water_mark: usize,
}

impl ChannelSnapshot {
    /// Whether the channel was ever used. Unused channels are common:
    /// memory scanning can select only fileless execs, and capture only runs
    /// under `rustinel capture`, so reporting suppresses idle channels.
    pub fn is_idle(&self) -> bool {
        self.accepted == 0 && self.dropped == 0 && self.dropped_channel_closed == 0
    }

    /// Share of offered items that were shed, as a percentage.
    pub fn drop_rate_pct(&self) -> f64 {
        let offered = self.accepted.saturating_add(self.dropped);
        if offered == 0 {
            return 0.0;
        }
        (self.dropped as f64 / offered as f64) * 100.0
    }

    /// One-line operator summary of this channel.
    pub fn describe(&self) -> String {
        if self.channel == "alert_writer" {
            return format!(
                "{}: {} dropped of {} offered ({:.2}%)",
                self.channel,
                self.dropped,
                self.accepted.saturating_add(self.dropped),
                self.drop_rate_pct(),
            );
        }
        format!(
            "{}: {} dropped of {} offered ({:.2}%), peak depth {}/{}",
            self.channel,
            self.dropped,
            self.accepted.saturating_add(self.dropped),
            self.drop_rate_pct(),
            self.high_water_mark,
            self.capacity
        )
    }
}

/// Registry key-path resolution at a point in time.
///
/// Windows only, and absent from the snapshot on other platforms and before
/// the registry sensor has started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrySnapshot {
    /// Whether the Windows sensor attempted its startup key rundown.
    #[serde(default)]
    pub rundown_attempted: bool,
    /// Registry write events the sensor decoded.
    pub events_received: u64,
    /// Those that reached the detectors with a key path.
    pub events_resolved: u64,
    /// Those dropped because their `KeyObject` matched no known path.
    pub events_unresolved: u64,
    /// Resolved only because the startup handle-table snapshot knew the key:
    /// writes through a handle older than the trace session, which were
    /// dropped outright before #341.
    pub resolved_from_snapshot: u64,
    /// Resolved only because the key's `CloseKey` was decoded before the write
    /// itself for a key that is opened, written and closed in one burst.
    pub resolved_after_close: u64,
    /// `CreateKey` events that contributed a name.
    pub naming_create: u64,
    /// `OpenKey` events that contributed a name.
    pub naming_open: u64,
    /// Naming events skipped because the open failed and named nothing.
    pub naming_failed: u64,
    /// Keys covered by the startup handle-table snapshot.
    pub snapshot_keys: usize,
}

/// Outcome of the bounded Windows startup file-name capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRundownSnapshot {
    pub buffers_lost: u64,
    pub seeded: usize,
    pub records: u64,
    pub decode_failed: u64,
    pub events_lost: u64,
    pub duration_ms: u64,
    pub path_bytes: usize,
    pub index_capacity: usize,
    pub rejected: bool,
    /// Capture attempts made; the figures above describe the last one.
    #[serde(default)]
    pub attempts: u32,
}

/// Windows ETW provider enablement checks.
///
/// The agent compares what each of its sessions has enabled against what it
/// asked for at startup, so a provider switched off under a live session (the
/// session keeps running and its heartbeats keep flowing) is not silent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtwProviderWatchSnapshot {
    /// Check passes completed.
    pub checks: u64,
    /// Provider checks that found a difference, counted on every pass for as
    /// long as the difference lasts.
    pub mismatches: u64,
    /// `agent::tamper::etw_provider_modified` alerts raised, once per change.
    pub alerts: u64,
    /// Checks that could not read the session or provider state.
    pub query_errors: u64,
}

/// Windows Kernel-File attribution, including startup before live events arrive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttributionSnapshot {
    /// File events that needed a target path.
    pub attempted: u64,
    /// Those the event named itself, without consulting the pointer index.
    pub resolved_from_event: u64,
    /// Those the `FileObject`/`FileKey` index resolved.
    pub resolved_from_index: u64,
    /// Those dropped because neither identifier resolved to a path.
    pub unresolved: u64,
    /// Index entries evicted because a handle was held past the per-index cap.
    /// Not itself a gap - the evicted handle may never be written to again -
    /// but it is the mechanism that produces one, so it is reported apart.
    pub index_capacity_evictions: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rundown: Option<FileRundownSnapshot>,
}

impl FileAttributionSnapshot {
    /// File events that reached the detectors with a path.
    pub fn resolved(&self) -> u64 {
        self.resolved_from_event
            .saturating_add(self.resolved_from_index)
    }

    /// Share of file events that reached the detectors with a path.
    pub fn resolution_rate_pct(&self) -> f64 {
        let seen = self.resolved().saturating_add(self.unresolved);
        if seen == 0 {
            return 100.0;
        }
        (self.resolved() as f64 / seen as f64) * 100.0
    }

    /// One-line operator summary.
    pub fn describe(&self) -> String {
        format!(
            "file paths: {} of {} events resolved ({:.2}%), {} from the handle index, {} index entries evicted at capacity",
            self.resolved(),
            self.resolved().saturating_add(self.unresolved),
            self.resolution_rate_pct(),
            self.resolved_from_index,
            self.index_capacity_evictions,
        )
    }
}

/// One decode failure key and how often it fired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtwDecodeFailureSnapshot {
    /// Provider name from the subscription table, never a rendered GUID.
    pub provider: String,
    pub event_id: u16,
    /// Event template version from the record header. A version this build has
    /// no template for is the usual cause of `unsupported_layout`.
    pub version: u8,
    /// `schema`, `unsupported_layout`, or `fieldless`.
    pub failure: String,
    pub count: u64,
}

/// Windows ETW decoder accounting at a point in time.
///
/// Windows only, and absent from the snapshot on other platforms and before
/// the ETW sensor has decoded a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EtwDecodeSnapshot {
    /// Records delivered to the ETW callback.
    pub records_received: u64,
    /// Records the router intentionally declined. Not loss.
    pub records_filtered: u64,
    /// Records that maintained a path index or were held for a naming event.
    pub records_indexed: u64,
    /// Records that produced at least one sensor event.
    pub records_decoded: u64,
    /// Records dropped for want of a resolvable path.
    pub records_unattributed: u64,
    /// Records whose provider schema could not be located.
    pub schema_errors: u64,
    /// Records missing a property their payload requires.
    pub unsupported_layouts: u64,
    /// Payloads built with no field a rule could select on.
    pub fieldless_payloads: u64,
    /// Sensor events offered to the queue. Exceeds `records_decoded` whenever
    /// a naming event replays writes that were waiting on it.
    pub events_emitted: u64,
    /// Failures by bounded provider/event/version key, worst first.
    #[serde(default)]
    pub failures: Vec<EtwDecodeFailureSnapshot>,
    /// Failures that arrived after the key table was full, so they are counted
    /// in the totals but attributed to no key.
    #[serde(default)]
    pub unkeyed_failures: u64,
}

impl EtwDecodeSnapshot {
    /// Records that failed to decode, across all three failure modes.
    pub fn failed(&self) -> u64 {
        self.schema_errors
            .saturating_add(self.unsupported_layouts)
            .saturating_add(self.fieldless_payloads)
    }

    /// Share of received records that failed to decode.
    pub fn failure_rate_pct(&self) -> f64 {
        if self.records_received == 0 {
            return 0.0;
        }
        (self.failed() as f64 / self.records_received as f64) * 100.0
    }

    /// Whether every received record is accounted for by exactly one outcome.
    ///
    /// The counters are incremented independently on a hot path, so a snapshot
    /// taken mid-record can be off by one; a persistent mismatch means an
    /// outcome the decoder does not classify, which is the state this whole
    /// section exists to make impossible.
    pub fn is_reconciled(&self) -> bool {
        self.classified() == self.records_received
    }

    /// Records attributed to an outcome.
    pub fn classified(&self) -> u64 {
        [
            self.records_filtered,
            self.records_indexed,
            self.records_decoded,
            self.records_unattributed,
            self.schema_errors,
            self.unsupported_layouts,
            self.fieldless_payloads,
        ]
        .into_iter()
        .fold(0u64, u64::saturating_add)
    }

    /// One-line operator summary.
    pub fn describe(&self) -> String {
        let worst = self
            .failures
            .first()
            .map(|failure| {
                format!(
                    ", worst {} event {} v{} {} x{}",
                    failure.provider,
                    failure.event_id,
                    failure.version,
                    failure.failure,
                    failure.count
                )
            })
            .unwrap_or_default();
        format!(
            "etw decode: {} records received, {} decoded into {} events, {} filtered, {} indexed, {} unattributed, {} failed ({:.4}%){}",
            self.records_received,
            self.records_decoded,
            self.events_emitted,
            self.records_filtered,
            self.records_indexed,
            self.records_unattributed,
            self.failed(),
            self.failure_rate_pct(),
            worst,
        )
    }
}

/// Sensor queue traffic for one normalized event category.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorEventCategorySnapshot {
    pub category: String,
    pub accepted: u64,
    pub dropped: u64,
}

/// Fidelity of the best-effort Windows process command-line back-fill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessCommandLineSnapshot {
    pub attempted: u64,
    pub captured: u64,
    pub missed: u64,
    /// Process starts that ended with a working directory.
    #[serde(default)]
    pub current_directory_captured: u64,
    /// Process starts that ended without a working directory.
    #[serde(default)]
    pub current_directory_missed: u64,
    /// Live back-fill queries timed, and their total and worst duration.
    #[serde(default)]
    pub backfill_queries: u64,
    #[serde(default)]
    pub backfill_micros: u64,
    #[serde(default)]
    pub backfill_max_micros: u64,
}

/// End-to-end counters for one Linux eBPF ring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxEbpfFamilySnapshot {
    pub ring: String,
    pub kernel_seen: u64,
    pub kernel_submitted: u64,
    pub kernel_ring_full: u64,
    pub kernel_oversized: u64,
    pub kernel_map_full: u64,
    #[serde(default)]
    pub kernel_deduplicated: u64,
    #[serde(default)]
    pub kernel_rate_limited: u64,
    #[serde(default)]
    pub kernel_read_errors: u64,
    pub userspace_received: u64,
    pub userspace_decoded: u64,
    pub short_reads: u64,
    /// Valid control records consumed by the Linux path index.
    #[serde(default)]
    pub userspace_internal: u64,
    pub canonical_emitted: u64,
    pub userspace_dropped: u64,
    pub unresolved_file_events: u64,
    /// Records committed by the kernel but not yet observed by userspace.
    #[serde(default)]
    pub in_flight: u64,
}

impl LinuxEbpfFamilySnapshot {
    /// Records committed by the kernel but not yet observed by userspace.
    pub fn queue_occupancy(&self) -> u64 {
        self.in_flight
    }

    pub fn kernel_is_reconciled(&self) -> bool {
        self.kernel_seen
            == self
                .kernel_submitted
                .saturating_add(self.kernel_ring_full)
                .saturating_add(self.kernel_oversized)
                .saturating_add(self.kernel_deduplicated)
                .saturating_add(self.kernel_rate_limited)
                .saturating_add(self.kernel_read_errors)
    }

    pub fn receive_is_reconciled(&self) -> bool {
        self.userspace_received == self.userspace_decoded.saturating_add(self.short_reads)
    }

    pub fn decode_is_reconciled(&self) -> bool {
        self.userspace_decoded
            == self
                .canonical_emitted
                .saturating_add(self.userspace_dropped)
                .saturating_add(self.userspace_internal)
    }

    pub fn is_idle(&self) -> bool {
        self.kernel_seen == 0
            && self.kernel_map_full == 0
            && self.userspace_received == 0
            && self.userspace_dropped == 0
    }

    pub fn describe(&self) -> String {
        format!(
            "{} ring: {} seen, {} submitted, {} in flight, {} ring full, {} map full, {} deduplicated, {} rate limited, {} read errors, {} received, {} decoded, {} emitted, {} internal, {} dropped",
            self.ring,
            self.kernel_seen,
            self.kernel_submitted,
            self.queue_occupancy(),
            self.kernel_ring_full,
            self.kernel_map_full,
            self.kernel_deduplicated,
            self.kernel_rate_limited,
            self.kernel_read_errors,
            self.userspace_received,
            self.userspace_decoded,
            self.canonical_emitted,
            self.userspace_internal,
            self.userspace_dropped,
        )
    }
}

/// Linux eBPF pipeline accounting, absent when that sensor did not run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxEbpfSnapshot {
    /// ABI version shared by the loader and the object that was loaded.
    #[serde(default)]
    pub abi_version: u32,
    /// Runtime hook availability grouped by telemetry family.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<LinuxEbpfFeatureSnapshot>,
    pub families: Vec<LinuxEbpfFamilySnapshot>,
    /// Observations from activity hooks, outside the normalized event pipeline.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub activity: Vec<LinuxActivitySnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxActivitySnapshot {
    pub kind: String,
    pub unattributed: u64,
    pub map_full: u64,
    pub processes: Vec<LinuxActivityProcessSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxActivityProcessSnapshot {
    pub pid: u32,
    pub process_start_time: u64,
    pub count: u64,
}

/// Runtime capability state for one Linux telemetry family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxEbpfFeatureSnapshot {
    pub feature: String,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attached_hooks: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable_hooks: Vec<String>,
}

impl LinuxEbpfSnapshot {
    pub fn active_families(&self) -> Vec<&LinuxEbpfFamilySnapshot> {
        self.families
            .iter()
            .filter(|family| !family.is_idle())
            .collect()
    }

    pub fn canonical_emitted(&self) -> u64 {
        self.families
            .iter()
            .map(|family| family.canonical_emitted)
            .fold(0u64, u64::saturating_add)
    }
}

impl ProcessCommandLineSnapshot {
    /// Share of process starts that ended with a working directory.
    pub fn current_directory_capture_rate_pct(&self) -> f64 {
        let total = self.current_directory_captured + self.current_directory_missed;
        if total == 0 {
            return 100.0;
        }
        (self.current_directory_captured as f64 / total as f64) * 100.0
    }

    pub fn capture_rate_pct(&self) -> f64 {
        if self.attempted == 0 {
            return 100.0;
        }
        (self.captured as f64 / self.attempted as f64) * 100.0
    }
}

impl RegistrySnapshot {
    /// Share of registry write events that reached the detectors with a path.
    ///
    /// This is the number the #341 follow-up hangs on: below 99.9% and the
    /// classic kernel provider's KCB rundown is worth a second trace session.
    pub fn resolution_rate_pct(&self) -> f64 {
        let seen = self.events_resolved.saturating_add(self.events_unresolved);
        if seen == 0 {
            return 100.0;
        }
        (self.events_resolved as f64 / seen as f64) * 100.0
    }

    /// One-line operator summary.
    pub fn describe(&self) -> String {
        format!(
            "registry: {} of {} events resolved ({:.2}%), {} rescued by the startup snapshot of {} keys, {} by the close grace",
            self.events_resolved,
            self.events_resolved.saturating_add(self.events_unresolved),
            self.resolution_rate_pct(),
            self.resolved_from_snapshot,
            self.snapshot_keys,
            self.resolved_after_close,
        )
    }
}

/// Every channel's counters, plus enough context to know how old they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_state: Option<crate::state::HostStateSnapshot>,
    /// Shared artifact stores and resolver outcomes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_resolver: Option<crate::artifact::ArtifactResolverSnapshot>,
    /// Agent version that produced the snapshot.
    pub version: String,
    /// PID of the agent that produced it, to spot a snapshot from a prior run.
    pub pid: u32,
    /// RFC 3339 timestamp of the snapshot.
    pub captured_at: String,
    /// How long that agent had been running.
    pub uptime_secs: u64,
    /// Populated canonical fields declared `Never` by field availability.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub field_contract_violations: u64,
    pub channels: Vec<ChannelSnapshot>,
    /// Populated canonical fields with fidelity limitations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub field_fidelity: Vec<super::FieldFidelitySnapshot>,
    /// Sensor ingress volume and loss split by event category.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sensor_events_by_category: Vec<SensorEventCategorySnapshot>,
    /// Linux eBPF kernel and userspace reconciliation counters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_ebpf: Option<LinuxEbpfSnapshot>,
    /// macOS kernel loss, separate from bounded-channel shedding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_collectors: Option<super::MacosCollectorSnapshot>,
    /// Per-channel Event Log health, separate from ETW and queue shedding.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub windows_event_log: Vec<super::EventLogSnapshot>,
    /// Linux auth journal reader health. Absent on other platforms, when the
    /// reader never started, and on snapshots written before #644.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_journal: Option<super::LinuxJournalSnapshot>,
    /// Live handshake reading. Absent when disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_inspection: Option<super::NetworkInspectionSnapshot>,
    /// OpenProcess event volume and attribution gaps. Absent when disabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_process_access: Option<ProcessAccessSnapshot>,
    /// Classic/manifest source correlation outcomes.
    #[serde(default)]
    pub windows_process_correlation: super::ProcessCorrelationSnapshot,
    /// Final command-line availability for accepted Windows process starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_process_command_line: Option<ProcessCommandLineSnapshot>,
    /// Registry key-path resolution. Absent on platforms without the ETW
    /// registry sensor, and on snapshots written before #341.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistrySnapshot>,
    /// Kernel-File path attribution. Absent on platforms without the ETW file
    /// sensor, and on snapshots written before #394.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_attribution: Option<FileAttributionSnapshot>,
    /// ETW decoder outcomes. Absent on platforms without the ETW sensor, and
    /// on snapshots written before #394.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etw_decode: Option<EtwDecodeSnapshot>,
    /// Kernel-Process thread-start accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_thread_starts: Option<ThreadStartSnapshot>,
    /// Bounded Kernel-Network UDP flow accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_udp_flows: Option<WindowsUdpFlowSnapshot>,
    /// Bounded macOS `/dev/bpf` UDP flow accounting.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macos_udp_flows: Option<super::MacosUdpFlowSnapshot>,
    /// ETW provider enablement checks. Absent on platforms without the ETW
    /// sensor, and before the first check has run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etw_provider_watch: Option<EtwProviderWatchSnapshot>,
    /// Alert webhook delivery, one entry per configured destination.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alert_webhooks: Vec<super::WebhookSnapshot>,
    /// Cumulative ETW kernel-buffer losses (`EventsLost` + `RealTimeBuffersLost`
    /// + `LogBuffersLost`) across all active Windows trace sessions.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub windows_etw_events_lost: u64,
    /// Cumulative count, total microseconds, and peak microseconds for key
    /// pipeline stages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stage_timings: Vec<StageTimingSnapshot>,
    /// Point-in-time resident memory and open descriptor/handle count of the
    /// agent process when the snapshot was taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_resources: Option<SelfResourceSnapshot>,
}

/// Cumulative latency counters for one hot pipeline stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageTimingSnapshot {
    pub stage: String,
    pub count: u64,
    pub total_us: u64,
    pub max_us: u64,
}

/// Point-in-time self-resource usage of the agent process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfResourceSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rss_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_fds: Option<u64>,
}

impl TelemetrySnapshot {
    /// Read the live counters, and the stores `probes` points at.
    pub fn capture(probes: &super::PipelineProbes) -> Self {
        let sensors = probes.sensor_telemetry();
        Self {
            host_state: probes.host_snapshot(),
            artifact_resolver: probes.artifact_snapshot(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            pid: std::process::id(),
            captured_at: Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true),
            uptime_secs: PROCESS_START.elapsed().as_secs(),
            field_contract_violations: sensors.field_contract_violations,
            channels: ChannelId::ALL
                .iter()
                .map(|channel| channel.counters().snapshot())
                .collect(),
            field_fidelity: sensors.field_fidelity,
            sensor_events_by_category: super::sensor_event_category_snapshots(),
            linux_ebpf: sensors.linux_ebpf,
            macos_collectors: sensors.macos_collectors,
            windows_event_log: sensors.windows_event_log,
            linux_journal: sensors.linux_journal,
            network_inspection: sensors.network_inspection,
            windows_process_access: sensors.windows_process_access,
            windows_process_correlation: sensors.process_correlation,
            windows_process_command_line: sensors.process_command_line,
            registry: sensors.registry,
            file_attribution: sensors.file_attribution,
            etw_decode: sensors.etw_decode,
            windows_thread_starts: sensors.windows_thread_starts,
            windows_udp_flows: sensors.windows_udp_flows,
            macos_udp_flows: sensors.macos_udp_flows,
            etw_provider_watch: sensors.etw_provider_watch,
            alert_webhooks: probes.webhook_snapshots(),
            windows_etw_events_lost: sensors.windows_etw_events_lost,
            stage_timings: super::stage_timing_snapshots(),
            self_resources: super::sample_self_resources(),
        }
    }

    pub(crate) fn capture_with_alert_writer(
        alert_writer: &AlertWriterMetrics,
        probes: &super::PipelineProbes,
    ) -> Self {
        let mut snapshot = Self::capture(probes);
        snapshot.channels.push(ChannelSnapshot {
            channel: "alert_writer".to_string(),
            capacity: tracing_appender::non_blocking::DEFAULT_BUFFERED_LINES_LIMIT,
            accepted: alert_writer.accepted(),
            dropped: alert_writer.dropped(),
            dropped_channel_closed: 0,
            high_water_mark: alert_writer.high_water_mark(),
        });
        snapshot
    }

    /// Total items shed across every bounded channel (including `alert_writer`).
    pub fn total_dropped(&self) -> u64 {
        self.channels
            .iter()
            .map(|channel| channel.dropped)
            .fold(0u64, u64::saturating_add)
    }

    /// Total events lost at the kernel or inside platform sensors before
    /// reaching a bounded pipeline channel.
    pub fn sensor_dropped(&self) -> u64 {
        let mut total = 0u64;

        let etw_lost = if self.windows_etw_events_lost > 0 {
            self.windows_etw_events_lost
        } else {
            self.windows_thread_starts
                .as_ref()
                .map_or(0, |t| t.process_session_events_lost)
        };
        total = total.saturating_add(etw_lost);
        if let Some(udp) = &self.windows_udp_flows {
            total = total.saturating_add(udp.rate_limited);
        }
        if let Some(udp) = &self.macos_udp_flows {
            total = total.saturating_add(udp.rate_limited);
        }

        if let Some(ebpf) = &self.linux_ebpf {
            for family in &ebpf.families {
                let family_loss = family
                    .kernel_ring_full
                    .saturating_add(family.kernel_oversized)
                    .saturating_add(family.kernel_map_full)
                    .saturating_add(family.kernel_rate_limited)
                    .saturating_add(family.kernel_read_errors)
                    .saturating_add(family.short_reads)
                    .saturating_add(family.userspace_dropped)
                    .saturating_add(family.unresolved_file_events);
                total = total.saturating_add(family_loss);
            }
            for activity in &ebpf.activity {
                total = total.saturating_add(activity.map_full);
            }
        }

        if let Some(macos) = &self.macos_collectors {
            if let Some(esf) = &macos.esf {
                total = total.saturating_add(esf.kernel_dropped);
            }
            if let Some(bpf) = &macos.bpf {
                total = total.saturating_add(bpf.kernel_dropped);
            }
        }

        if let Some(etw_decode) = &self.etw_decode {
            let decode_loss = etw_decode
                .schema_errors
                .saturating_add(etw_decode.unsupported_layouts)
                .saturating_add(etw_decode.fieldless_payloads)
                .saturating_add(etw_decode.records_unattributed);
            total = total.saturating_add(decode_loss);
        }

        for channel in &self.windows_event_log {
            let log_loss = channel
                .live_stale
                .saturating_add(channel.retention_wraps)
                .saturating_add(channel.decode_errors);
            total = total.saturating_add(log_loss);
        }

        if let Some(journal) = &self.linux_journal {
            let journal_loss = journal
                .retention_wraps
                .saturating_add(journal.decode_errors);
            total = total.saturating_add(journal_loss);
        }

        if let Some(inspection) = &self.network_inspection {
            total = total.saturating_add(inspection.lost());
        }

        total
    }

    /// Total alerts that failed external delivery (webhooks) after leaving the
    /// detection pipeline. File-writer drops are counted in [`Self::total_dropped`].
    pub fn delivery_dropped(&self) -> u64 {
        self.alert_webhooks
            .iter()
            .map(|webhook| {
                webhook
                    .failed
                    .saturating_add(webhook.dropped_queue_full)
                    .saturating_add(webhook.dropped_oversized)
                    .saturating_add(webhook.abandoned_at_shutdown)
            })
            .fold(0u64, u64::saturating_add)
    }

    /// Total losses across channels, kernel/sensors, and webhook delivery.
    pub fn overall_dropped(&self) -> u64 {
        self.total_dropped()
            .saturating_add(self.sensor_dropped())
            .saturating_add(self.delivery_dropped())
    }

    /// Total items accepted across every channel.
    pub fn total_accepted(&self) -> u64 {
        self.channels
            .iter()
            .map(|channel| channel.accepted)
            .fold(0u64, u64::saturating_add)
    }

    /// Channels that shed at least one item, worst first.
    pub fn dropping_channels(&self) -> Vec<&ChannelSnapshot> {
        let mut dropping: Vec<&ChannelSnapshot> = self
            .channels
            .iter()
            .filter(|channel| channel.dropped > 0)
            .collect();
        dropping.sort_by_key(|channel| std::cmp::Reverse(channel.dropped));
        dropping
    }

    /// Channels that saw traffic, in declaration order.
    pub fn active_channels(&self) -> Vec<&ChannelSnapshot> {
        self.channels
            .iter()
            .filter(|channel| !channel.is_idle())
            .collect()
    }

    /// Write the snapshot to `path`, replacing any previous one.
    ///
    /// Written to a sibling temporary file and renamed, so a reader never sees
    /// a half-written snapshot and a crash mid-write cannot leave a truncated
    /// file that parses as "no drops".
    pub fn write_to(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        let temporary = path.with_extension("json.tmp");
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        fs::write(&temporary, encoded)?;
        // Best-effort: the snapshot holds no endpoint detail, only counts.
        let _ = restrict_file_permissions(&temporary);
        fs::rename(&temporary, path)
    }

    /// Read a snapshot previously written by a running agent.
    ///
    /// Any failure collapses to `None`; use [`TelemetrySnapshot::load`] when
    /// the reason matters.
    pub fn read_from(path: &Path) -> Option<Self> {
        match Self::load(path) {
            SnapshotRead::Valid(snapshot) => Some(*snapshot),
            _ => None,
        }
    }

    /// Read the snapshot at `path`, keeping apart the ways that can fail.
    pub fn load(path: &Path) -> SnapshotRead {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return SnapshotRead::Missing,
            Err(err) => return SnapshotRead::Unreadable(err.to_string()),
        };
        match serde_json::from_slice(&bytes) {
            Ok(snapshot) => SnapshotRead::Valid(Box::new(snapshot)),
            Err(err) => SnapshotRead::Malformed(err.to_string()),
        }
    }
}

/// Kernel-Process thread start volume, callback time, and enrichment gaps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadStartSnapshot {
    pub records_received: u64,
    pub same_process_filtered: u64,
    pub decode_failures: u64,
    pub remote_events: u64,
    pub missing_source_image: u64,
    pub missing_target_image: u64,
    pub missing_start_address: u64,
    pub missing_start_module: u64,
    pub processing_total_ns: u64,
    pub processing_max_ns: u64,
    /// Kernel losses for the entire Kernel-Process session. ETW does not
    /// attribute these losses to an event ID.
    pub process_session_events_lost: u64,
}

/// Bounded Windows Kernel-Network UDP flow telemetry accounting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowsUdpFlowSnapshot {
    pub records_received: u64,
    pub events_emitted: u64,
    pub deduplicated: u64,
    pub rate_limited: u64,
    pub missing_pid: u64,
    pub state_evictions: u64,
    pub tracked_flows: usize,
    pub max_tracked_flows: usize,
}

/// The platform-owned sections of a snapshot, filled by the host's extension.
///
/// Each field stays `None` until the sensor that owns it has something to
/// report, which keeps the persisted schema identical on every platform.
#[derive(Debug, Default)]
pub struct SensorTelemetry {
    pub linux_ebpf: Option<LinuxEbpfSnapshot>,
    pub registry: Option<RegistrySnapshot>,
    pub file_attribution: Option<FileAttributionSnapshot>,
    pub etw_decode: Option<EtwDecodeSnapshot>,
    pub windows_thread_starts: Option<ThreadStartSnapshot>,
    pub windows_udp_flows: Option<WindowsUdpFlowSnapshot>,
    pub macos_udp_flows: Option<super::MacosUdpFlowSnapshot>,
    pub etw_provider_watch: Option<EtwProviderWatchSnapshot>,
    pub windows_process_access: Option<ProcessAccessSnapshot>,
    pub process_correlation: super::ProcessCorrelationSnapshot,
    pub process_command_line: Option<ProcessCommandLineSnapshot>,
    pub field_fidelity: Vec<super::FieldFidelitySnapshot>,
    pub field_contract_violations: u64,
    pub macos_collectors: Option<super::MacosCollectorSnapshot>,
    pub windows_event_log: Vec<super::EventLogSnapshot>,
    pub linux_journal: Option<super::LinuxJournalSnapshot>,
    pub network_inspection: Option<super::NetworkInspectionSnapshot>,
    pub windows_etw_events_lost: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessAccessSnapshot {
    pub received: u64,
    pub decoded: u64,
    pub source_image_misses: u64,
    pub target_image_misses: u64,
    pub invalid_targets: u64,
}

/// Outcome of reading the snapshot file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotRead {
    /// No file: the agent has not written one, or this is not its log directory.
    Missing,
    /// The file exists but could not be read, for example for lack of permission.
    Unreadable(String),
    /// The file was read but is not a valid snapshot.
    Malformed(String),
    Valid(Box<TelemetrySnapshot>),
}

/// Periodically publish the pipeline counters for `rustinel doctor`.
///
/// Publishing only writes the snapshot: drops already warn as they happen, so
/// logging the same numbers every interval would add noise to the log this is
/// meant to save an operator from reading.
///
/// The returned task runs until it is aborted; the runtime writes one final
/// snapshot on shutdown so the last interval's drops are not lost with it.
pub(crate) fn spawn_reporter(
    path: PathBuf,
    interval: Duration,
    alert_writer: AlertWriterMetrics,
    probes: super::PipelineProbes,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        // Never busy-loop, however the interval was configured.
        let interval = interval.max(Duration::from_secs(1));
        info!(
            target: TARGET_TELEMETRY,
            path = %path.display(),
            interval_secs = interval.as_secs(),
            "Publishing pipeline channel counters"
        );

        loop {
            tokio::time::sleep(interval).await;
            persist(
                &TelemetrySnapshot::capture_with_alert_writer(&alert_writer, &probes),
                &path,
            );
        }
    })
}

/// Log and publish the counters one last time, at shutdown.
///
/// The summary goes to the log here — and only here — so the totals survive
/// even if the snapshot cannot be written.
pub(crate) fn write_final_snapshot(
    path: &Path,
    alert_writer: &AlertWriterMetrics,
    probes: &super::PipelineProbes,
) {
    let snapshot = TelemetrySnapshot::capture_with_alert_writer(alert_writer, probes);
    let active_channels = snapshot.active_channels();

    if !active_channels.is_empty() {
        let dropped = snapshot.total_dropped();
        if dropped == 0 {
            info!(target: TARGET_CONSOLE, "Pipeline drained cleanly; no work dropped");
        } else {
            warn!(
                target: TARGET_CONSOLE,
                affected_channels = snapshot.dropping_channels().len(),
                dropped,
                path = %path.display(),
                "Pipeline dropped work; inspect telemetry snapshot"
            );
        }
    }

    for channel in active_channels {
        info!(
            target: TARGET_TELEMETRY,
            channel = %channel.channel,
            capacity = channel.capacity,
            accepted = channel.accepted,
            dropped = channel.dropped,
            high_water_mark = channel.high_water_mark,
            "Pipeline channel statistics"
        );
    }

    persist(&snapshot, path);
}

fn persist(snapshot: &TelemetrySnapshot, path: &Path) {
    match snapshot.write_to(path) {
        Ok(()) => debug!(
            target: TARGET_TELEMETRY,
            path = %path.display(),
            "Wrote pipeline telemetry snapshot"
        ),
        Err(err) => warn!(
            target: TARGET_TELEMETRY,
            path = %path.display(),
            error = %err,
            "Failed to write pipeline telemetry snapshot; drop counters remain visible in logs only"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn channel(name: &str, accepted: u64, dropped: u64) -> ChannelSnapshot {
        ChannelSnapshot {
            channel: name.to_string(),
            capacity: 100,
            accepted,
            dropped,
            dropped_channel_closed: 0,
            high_water_mark: 100,
        }
    }

    fn snapshot(channels: Vec<ChannelSnapshot>) -> TelemetrySnapshot {
        TelemetrySnapshot {
            host_state: None,
            artifact_resolver: None,
            version: "1.3.0".to_string(),
            pid: 42,
            captured_at: "2026-08-24T00:00:00Z".to_string(),
            uptime_secs: 60,
            field_contract_violations: 0,
            field_fidelity: Vec::new(),
            channels,
            sensor_events_by_category: Vec::new(),
            linux_ebpf: None,
            macos_collectors: None,
            windows_event_log: Vec::new(),
            linux_journal: None,
            network_inspection: None,
            windows_process_access: None,
            windows_process_correlation: Default::default(),
            windows_process_command_line: None,
            registry: None,
            file_attribution: None,
            etw_decode: None,
            windows_thread_starts: None,
            windows_udp_flows: None,
            macos_udp_flows: None,
            etw_provider_watch: None,
            alert_webhooks: Vec::new(),
            windows_etw_events_lost: 0,
            stage_timings: Vec::new(),
            self_resources: None,
        }
    }

    #[test]
    fn capture_reports_every_channel() {
        let snapshot = TelemetrySnapshot::capture(&crate::telemetry::PipelineProbes::default());

        assert_eq!(snapshot.channels.len(), ChannelId::ALL.len());
        for (channel, expected) in snapshot.channels.iter().zip(ChannelId::ALL) {
            assert_eq!(channel.channel, expected.as_str());
        }
        assert!(snapshot
            .self_resources
            .as_ref()
            .and_then(|r| r.rss_bytes)
            .is_some_and(|rss| rss > 0));
    }

    #[test]
    fn overall_dropped_includes_channel_sensor_and_delivery_losses() {
        let mut snap = snapshot(vec![channel("sensor_events", 100, 3)]);
        snap.windows_etw_events_lost = 7;
        snap.alert_webhooks.push(crate::telemetry::WebhookSnapshot {
            name: "siem".to_string(),
            target: "https://siem.example".to_string(),
            capacity: 128,
            high_water_mark: 10,
            queued: 10,
            delivered: 5,
            failed: 2,
            retries: 4,
            dropped_queue_full: 1,
            dropped_oversized: 1,
            abandoned_at_shutdown: 1,
        });
        assert_eq!(snap.total_dropped(), 3);
        assert_eq!(snap.sensor_dropped(), 7);
        assert_eq!(snap.delivery_dropped(), 5);
        assert_eq!(snap.overall_dropped(), 15);
    }

    #[test]
    fn capture_includes_field_contract_violations() {
        let host = std::sync::Arc::new(crate::state::HostState::default());
        let probes = crate::telemetry::PipelineProbes::default();
        probes.attach_host(&host);
        host.field_contract_violations
            .fetch_add(2, std::sync::atomic::Ordering::Relaxed);

        assert_eq!(
            TelemetrySnapshot::capture(&probes).field_contract_violations,
            2
        );
    }

    #[test]
    fn dropping_channels_are_ranked_worst_first() {
        let snapshot = snapshot(vec![
            channel("artifact_resolution", 10, 5),
            channel("sensor_events", 1000, 900),
            channel("yara_memory_scan", 10, 0),
        ]);

        let dropping: Vec<&str> = snapshot
            .dropping_channels()
            .iter()
            .map(|channel| channel.channel.as_str())
            .collect();

        assert_eq!(dropping, vec!["sensor_events", "artifact_resolution"]);
        assert_eq!(snapshot.total_dropped(), 905);
        assert_eq!(snapshot.total_accepted(), 1020);
    }

    #[test]
    fn drop_rate_is_a_share_of_offered_items() {
        let channel = channel("sensor_events", 750, 250);

        assert!((channel.drop_rate_pct() - 25.0).abs() < f64::EPSILON);
        assert!(channel.describe().contains("250 dropped of 1000 offered"));
    }

    #[test]
    fn an_unused_channel_reports_no_drop_rate() {
        let idle = channel("capture_writer", 0, 0);

        assert!(idle.is_idle());
        assert_eq!(idle.drop_rate_pct(), 0.0);
    }

    #[test]
    fn process_command_line_capture_rate_uses_all_attempts() {
        let fidelity = ProcessCommandLineSnapshot {
            attempted: 4,
            captured: 3,
            missed: 1,
            current_directory_captured: 0,
            current_directory_missed: 0,
            backfill_queries: 0,
            backfill_micros: 0,
            backfill_max_micros: 0,
        };

        assert_eq!(fidelity.capture_rate_pct(), 75.0);
    }

    #[test]
    fn linux_feature_set_is_serialized_with_the_abi() {
        let snapshot = LinuxEbpfSnapshot {
            abi_version: 1,
            features: vec![LinuxEbpfFeatureSnapshot {
                feature: "dns".to_string(),
                active: true,
                attached_hooks: vec!["handle_sendto".to_string()],
                unavailable_hooks: vec!["handle_sendmmsg: unavailable".to_string()],
            }],
            families: Vec::new(),
            activity: Vec::new(),
        };

        let json = serde_json::to_value(snapshot).unwrap();
        assert_eq!(json["abi_version"], 1);
        assert_eq!(json["features"][0]["feature"], "dns");
        assert_eq!(json["features"][0]["active"], true);
        assert_eq!(
            json["features"][0]["unavailable_hooks"][0],
            "handle_sendmmsg: unavailable"
        );
    }

    #[test]
    fn linux_ring_counters_reconcile_when_drained() {
        let ring = LinuxEbpfFamilySnapshot {
            ring: "process".to_string(),
            kernel_seen: 105,
            kernel_submitted: 100,
            kernel_ring_full: 4,
            kernel_oversized: 1,
            kernel_map_full: 0,
            kernel_deduplicated: 0,
            kernel_rate_limited: 0,
            kernel_read_errors: 0,
            userspace_received: 100,
            userspace_decoded: 99,
            short_reads: 1,
            userspace_internal: 1,
            canonical_emitted: 97,
            userspace_dropped: 1,
            unresolved_file_events: 0,
            in_flight: 0,
        };

        assert!(ring.kernel_is_reconciled());
        assert!(ring.receive_is_reconciled());
        assert!(ring.decode_is_reconciled());
        assert_eq!(ring.queue_occupancy(), 0);
    }

    #[test]
    fn linux_queue_occupancy_is_not_a_drop() {
        let ring = LinuxEbpfFamilySnapshot {
            ring: "dns".to_string(),
            kernel_seen: 12,
            kernel_submitted: 12,
            kernel_ring_full: 0,
            kernel_oversized: 0,
            kernel_map_full: 0,
            kernel_deduplicated: 0,
            kernel_rate_limited: 0,
            kernel_read_errors: 0,
            userspace_received: 10,
            userspace_decoded: 10,
            short_reads: 0,
            userspace_internal: 0,
            canonical_emitted: 10,
            userspace_dropped: 0,
            unresolved_file_events: 0,
            in_flight: 2,
        };

        assert_eq!(ring.queue_occupancy(), 2);
        assert!(ring.kernel_is_reconciled());
        assert!(ring.receive_is_reconciled());
        assert!(ring.decode_is_reconciled());
    }

    fn file_attribution(resolved_from_index: u64, unresolved: u64) -> FileAttributionSnapshot {
        FileAttributionSnapshot {
            attempted: resolved_from_index + unresolved + 10,
            resolved_from_event: 10,
            resolved_from_index,
            unresolved,
            index_capacity_evictions: 4,
            rundown: None,
        }
    }

    #[test]
    fn file_snapshots_without_rundown_remain_readable() {
        let files: FileAttributionSnapshot = serde_json::from_value(serde_json::json!({
            "attempted":10, "resolved_from_event":1, "resolved_from_index":8,
            "unresolved":1, "index_capacity_evictions":0,
        }))
        .unwrap();
        assert!(files.rundown.is_none());
        assert_eq!(files.resolution_rate_pct(), 90.0);
    }

    #[test]
    fn file_resolution_rate_counts_both_resolved_tiers() {
        let files = file_attribution(80, 10);

        assert_eq!(files.resolved(), 90);
        assert_eq!(files.resolution_rate_pct(), 90.0);
        assert!(files
            .describe()
            .contains("90 of 100 events resolved (90.00%)"));
        assert!(files.describe().contains("4 index entries evicted"));
    }

    /// An idle file sensor must read as "nothing to attribute", not as a gap.
    #[test]
    fn a_file_sensor_that_saw_nothing_reports_full_resolution() {
        let idle = FileAttributionSnapshot {
            attempted: 0,
            resolved_from_event: 0,
            resolved_from_index: 0,
            unresolved: 0,
            index_capacity_evictions: 0,
            rundown: None,
        };

        assert_eq!(idle.resolution_rate_pct(), 100.0);
    }

    /// Intentional filtering is the bulk of ETW traffic, so it must not count
    /// against the decoder the way a schema failure does.
    #[test]
    fn filtered_records_do_not_inflate_the_decode_failure_rate() {
        let decode = EtwDecodeSnapshot {
            records_received: 1_000,
            records_filtered: 800,
            records_indexed: 100,
            records_decoded: 90,
            records_unattributed: 5,
            schema_errors: 3,
            unsupported_layouts: 1,
            fieldless_payloads: 1,
            events_emitted: 120,
            failures: Vec::new(),
            unkeyed_failures: 0,
        };

        assert_eq!(decode.failed(), 5);
        assert!((decode.failure_rate_pct() - 0.5).abs() < f64::EPSILON);
        assert!(decode.is_reconciled());
        assert!(decode.describe().contains("800 filtered"));
    }

    /// A decoder path that reports no outcome is exactly the hidden
    /// degradation this section exists to surface, so the mismatch is visible
    /// in the snapshot rather than needing to be derived by hand.
    #[test]
    fn an_unclassified_record_fails_reconciliation() {
        let decode = EtwDecodeSnapshot {
            records_received: 10,
            records_filtered: 4,
            records_indexed: 0,
            records_decoded: 5,
            records_unattributed: 0,
            schema_errors: 0,
            unsupported_layouts: 0,
            fieldless_payloads: 0,
            events_emitted: 5,
            failures: Vec::new(),
            unkeyed_failures: 0,
        };

        assert_eq!(decode.classified(), 9);
        assert!(!decode.is_reconciled());
    }

    #[test]
    fn a_snapshot_round_trips_through_the_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = snapshot_path(temp.path());
        let mut written = snapshot(vec![channel("sensor_events", 5, 2)]);
        written.file_attribution = Some(file_attribution(80, 10));
        written.etw_decode = Some(EtwDecodeSnapshot {
            records_received: 10,
            records_filtered: 4,
            records_indexed: 1,
            records_decoded: 3,
            records_unattributed: 1,
            schema_errors: 1,
            unsupported_layouts: 0,
            fieldless_payloads: 0,
            events_emitted: 5,
            failures: vec![EtwDecodeFailureSnapshot {
                provider: "Microsoft-Windows-DNS-Client".to_string(),
                event_id: 3020,
                version: 0,
                failure: "schema".to_string(),
                count: 1,
            }],
            unkeyed_failures: 0,
        });

        written.write_to(&path).expect("write snapshot");
        let read = TelemetrySnapshot::read_from(&path).expect("read snapshot");

        assert_eq!(read, written);
        assert_eq!(path.file_name().unwrap(), SNAPSHOT_FILE_NAME);
    }

    /// The rename leaves nothing behind, so repeated writes cannot accumulate
    /// stale temporary files in the log directory.
    #[test]
    fn writing_a_snapshot_leaves_no_temporary_file() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = snapshot_path(temp.path());

        snapshot(vec![]).write_to(&path).expect("first write");
        snapshot(vec![channel("yara_memory_scan", 1, 0)])
            .write_to(&path)
            .expect("second write");

        let entries: Vec<String> = fs::read_dir(temp.path())
            .expect("read dir")
            .map(|entry| {
                entry
                    .expect("entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();

        assert_eq!(entries, vec![SNAPSHOT_FILE_NAME.to_string()]);
    }

    #[test]
    fn a_missing_or_corrupt_snapshot_reads_as_none() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = snapshot_path(temp.path());

        assert!(TelemetrySnapshot::read_from(&path).is_none());

        fs::write(&path, b"{ not json").expect("write garbage");
        assert!(TelemetrySnapshot::read_from(&path).is_none());
    }

    /// The snapshot is created if the log directory does not exist yet, which
    /// is the state of a fresh portable install on its first run.
    #[test]
    fn writing_creates_the_log_directory() {
        let temp = tempfile::tempdir().expect("tempdir");
        let logs_dir = temp.path().join("logs");
        let path = snapshot_path(&logs_dir);

        snapshot(vec![]).write_to(&path).expect("write snapshot");

        assert!(path.exists());
    }
}
