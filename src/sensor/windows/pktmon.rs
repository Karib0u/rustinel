//! Windows live L7 packet payload sensor backed by built-in `Microsoft-Windows-PktMon` ETW.
//!
//! Uses an isolated real-time `ferrisetw` trace session (`rustinel-etw-pktmon`)
//! completely separate from `rustinel-etw-process` and `rustinel-etw-trace`, so
//! network bursts shed cleanly without ever dropping core EDR telemetry.
//!
//! Requires Administrator privileges (already verified by Windows runtime
//! preflight) and ships zero third-party kernel drivers and writes zero `.etl`
//! files to disk.

use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{TraceProperties, TraceTrait, UserTrace};
use ferrisetw::{EventRecord, GUID};
use tokio::sync::mpsc::Sender;
use tracing::{info, warn};

use super::WindowsHostExtension;
use crate::sensor::packet::{self, Transport, DLT_EN10MB, DLT_RAW};
use crate::sensor::stream::{NetworkInput, PacketFrame, StreamProcess};
use crate::state::HostState;

/// `Microsoft-Windows-PktMon` provider GUID (`{4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC}`).
const PKTMON_GUID: GUID = GUID::from_u128(0x4D4F_80D9_C8BD_4D73_BB5B_19C9_0402_C5AC);
/// Isolated ETW session name for PktMon live packet payloads.
pub(crate) const PKTMON_SESSION_NAME: &str = "rustinel-etw-pktmon";
/// Keyword `0x10` (`Payload`) delivers Event ID 160 raw packet bytes.
const PKTMON_KEYWORD_PAYLOAD: u64 = 0x10;
/// Live non-dropped packet payload event.
const PKTMON_EVENT_ID_PAYLOAD: u16 = 160;
/// `PacketType` values reported by PktMon Event ID 160.
const PKTMON_TYPE_ETHERNET: u16 = 1;
const PKTMON_TYPE_IP: u16 = 3;
/// `CREATE_NO_WINDOW` prevents flashing console windows when running as a service.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Windows FILETIME epoch delta (`100 ns` ticks between 1601-01-01 and 1970-01-01).
const WINDOWS_EPOCH_DELTA_100NS: i64 = 116_444_736_000_000_000;

/// Dedicated buffer pool for PktMon: 16–32 × 256 KiB (4–8 MiB), isolated from
/// core EDR sessions.
fn pktmon_session_properties() -> TraceProperties {
    TraceProperties {
        buffer_size: 256,
        min_buffer: 16,
        max_buffer: 32,
        flush_timer: Duration::from_secs(1),
        ..TraceProperties::default()
    }
}

/// Live `Microsoft-Windows-PktMon` packet capture sensor.
pub struct PktMonSensor {
    frames: Sender<NetworkInput>,
    host: Arc<HostState>,
    shutdown: Arc<AtomicBool>,
    trace_handle: std::sync::Mutex<Option<UserTrace>>,
    dropped_events: Arc<AtomicU64>,
}

impl PktMonSensor {
    pub fn new(frames: Sender<NetworkInput>, host: Arc<HostState>) -> Self {
        Self {
            frames,
            host,
            shutdown: Arc::new(AtomicBool::new(false)),
            trace_handle: std::sync::Mutex::new(None),
            dropped_events: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Start PktMon hooks (`--comp nics --pkt-size 0`, zero disk `.etl`) and
    /// block processing the isolated real-time ETW session until `shutdown`.
    pub fn run_blocking(
        &self,
        readiness: tokio::sync::oneshot::Sender<std::result::Result<(), String>>,
    ) -> Result<()> {
        let _guard = match PktMonHookGuard::start() {
            Ok(guard) => guard,
            Err(err) => {
                let _ = readiness.send(Err(err.to_string()));
                return Err(err);
            }
        };

        // Clean up any leftover session from a prior unclean crash.
        let _ = stop_etw_session(PKTMON_SESSION_NAME);

        let frames = self.frames.clone();
        let host = Arc::clone(&self.host);
        let dropped = Arc::clone(&self.dropped_events);
        let shutdown = Arc::clone(&self.shutdown);

        let provider = Provider::by_guid(PKTMON_GUID)
            .any(PKTMON_KEYWORD_PAYLOAD)
            .add_filter(EventFilter::ByEventIds(vec![PKTMON_EVENT_ID_PAYLOAD]))
            .add_callback(
                move |record: &EventRecord, schema_locator: &SchemaLocator| {
                    if shutdown.load(Ordering::Relaxed) {
                        return;
                    }
                    if record.event_id() != PKTMON_EVENT_ID_PAYLOAD {
                        return;
                    }
                    let Ok(schema) = schema_locator.event_schema(record) else {
                        return;
                    };
                    let parser = Parser::create(record, &schema);
                    let Some(frame) = decode_pktmon_record(record, &parser, &host) else {
                        return;
                    };
                    if frames.try_send(NetworkInput::Frame(frame)).is_err() {
                        let count = dropped.fetch_add(1, Ordering::Relaxed) + 1;
                        if count == 1 || count.is_multiple_of(64) {
                            host.network_inspection.update(|s| s.queue_dropped = count);
                        }
                    }
                },
            )
            .build();

        let trace_result = UserTrace::new()
            .named(PKTMON_SESSION_NAME.to_string())
            .set_trace_properties(pktmon_session_properties())
            .enable(provider)
            .start();

        let (trace, handle) = match trace_result {
            Ok(pair) => pair,
            Err(err) => {
                let msg = format!("failed to start PktMon ETW session: {err:?}");
                let _ = readiness.send(Err(msg.clone()));
                return Err(anyhow::anyhow!(msg));
            }
        };

        *self.trace_handle.lock().unwrap_or_else(|e| e.into_inner()) = Some(trace);

        info!(
            session = PKTMON_SESSION_NAME,
            "Windows PktMon L7 network inspection session started (--comp nics --pkt-size 0)"
        );
        let _ = readiness.send(Ok(()));

        let process_result = UserTrace::process_from_handle(handle);
        let total_dropped = self.dropped_events.load(Ordering::Relaxed);
        if total_dropped > 0 {
            self.host
                .network_inspection
                .update(|s| s.queue_dropped = total_dropped);
        }

        if self.shutdown.load(Ordering::Relaxed) {
            info!(session = PKTMON_SESSION_NAME, "PktMon ETW session stopped");
            Ok(())
        } else {
            match process_result {
                Ok(()) => Ok(()),
                Err(err) => Err(anyhow::anyhow!(
                    "PktMon ETW session '{PKTMON_SESSION_NAME}' failed: {err:?}"
                )),
            }
        }
    }

    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(trace) = self
            .trace_handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            if let Err(err) = trace.stop() {
                warn!(
                    session = PKTMON_SESSION_NAME,
                    "PktMon trace stop returned {err:?}"
                );
            }
        }
        let _ = stop_etw_session(PKTMON_SESSION_NAME);
        let _ = run_hidden("pktmon.exe", &["stop"]);
    }
}

/// RAII guard that activates `PktMon.sys` NIC hooks with zero disk `.etl` file
/// and guarantees `pktmon stop` runs when dropped.
struct PktMonHookGuard;

impl PktMonHookGuard {
    fn start() -> Result<Self> {
        let _ = run_hidden("pktmon.exe", &["stop"]);
        let _ = run_hidden("pktmon.exe", &["filter", "remove"]);

        // `pktmon start --capture --comp nics --pkt-size 0 --flags 0x010 -m memory`
        // activates PktMon.sys payload hooks with full-frame capture (avoiding
        // 1,514 B Ethernet and 1,587 B PQ ClientHello truncation). Stopping the
        // built-in `PktMon` ETW logger immediately afterwards keeps the driver
        // hooks streaming into our real-time session without creating any .etl file.
        let dummy_etl = std::env::temp_dir().join("rustinel-pktmon-noop.etl");
        let dummy_str = dummy_etl.to_string_lossy().into_owned();
        let output = run_hidden(
            "pktmon.exe",
            &[
                "start",
                "--capture",
                "--comp",
                "nics",
                "--pkt-size",
                "0",
                "--flags",
                "0x010",
                "-m",
                "memory",
                "--file-name",
                &dummy_str,
                "--file-size",
                "4",
            ],
        )
        .context("failed to execute pktmon.exe start")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let stdout = String::from_utf8_lossy(&output.stdout);
            anyhow::bail!(
                "pktmon start failed (exit {:?}): {} {}",
                output.status.code(),
                stdout.trim(),
                stderr.trim()
            );
        }
        let _ = stop_etw_session("PktMon");
        let _ = std::fs::remove_file(&dummy_etl);
        Ok(Self)
    }
}

impl Drop for PktMonHookGuard {
    fn drop(&mut self) {
        let _ = run_hidden("pktmon.exe", &["stop"]);
    }
}

fn run_hidden(program: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

fn stop_etw_session(name: &str) -> std::io::Result<std::process::Output> {
    run_hidden("logman.exe", &["stop", name, "-ets"])
}

fn filetime_to_unix_ns(filetime: i64) -> u64 {
    let unix_100ns = filetime.saturating_sub(WINDOWS_EPOCH_DELTA_100NS).max(0) as u64;
    unix_100ns.saturating_mul(100)
}

fn decode_pktmon_record(
    record: &EventRecord,
    parser: &Parser,
    host: &HostState,
) -> Option<PacketFrame> {
    let packet_type: u16 = parser.try_parse("PacketType").ok()?;
    let link_type = match packet_type {
        PKTMON_TYPE_ETHERNET => DLT_EN10MB,
        PKTMON_TYPE_IP => DLT_RAW,
        _ => return None,
    };
    let payload: Vec<u8> = parser.try_parse("Payload").ok()?;
    if payload.is_empty() {
        return None;
    }
    let orig_size = parser
        .try_parse::<u16>("OriginalPayloadSize")
        .map(usize::from)
        .unwrap_or(payload.len());

    // Pre-filter before queueing so non-TCP and loopback frames never occupy
    // worker channel capacity.
    let parsed = packet::parse(link_type, &payload)?;
    if parsed.src_ip.is_loopback() || parsed.dst_ip.is_loopback() {
        return None;
    }
    if !matches!(parsed.transport, Transport::Tcp { .. }) {
        return None;
    }

    // Outbound Tx packets carry the sending thread's PID synchronously in
    // `EventHeader.ProcessId`; resolve its verified lifetime key from the
    // Windows process-identity index so normalization can attach `Image` and `User`.
    let raw_pid = record.process_id();
    let raw_ts = record.raw_timestamp();
    let (process, outbound) = if raw_pid != 0 && raw_pid != 4 {
        let start_time = host
            .extension::<WindowsHostExtension>()
            .process_identities
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resolve(raw_pid, raw_ts.max(0) as u64)
            .map_or(0, |key| key.start_time);
        (
            Some(StreamProcess {
                pid: raw_pid,
                start_time,
                uid: None,
            }),
            Some(true),
        )
    } else {
        (None, None)
    };

    Some(PacketFrame {
        time_ns: filetime_to_unix_ns(raw_ts),
        link_type,
        wire_len: orig_size.max(payload.len()),
        payload,
        process,
        outbound,
    })
}
