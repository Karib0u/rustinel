//! Packet capture loop, off-thread socket attribution, and TCP/UDP/DNS event builders.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::mpsc::Sender;
use tracing::{info, warn};

use super::device::{poll_stats, BpfDevice};
use super::{
    set_interface_status, FlowPidCache, LocalIpSet, PacketTap, SharedUdpFlowLimiter, READ_TIMEOUT,
};
use crate::models::event_actions::{NETWORK_UDP_RECEIVE_CODE, NETWORK_UDP_SEND_CODE};
use crate::models::{DnsQueryFields, NetworkConnectionFields};
use crate::sensor::macos::socket;
use crate::sensor::packet::{self, ParsedPacket, Transport, TCP_FLAG_ACK, TCP_FLAG_SYN};
use crate::sensor::udp_flows::{MacosUdpFlowKey, UdpDirection, UdpFlowDecision};
use crate::sensor::{Platform, RawEvent, RawPayload, SensorAction, SensorNormalization};

/// Sysmon-compatible event ID emitted for network-connect events.
pub(super) const EVENT_ID_NETWORK_CONNECT: u16 = 3;
/// Sysmon-compatible event ID emitted for DNS-query events.
pub(super) const EVENT_ID_DNS_QUERY: u16 = 22;
/// Destination port that identifies DNS query traffic.
pub(super) const DNS_PORT: u16 = 53;

// struct bpf_hdr field offsets on 64-bit macOS (sizeof == 20; bh_tstamp is a
// 32-bit timeval, so caplen/datalen/hdrlen sit earlier than a 64-bit timeval
// suggests). The packet payload starts bh_hdrlen bytes into each record.
pub(super) const BH_CAPLEN_OFFSET: usize = 8;
const BH_DATALEN_OFFSET: usize = 12;
pub(super) const BH_HDRLEN_OFFSET: usize = 16;
/// Smallest prefix needed to read bh_caplen and bh_hdrlen from a record.
const BPF_HDR_FIELDS_LEN: usize = 18;

/// Bounded cache of recently attributed TCP flows `(local, remote) -> pid` so
/// live handshake inspection inherits the attribution worker's `libproc` lookup
/// without blocking the BPF read thread.
const FLOW_PID_CACHE_CAP: usize = 4_096;

/// A network or DNS event awaiting best-effort process attribution.
pub(super) struct AttributionJob {
    pub(super) event: RawEvent,
    pub(super) flow: socket::Flow,
}

/// Capture loop: read batches of bpf records and dispatch each packet.
///
/// Socket-to-process attribution is offloaded to a dedicated worker so the
/// `O(processes x descriptors)` scan never blocks draining the bpf device,
/// which is exactly when the kernel would otherwise drop packets.
#[allow(clippy::too_many_arguments)]
pub(super) fn run_capture(
    device: BpfDevice,
    tx: Sender<RawEvent>,
    shutdown: Arc<AtomicBool>,
    attribution_tx: SyncSender<AttributionJob>,
    collectors: crate::telemetry::MacosCollectors,
    udp_flows: Arc<crate::telemetry::MacosUdpFlowCounters>,
    network_inspection: Arc<crate::telemetry::NetworkInspectionHealth>,
    packet_tap: Option<PacketTap>,
    flow_pids: FlowPidCache,
    local_ips: LocalIpSet,
    udp_limiter: SharedUdpFlowLimiter,
) {
    let mut stats = crate::telemetry::macos::BpfStatsTracker::default();
    poll_stats(&device, &mut stats, &collectors);
    let mut last_poll = Instant::now();
    let mut buf = vec![0u8; device.buffer_len as usize];
    while !shutdown.load(Ordering::Relaxed) {
        if last_poll.elapsed() >= Duration::from_secs(1) {
            poll_stats(&device, &mut stats, &collectors);
            last_poll = Instant::now();
        }
        // A BPF read timeout may not start until traffic arrives. Poll first
        // so quiet interfaces still publish statistics and observe shutdown.
        let mut ready = libc::pollfd {
            fd: device.fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `ready` is one initialized pollfd that lives for the call.
        let rc = unsafe { libc::poll(&mut ready, 1, READ_TIMEOUT.as_millis() as i32) };
        if rc == 0 {
            continue;
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EINTR) {
                warn!(interface = %device.interface, "bpf poll error: {err}");
                set_interface_status(
                    &collectors,
                    &device.interface,
                    false,
                    None,
                    Some(err.to_string()),
                );
                break;
            }
            continue;
        }
        if ready.revents & libc::POLLIN == 0 {
            warn!(interface = %device.interface, revents = ready.revents, "bpf device stopped being readable");
            set_interface_status(
                &collectors,
                &device.interface,
                false,
                None,
                Some(format!("capture device poll returned {}", ready.revents)),
            );
            break;
        }
        // SAFETY: `buf` is writable for `buf.len()` bytes, the length passed.
        let n = unsafe { libc::read(device.fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                // EINTR/EAGAIN: interrupted or read timeout elapsed with no
                // data. Loop back and re-check the shutdown flag.
                Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
                _ => {
                    if !shutdown.load(Ordering::Relaxed) {
                        warn!(interface = %device.interface, "bpf read error: {err}");
                        set_interface_status(
                            &collectors,
                            &device.interface,
                            false,
                            None,
                            Some(err.to_string()),
                        );
                    }
                    break;
                }
            }
        }
        if n == 0 {
            continue;
        }
        let data = &buf[..n as usize];
        for_each_packet(data, |event_time, packet, wire_len| {
            handle_packet(
                device.link_type,
                event_time,
                packet,
                wire_len,
                &tx,
                &attribution_tx,
                packet_tap.as_ref(),
                &network_inspection,
                &flow_pids,
                &local_ips,
                &udp_limiter,
                &udp_flows,
            )
        });
    }

    poll_stats(&device, &mut stats, &collectors);

    let mut collectors = collectors.lock().unwrap();
    if let Some(entry) = collectors
        .bpf
        .as_mut()
        .and_then(|bpf| bpf.interfaces.get_mut(&device.interface))
    {
        entry.active = false;
    }
    info!(interface = %device.interface, "bpf sensor shutting down");
}

/// Attribution worker: receive connection events that still need an owning
/// process, perform the libproc socket lookup off the capture thread, and
/// forward the (now best-effort attributed) event to the pipeline. Exits when
/// the capture thread drops its sender.
///
/// Each wake-up drains everything already queued and resolves the whole batch
/// against one [`socket::SocketOwnerCache`], so a burst of connections costs
/// one system-wide scan rather than one per connection.
pub(super) fn run_attribution_worker(
    rx: Receiver<AttributionJob>,
    tx: Sender<RawEvent>,
    flow_pids: FlowPidCache,
) {
    let mut cache = socket::SocketOwnerCache::new(socket::INVENTORY_TTL);
    while let Ok(job) = rx.recv() {
        for mut job in std::iter::once(job).chain(rx.try_iter()) {
            apply_socket_owner(&mut cache, &mut job.event, job.flow, &flow_pids);
            try_send(&tx, job.event);
        }
    }
}

/// Iterate the packets in a bpf read buffer, calling `handle` with each
/// captured frame and its original wire length. Records are prefixed with a
/// `struct bpf_hdr` and aligned to `BPF_ALIGNMENT` (4 bytes) boundaries.
pub(super) fn for_each_packet(buf: &[u8], mut handle: impl FnMut(SystemTime, &[u8], usize)) {
    let mut offset = 0usize;
    while offset + BPF_HDR_FIELDS_LEN <= buf.len() {
        let caplen = read_u32(buf, offset + BH_CAPLEN_OFFSET) as usize;
        let datalen = read_u32(buf, offset + BH_DATALEN_OFFSET) as usize;
        let hdrlen = read_u16(buf, offset + BH_HDRLEN_OFFSET) as usize;
        let seconds = u64::from(read_u32(buf, offset));
        let micros = read_u32(buf, offset + 4).min(999_999);
        let event_time = SystemTime::UNIX_EPOCH + Duration::new(seconds, micros * 1_000);

        let start = offset + hdrlen;
        let end = match start.checked_add(caplen) {
            Some(end) if end <= buf.len() && start <= buf.len() => end,
            _ => break,
        };
        handle(event_time, &buf[start..end], datalen.max(caplen));

        let advance = bpf_word_align(hdrlen + caplen);
        if advance == 0 {
            break;
        }
        offset += advance;
    }
}

/// Parse a captured frame and emit any resulting [`RawEvent`].
///
/// Network and DNS events share the off-thread socket attribution path.
/// UDP datagrams pass through [`crate::sensor::udp_flows::UdpFlowLimiter`]
/// before any event allocation or attribution job is enqueued, so high-rate
/// streams never cause a `libproc` socket-scan storm.
#[allow(clippy::too_many_arguments)]
pub(super) fn handle_packet(
    link_type: u32,
    event_time: SystemTime,
    frame: &[u8],
    wire_len: usize,
    tx: &Sender<RawEvent>,
    attribution_tx: &SyncSender<AttributionJob>,
    packet_tap: Option<&PacketTap>,
    network_inspection: &crate::telemetry::NetworkInspectionHealth,
    flow_pids: &FlowPidCache,
    local_ips: &LocalIpSet,
    udp_limiter: &SharedUdpFlowLimiter,
    udp_flows: &crate::telemetry::MacosUdpFlowCounters,
) {
    let Some(parsed) = packet::parse(link_type, frame) else {
        return;
    };
    let flow = packet_flow(&parsed);
    if let Some(event) = build_network_event(&parsed, event_time) {
        enqueue_attribution(attribution_tx, tx, event, flow);
    }
    if let Transport::Udp {
        src_port, dst_port, ..
    } = parsed.transport
    {
        handle_udp_network_packet(
            &parsed,
            src_port,
            dst_port,
            event_time,
            local_ips,
            udp_limiter,
            udp_flows,
            tx,
            attribution_tx,
        );
    }
    if let Some(event) = build_dns_event(&parsed, event_time) {
        enqueue_attribution(attribution_tx, tx, event, flow);
    }
    if let Some(tap) = packet_tap {
        if !parsed.src_ip.is_loopback() && !parsed.dst_ip.is_loopback() {
            if let Transport::Tcp {
                src_port, dst_port, ..
            } = parsed.transport
            {
                let (process, outbound) = lookup_flow_pid(
                    flow_pids,
                    (parsed.src_ip, src_port),
                    (parsed.dst_ip, dst_port),
                );
                let time_ns = event_time
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos() as u64);
                let input = crate::sensor::stream::NetworkInput::Frame(
                    crate::sensor::stream::PacketFrame {
                        time_ns,
                        link_type,
                        wire_len,
                        payload: frame.to_vec(),
                        process,
                        outbound,
                    },
                );
                if tap.frames.try_send(input).is_err() {
                    network_inspection.update(|s| s.queue_dropped += 1);
                }
            }
        }
    }
}

fn lookup_flow_pid(
    flow_pids: &FlowPidCache,
    src: (std::net::IpAddr, u16),
    dst: (std::net::IpAddr, u16),
) -> (Option<crate::sensor::stream::StreamProcess>, Option<bool>) {
    let guard = flow_pids.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(&pid) = guard.get(&(src, dst)) {
        return (
            Some(crate::sensor::stream::StreamProcess {
                pid,
                start_time: 0,
                uid: None,
            }),
            Some(true),
        );
    }
    if let Some(&pid) = guard.get(&(dst, src)) {
        return (
            Some(crate::sensor::stream::StreamProcess {
                pid,
                start_time: 0,
                uid: None,
            }),
            Some(false),
        );
    }
    (None, None)
}

/// Hand a connection event to the attribution worker, falling back to emitting
/// it unattributed if the worker is saturated or gone. The capture thread never
/// blocks and the event is never lost; only its attribution is best-effort.
pub(super) fn enqueue_attribution(
    attribution_tx: &SyncSender<AttributionJob>,
    tx: &Sender<RawEvent>,
    event: RawEvent,
    flow: socket::Flow,
) {
    let job = AttributionJob { event, flow };
    match attribution_tx.try_send(job) {
        Ok(()) => {}
        Err(TrySendError::Full(job)) | Err(TrySendError::Disconnected(job)) => {
            try_send(tx, job.event)
        }
    }
}

/// Best-effort: attribute a connection event to its owning process by matching
/// the connection's ports against the cached socket inventory. Failures leave
/// the event unattributed (the normalizer still enriches by destination). Runs
/// on the attribution worker, never on the capture thread.
fn apply_socket_owner(
    cache: &mut socket::SocketOwnerCache,
    event: &mut RawEvent,
    flow: socket::Flow,
    flow_pids: &FlowPidCache,
) {
    let Some(owner) = cache.find_socket_owner(flow) else {
        return;
    };
    if flow.protocol == socket::Protocol::Tcp {
        let mut guard = flow_pids.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= FLOW_PID_CACHE_CAP {
            guard.clear();
        }
        guard.insert(
            (
                (flow.local_ip, flow.local_port),
                (flow.remote_ip, flow.remote_port),
            ),
            owner.pid,
        );
    }
    event.pid = Some(owner.pid);
    match &mut event.payload {
        RawPayload::Network(fields) => {
            fields.process_id = Some(owner.pid.to_string());
            event.provenance.mark_derived("ProcessId");
            event
                .provenance
                .mark("ProcessId", crate::models::Fidelity::BestEffort);
            if owner.image.is_some() {
                event.provenance.mark_derived("Image");
                event
                    .provenance
                    .mark("Image", crate::models::Fidelity::BestEffort);
            }
            fields.image = owner.image;
        }
        RawPayload::Dns(fields) => {
            fields.process_id = Some(owner.pid.to_string());
            event.provenance.mark_derived("ProcessId");
            event
                .provenance
                .mark("ProcessId", crate::models::Fidelity::BestEffort);
            if owner.image.is_some() {
                event.provenance.mark_derived("Image");
                event
                    .provenance
                    .mark("Image", crate::models::Fidelity::BestEffort);
            }
            fields.image = owner.image;
        }
        _ => {}
    }
}

pub(super) fn packet_flow(packet: &ParsedPacket) -> socket::Flow {
    let (protocol, local_port, remote_port) = match &packet.transport {
        Transport::Tcp {
            src_port, dst_port, ..
        } => (socket::Protocol::Tcp, *src_port, *dst_port),
        Transport::Udp {
            src_port, dst_port, ..
        } => (socket::Protocol::Udp, *src_port, *dst_port),
    };
    socket::Flow {
        protocol,
        local_port,
        remote_port,
        local_ip: packet.src_ip,
        remote_ip: packet.dst_ip,
    }
}

/// Build a network-connection event from a TCP connection initiation.
///
/// Only SYN segments with ACK clear are treated as new connections. PID and
/// image attribution are filled in best-effort by the attribution worker; the
/// normalizer enriches the rest.
pub(super) fn build_network_event(
    packet: &ParsedPacket,
    event_time: SystemTime,
) -> Option<RawEvent> {
    let Transport::Tcp {
        src_port,
        dst_port,
        flags,
        ..
    } = &packet.transport
    else {
        return None;
    };
    if flags & TCP_FLAG_SYN == 0 || flags & TCP_FLAG_ACK != 0 {
        return None;
    }

    Some(RawEvent {
        process_name: None,
        provenance: {
            let mut provenance = crate::models::Provenance::default();
            provenance.mark("EventID", crate::models::Fidelity::BestEffort);
            provenance
        },
        platform: Platform::MacOS,
        provider: "bpf",
        action: SensorAction::Connect,
        normalization: SensorNormalization {
            event_id: EVENT_ID_NETWORK_CONNECT,
            action_code: 0,
        },
        pid: None,
        timestamp: event_time,
        source_seq: None,
        process_start_key: None,
        parent_process_start_key: None,
        payload: RawPayload::Network(NetworkConnectionFields {
            destination_ip: Some(packet.dst_ip.to_string()),
            source_ip: Some(packet.src_ip.to_string()),
            destination_port: Some(dst_port.to_string()),
            source_port: Some(src_port.to_string()),
            process_id: None,
            image: None,
            user: None,
            destination_hostname: None,
            protocol: Some("tcp".to_string()),
            // Left unknown on purpose. This is a wire capture, not a syscall
            // hook: a SYN on the interface is outbound when this host sent it
            // and inbound when a client did, and the packet alone does not say
            // which. Guessing `true` would make every inbound connection to a
            // local listener match an `Initiated: 'true'` rule.
            initiated: None,
            http: None,
        }),
    })
}

/// Classify whether a captured UDP datagram was sent or received by this host.
///
/// - If `src_ip` is assigned to a local interface (including loopback and
///   host-to-self traffic), treat the datagram as outbound (`Send`).
/// - Else if `dst_ip` is assigned to a local interface, treat it as inbound
///   (`Receive`).
/// - Otherwise (neighbor LAN broadcast/multicast or forwarded traffic not
///   involving a local host address), return `None` so it is ignored.
pub(super) fn classify_udp_direction(
    local_ips: &HashSet<IpAddr>,
    src_ip: IpAddr,
    dst_ip: IpAddr,
) -> Option<UdpDirection> {
    if local_ips.contains(&src_ip) {
        Some(UdpDirection::Send)
    } else if local_ips.contains(&dst_ip) {
        Some(UdpDirection::Receive)
    } else {
        None
    }
}

/// Gate a captured UDP datagram through [`crate::sensor::udp_flows::UdpFlowLimiter`]
/// before allocating a [`RawEvent`] or enqueuing a `libproc` attribution job.
#[allow(clippy::too_many_arguments)]
fn handle_udp_network_packet(
    parsed: &ParsedPacket,
    src_port: u16,
    dst_port: u16,
    event_time: SystemTime,
    local_ips: &LocalIpSet,
    udp_limiter: &SharedUdpFlowLimiter,
    udp_flows: &crate::telemetry::MacosUdpFlowCounters,
    tx: &Sender<RawEvent>,
    attribution_tx: &SyncSender<AttributionJob>,
) {
    udp_flows.record_received();
    let direction = {
        let ips = local_ips.read().unwrap_or_else(|e| e.into_inner());
        classify_udp_direction(&ips, parsed.src_ip, parsed.dst_ip)
    };
    let Some(direction) = direction else {
        udp_flows.record_unmatched_direction();
        return;
    };

    let (local_ip, local_port, remote_ip, remote_port) = match direction {
        UdpDirection::Send => (parsed.src_ip, src_port, parsed.dst_ip, dst_port),
        UdpDirection::Receive => (parsed.dst_ip, dst_port, parsed.src_ip, src_port),
    };

    let now_ns = event_time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos().min(i64::MAX as u128) as i64);
    let key = MacosUdpFlowKey {
        direction,
        local_ip,
        local_port,
        remote_ip,
        remote_port,
    };
    let decision = udp_limiter
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .admit(key, now_ns);
    match decision {
        UdpFlowDecision::Deduplicated => {
            udp_flows.record_deduplicated();
            return;
        }
        UdpFlowDecision::RateLimited => {
            udp_flows.record_rate_limited();
            return;
        }
        UdpFlowDecision::Emit {
            tracked_flows,
            evicted,
        } => {
            udp_flows.record_emitted(tracked_flows, evicted);
        }
    }

    let event = build_udp_network_event(parsed, src_port, dst_port, direction, event_time);
    let flow = socket::Flow {
        protocol: socket::Protocol::Udp,
        local_ip,
        remote_ip,
        local_port,
        remote_port,
    };
    enqueue_attribution(attribution_tx, tx, event, flow);
}

/// Build a bounded UDP `network_connection` event (`network-udp-send` or
/// `network-udp-receive`). `Initiated` is always absent for UDP datagrams.
fn build_udp_network_event(
    packet: &ParsedPacket,
    src_port: u16,
    dst_port: u16,
    direction: UdpDirection,
    event_time: SystemTime,
) -> RawEvent {
    let (action, action_code) = match direction {
        UdpDirection::Send => (SensorAction::UdpSend, NETWORK_UDP_SEND_CODE),
        UdpDirection::Receive => (SensorAction::UdpReceive, NETWORK_UDP_RECEIVE_CODE),
    };
    RawEvent {
        process_name: None,
        provenance: {
            let mut provenance = crate::models::Provenance::default();
            provenance.mark("EventID", crate::models::Fidelity::BestEffort);
            provenance
        },
        platform: Platform::MacOS,
        provider: "bpf",
        action,
        normalization: SensorNormalization {
            event_id: EVENT_ID_NETWORK_CONNECT,
            action_code,
        },
        pid: None,
        timestamp: event_time,
        source_seq: None,
        process_start_key: None,
        parent_process_start_key: None,
        payload: RawPayload::Network(NetworkConnectionFields {
            destination_ip: Some(packet.dst_ip.to_string()),
            source_ip: Some(packet.src_ip.to_string()),
            destination_port: Some(dst_port.to_string()),
            source_port: Some(src_port.to_string()),
            process_id: None,
            image: None,
            user: None,
            destination_hostname: None,
            protocol: Some("udp".to_string()),
            initiated: None,
            http: None,
        }),
    }
}

/// Build a DNS-query event from a packet destined to port 53.
///
/// Handles UDP queries directly and DNS-over-TCP by skipping the 2-byte length
/// prefix. Responses are rejected by the shared parser (QR bit).
pub(super) fn build_dns_event(packet: &ParsedPacket, event_time: SystemTime) -> Option<RawEvent> {
    let (dst_port, dns_payload) = match &packet.transport {
        Transport::Udp {
            dst_port, payload, ..
        } => (*dst_port, *payload),
        Transport::Tcp {
            dst_port, payload, ..
        } => (*dst_port, payload.get(2..)?),
    };
    if dst_port != DNS_PORT {
        return None;
    }

    let (query_name, qtype) = crate::sensor::dns::parse_question(dns_payload)?;

    Some(RawEvent {
        process_name: None,
        provenance: Default::default(),
        platform: Platform::MacOS,
        provider: "bpf",
        action: SensorAction::Query,
        normalization: SensorNormalization {
            event_id: EVENT_ID_DNS_QUERY,
            action_code: 0,
        },
        pid: None,
        timestamp: event_time,
        source_seq: None,
        process_start_key: None,
        parent_process_start_key: None,
        payload: RawPayload::Dns(DnsQueryFields {
            query_truncated: None,
            user: None,
            query_name: Some(query_name),
            query_results: None,
            record_type: crate::sensor::dns::record_type_name(qtype).map(str::to_string),
            query_status: None,
            process_id: None,
            image: None,
        }),
    })
}

/// Queue a decoded event, accounting for a drop rather than blocking.
///
/// The capture loop reads a fixed-size kernel buffer, so blocking here would
/// overflow that buffer instead. Overflow is shed and counted — see
/// [`crate::telemetry`].
fn try_send(tx: &Sender<RawEvent>, event: RawEvent) {
    let _ = crate::telemetry::try_send_sensor_event(tx, event);
}

fn read_u32(buf: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]])
}

fn read_u16(buf: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([buf[at], buf[at + 1]])
}

/// Round up to the next `BPF_ALIGNMENT` (4-byte) boundary.
pub(super) fn bpf_word_align(value: usize) -> usize {
    (value + 3) & !3
}
