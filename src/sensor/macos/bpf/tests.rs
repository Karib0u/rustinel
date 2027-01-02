use std::time::SystemTime;

use crate::models::event_actions::{NETWORK_UDP_RECEIVE_CODE, NETWORK_UDP_SEND_CODE};
use crate::sensor::macos::socket;
use crate::sensor::packet::{
    self, ParsedPacket, Transport, DLT_EN10MB, DLT_NULL, DLT_RAW, TCP_FLAG_ACK, TCP_FLAG_SYN,
};
use crate::sensor::udp_flows::UdpDirection;
use crate::sensor::{RawPayload, SensorAction};

use super::device::filter_for_link_type;
use super::dispatch::{
    bpf_word_align, build_dns_event, build_network_event, classify_udp_direction,
    enqueue_attribution, for_each_packet, handle_packet, packet_flow, run_attribution_worker,
    AttributionJob, BH_CAPLEN_OFFSET, BH_HDRLEN_OFFSET, DNS_PORT, EVENT_ID_DNS_QUERY,
    EVENT_ID_NETWORK_CONNECT,
};
use super::*;

/// Build a bpf record (20-byte header + payload) padded to word alignment.
fn bpf_record(payload: &[u8]) -> Vec<u8> {
    let hdrlen: u16 = 18;
    let caplen = payload.len() as u32;
    let mut record = vec![0u8; hdrlen as usize];
    record[BH_CAPLEN_OFFSET..BH_CAPLEN_OFFSET + 4].copy_from_slice(&caplen.to_ne_bytes());
    record[BH_HDRLEN_OFFSET..BH_HDRLEN_OFFSET + 2].copy_from_slice(&hdrlen.to_ne_bytes());
    record.extend_from_slice(payload);
    record.resize(bpf_word_align(hdrlen as usize + payload.len()), 0);
    record
}

fn names(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

#[test]
fn plan_reconcile_starts_new_and_stops_removed_interfaces() {
    let (start, stop) = plan_reconcile(&names(&["en0", "en1"]), &names(&["en0", "utun3"]));
    assert_eq!(start, vec!["en1".to_string()]);
    assert_eq!(stop, vec!["utun3".to_string()]);

    let (start, stop) = plan_reconcile(&names(&["en0"]), &names(&["en0"]));
    assert!(start.is_empty() && stop.is_empty());
}

#[test]
fn restart_delay_doubles_and_is_capped() {
    let delays: Vec<u64> = (1..=8).map(|n| restart_delay(n).as_secs()).collect();
    assert_eq!(delays, vec![1, 2, 4, 8, 16, 32, 60, 60]);
    assert_eq!(restart_delay(u32::MAX), RESTART_BACKOFF_MAX);
}

#[test]
fn failure_count_resets_after_a_stable_run() {
    assert_eq!(next_failure_count(3, Duration::from_secs(1)), 4);
    assert_eq!(next_failure_count(3, STABLE_UPTIME), 1);
    assert_eq!(next_failure_count(u32::MAX, Duration::ZERO), u32::MAX);
}

fn supervisor() -> Supervisor {
    let (tx, _rx) = tokio::sync::mpsc::channel(1);
    let (attribution_tx, _attribution_rx) = std::sync::mpsc::sync_channel(1);
    Supervisor::new(
        tx,
        attribution_tx,
        Default::default(),
        Arc::default(),
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        Arc::new(Mutex::new(UdpFlowLimiter::new_nanos())),
    )
}

#[test]
fn failed_open_backs_off_and_reports_persistent_failure() {
    let name = "nonexistent-bpf-test0";
    let mut supervisor = supervisor();
    let desired = names(&[name]);
    let mut now = Instant::now();
    for failures in 1..=PERSISTENT_FAILURE_THRESHOLD {
        supervisor.reconcile(&desired, now);
        assert!(!supervisor.has_workers());
        assert_eq!(supervisor.retries[name].failures, failures);
        // Inside the backoff window no new attempt is made.
        supervisor.reconcile(&desired, now);
        assert_eq!(supervisor.retries[name].failures, failures);
        now += restart_delay(failures);
    }
    let collectors = supervisor.collectors.lock().unwrap();
    let entry = &collectors.bpf.as_ref().unwrap().interfaces[name];
    assert!(!entry.active);
    assert!(entry
        .error
        .as_deref()
        .unwrap()
        .starts_with("persistent failure: "));
    drop(collectors);

    // The interface disappearing clears its retry state and telemetry.
    supervisor.reconcile(&BTreeSet::new(), now);
    assert!(supervisor.retries.is_empty());
    let collectors = supervisor.collectors.lock().unwrap();
    assert!(!collectors
        .bpf
        .as_ref()
        .unwrap()
        .interfaces
        .contains_key(name));
}

#[test]
fn bpf_filter_accepts_and_ends_with_a_drop() {
    // BPF_RET | BPF_K: a terminating return with an immediate operand.
    const BPF_RET_K: u16 = 0x0006;
    for link_type in [DLT_EN10MB, DLT_NULL, DLT_RAW] {
        let filter = filter_for_link_type(link_type)
            .unwrap_or_else(|| panic!("missing BPF filter for link type {link_type}"));
        let last = filter.last().expect("filter program is not empty");
        // The program must end by dropping non-matching frames (return 0)...
        assert_eq!(last.code, BPF_RET_K);
        assert_eq!(last.k, 0);
        // ...and must contain at least one accepting return (non-zero length).
        assert!(filter
            .iter()
            .any(|insn| insn.code == BPF_RET_K && insn.k > 0));
    }
}

#[test]
fn for_each_packet_yields_each_record() {
    let mut buf = bpf_record(&[1, 2, 3]);
    buf.extend(bpf_record(&[9, 8, 7, 6, 5]));

    let mut packets: Vec<Vec<u8>> = Vec::new();
    for_each_packet(&buf, |_event_time, packet, _wire_len| {
        packets.push(packet.to_vec())
    });

    assert_eq!(packets, vec![vec![1, 2, 3], vec![9, 8, 7, 6, 5]]);
}

#[test]
fn for_each_packet_reads_the_native_bpf_timestamp() {
    let mut record = bpf_record(&[1, 2, 3]);
    record[0..4].copy_from_slice(&1_700_000_000u32.to_ne_bytes());
    record[4..8].copy_from_slice(&123_456u32.to_ne_bytes());

    let mut timestamps = Vec::new();
    for_each_packet(&record, |event_time, _packet, _wire_len| {
        timestamps.push(event_time)
    });

    assert_eq!(
        timestamps,
        vec![SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_000)]
    );
}

#[test]
fn for_each_packet_ignores_trailing_partial_header() {
    let mut buf = bpf_record(&[1, 2, 3, 4]);
    buf.extend_from_slice(&[0u8; 5]); // shorter than a header

    let mut count = 0;
    for_each_packet(&buf, |_event_time, _packet, _wire_len| count += 1);
    assert_eq!(count, 1);
}

#[test]
fn for_each_packet_stops_on_truncated_capture() {
    let mut buf = vec![0u8; 18];
    // Claim a 100-byte capture that the buffer cannot satisfy.
    buf[BH_CAPLEN_OFFSET..BH_CAPLEN_OFFSET + 4].copy_from_slice(&100u32.to_ne_bytes());
    buf[BH_HDRLEN_OFFSET..BH_HDRLEN_OFFSET + 2].copy_from_slice(&18u16.to_ne_bytes());

    let mut count = 0;
    for_each_packet(&buf, |_event_time, _packet, _wire_len| count += 1);
    assert_eq!(count, 0);
}

#[test]
fn bpf_word_align_rounds_up_to_four() {
    assert_eq!(bpf_word_align(0), 0);
    assert_eq!(bpf_word_align(1), 4);
    assert_eq!(bpf_word_align(18), 20);
    assert_eq!(bpf_word_align(20), 20);
}

fn tcp_packet(flags: u8) -> ParsedPacket<'static> {
    ParsedPacket {
        src_ip: "10.0.0.5".parse().unwrap(),
        dst_ip: "93.184.216.34".parse().unwrap(),
        transport: Transport::Tcp {
            src_port: 51324,
            dst_port: 443,
            seq: 0,
            flags,
            payload: &[],
        },
    }
}

#[test]
fn build_network_event_emits_on_syn() {
    let event = build_network_event(&tcp_packet(TCP_FLAG_SYN), SystemTime::UNIX_EPOCH)
        .expect("syn should emit");
    assert_eq!(event.provider, "bpf");
    assert_eq!(event.action, SensorAction::Connect);
    assert_eq!(event.normalization.event_id, EVENT_ID_NETWORK_CONNECT);
    match event.payload {
        RawPayload::Network(fields) => {
            assert_eq!(fields.destination_ip.as_deref(), Some("93.184.216.34"));
            assert_eq!(fields.source_ip.as_deref(), Some("10.0.0.5"));
            assert_eq!(fields.destination_port.as_deref(), Some("443"));
            assert_eq!(fields.protocol.as_deref(), Some("tcp"));
        }
        other => panic!("unexpected payload: {other:?}"),
    }
}

#[test]
fn build_network_event_ignores_syn_ack_and_established() {
    assert!(build_network_event(
        &tcp_packet(TCP_FLAG_SYN | TCP_FLAG_ACK),
        SystemTime::UNIX_EPOCH,
    )
    .is_none());
    assert!(build_network_event(&tcp_packet(TCP_FLAG_ACK), SystemTime::UNIX_EPOCH).is_none());
}

#[test]
fn enqueue_attribution_emits_unattributed_when_worker_saturated() {
    // A rendezvous channel with no worker receiving: try_send always reports
    // the queue full, so the capture thread must emit the event itself
    // rather than block or drop it.
    let (attribution_tx, _attribution_rx) = std::sync::mpsc::sync_channel::<AttributionJob>(0);
    let (tx, mut rx) = tokio::sync::mpsc::channel::<RawEvent>(8);

    let event = build_network_event(&tcp_packet(TCP_FLAG_SYN), SystemTime::UNIX_EPOCH)
        .expect("syn should emit");
    enqueue_attribution(
        &attribution_tx,
        &tx,
        event,
        packet_flow(&tcp_packet(TCP_FLAG_SYN)),
    );

    let received = rx
        .try_recv()
        .expect("event should still reach the pipeline");
    assert!(received.pid.is_none(), "event should be unattributed");
    match received.payload {
        RawPayload::Network(fields) => assert!(fields.process_id.is_none()),
        other => panic!("unexpected payload: {other:?}"),
    }
}

#[test]
fn packet_flow_distinguishes_tcp_and_udp() {
    let tcp = packet_flow(&tcp_packet(TCP_FLAG_SYN));
    assert_eq!(tcp.protocol, socket::Protocol::Tcp);
    assert_eq!((tcp.local_port, tcp.remote_port), (51324, 443));
    let udp = packet_flow(&udp_packet(DNS_PORT, vec![]));
    assert_eq!(udp.protocol, socket::Protocol::Udp);
    assert_eq!((udp.local_port, udp.remote_port), (51324, DNS_PORT));
}

/// Minimal single-question DNS query payload for `name` with the given qtype.
fn dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut payload = vec![0u8; 12];
    payload[5] = 1; // qdcount = 1
    for label in name.split('.') {
        payload.push(label.len() as u8);
        payload.extend_from_slice(label.as_bytes());
    }
    payload.push(0);
    payload.extend_from_slice(&qtype.to_be_bytes());
    payload.extend_from_slice(&1u16.to_be_bytes()); // qclass = IN
    payload
}

fn udp_packet(dst_port: u16, payload: Vec<u8>) -> ParsedPacket<'static> {
    ParsedPacket {
        src_ip: "10.0.0.5".parse().unwrap(),
        dst_ip: "1.1.1.1".parse().unwrap(),
        transport: Transport::Udp {
            src_port: 51324,
            dst_port,
            payload: Box::leak(payload.into_boxed_slice()),
        },
    }
}

#[test]
fn build_dns_event_maps_udp_query() {
    let event = build_dns_event(
        &udp_packet(DNS_PORT, dns_query("sub.example.test", 28)),
        SystemTime::UNIX_EPOCH,
    )
    .expect("dns query should emit");
    assert_eq!(event.provider, "bpf");
    assert_eq!(event.action, SensorAction::Query);
    assert_eq!(event.normalization.event_id, EVENT_ID_DNS_QUERY);
    match event.payload {
        RawPayload::Dns(fields) => {
            assert_eq!(fields.query_name.as_deref(), Some("sub.example.test"));
            assert_eq!(fields.record_type.as_deref(), Some("AAAA"));
        }
        other => panic!("unexpected payload: {other:?}"),
    }
}

#[test]
fn build_dns_event_ignores_non_dns_port() {
    assert!(build_dns_event(
        &udp_packet(123, dns_query("example.test", 1)),
        SystemTime::UNIX_EPOCH,
    )
    .is_none());
}

fn test_normalizer() -> crate::normalizer::Normalizer {
    use crate::state::HostState;
    crate::normalizer::Normalizer::new(Arc::new(HostState::default()))
}

#[test]
fn macos_dns_query_matches_product_macos_sigma_rule() {
    use crate::engine::Engine;
    use crate::sensor::Platform;

    let tempdir = tempfile::tempdir().expect("create sigma tempdir");
    let rules_dir = tempdir.path().join("sigma");
    std::fs::create_dir_all(&rules_dir).expect("create sigma rules dir");
    std::fs::write(
        rules_dir.join("dns.yml"),
        r#"title: macOS DNS QueryName
logsource:
  product: macos
  category: dns_query
detection:
  selection:
    QueryName|endswith: ".example.test"
  condition: selection
level: high
"#,
    )
    .expect("write sigma rule");

    let mut engine = Engine::new_for_platform(Platform::MacOS);
    engine.load_rules(&rules_dir).expect("load sigma rule");

    let event = build_dns_event(
        &udp_packet(DNS_PORT, dns_query("sub.example.test", 1)),
        SystemTime::UNIX_EPOCH,
    )
    .expect("dns event should build");
    let normalized = test_normalizer()
        .normalize(&event)
        .expect("dns event should normalize");
    assert_eq!(normalized.get_field("QueryName"), Some("sub.example.test"));

    let alert = engine
        .check_event(&normalized)
        .into_iter()
        .next()
        .expect("macOS dns Sigma rule should match parsed QueryName");
    assert_eq!(alert.rule_name, "macOS DNS QueryName");
}

#[test]
fn interface_inventory_includes_loopback_once() {
    let interfaces = active_interfaces().expect("getifaddrs");
    assert!(interfaces.contains("lo0"));
}

#[test]
fn framed_dns_records_receive_the_udp_socket_pid_through_the_worker() {
    // Exercise the BPF record reader, link parser, attribution worker, and
    // normalizer without requiring a physical Ethernet adapter.
    for address in ["127.0.0.1", "::1"] {
        let udp = std::net::UdpSocket::bind((address, 0)).unwrap();
        let local = udp.local_addr().unwrap();
        let dns = dns_query("collector.example.test", 1);
        let udp_len = (dns.len() + 8) as u16;
        let (mut ip, ethertype, family) = match local.ip() {
            std::net::IpAddr::V4(address) => {
                let mut ip = vec![0u8; 20];
                ip[0] = 0x45;
                ip[2..4].copy_from_slice(&(20 + udp_len).to_be_bytes());
                ip[8] = 64;
                ip[9] = 17;
                ip[12..16].copy_from_slice(&address.octets());
                ip[16..20].copy_from_slice(&address.octets());
                (ip, 0x0800u16, 2u32)
            }
            std::net::IpAddr::V6(address) => {
                let mut ip = vec![0u8; 40];
                ip[0] = 0x60;
                ip[4..6].copy_from_slice(&udp_len.to_be_bytes());
                ip[6] = 17;
                ip[7] = 64;
                ip[8..24].copy_from_slice(&address.octets());
                ip[24..40].copy_from_slice(&address.octets());
                (ip, 0x86ddu16, 30u32)
            }
        };
        ip.extend_from_slice(&local.port().to_be_bytes());
        ip.extend_from_slice(&53u16.to_be_bytes());
        ip.extend_from_slice(&udp_len.to_be_bytes());
        // Checksums are intentionally omitted: this tests decoding a
        // captured buffer, not injecting packets onto a network.
        ip.extend_from_slice(&[0, 0]);
        ip.extend_from_slice(&dns);
        let mut ethernet = vec![0u8; 12];
        ethernet.extend_from_slice(&ethertype.to_be_bytes());
        ethernet.extend_from_slice(&ip);
        let mut vlan = vec![0u8; 12];
        vlan.extend_from_slice(&0x8100u16.to_be_bytes());
        vlan.extend_from_slice(&7u16.to_be_bytes());
        vlan.extend_from_slice(&ethertype.to_be_bytes());
        vlan.extend_from_slice(&ip);
        let mut null = family.to_ne_bytes().to_vec();
        null.extend_from_slice(&ip);
        let mut loop_frame = family.to_be_bytes().to_vec();
        loop_frame.extend_from_slice(&ip);
        for (dlt, frame) in [
            (packet::DLT_RAW, ip),
            (packet::DLT_EN10MB, ethernet),
            (packet::DLT_EN10MB, vlan),
            (packet::DLT_NULL, null),
            (packet::DLT_LOOP, loop_frame),
        ] {
            let mut record = vec![0u8; 20];
            record[BH_CAPLEN_OFFSET..BH_CAPLEN_OFFSET + 4]
                .copy_from_slice(&(frame.len() as u32).to_ne_bytes());
            record[BH_HDRLEN_OFFSET..BH_HDRLEN_OFFSET + 2].copy_from_slice(&20u16.to_ne_bytes());
            record.extend_from_slice(&frame);
            // Under parallel load, a best-effort libproc scan can miss
            // this still-open socket. Retry the whole path with a fresh
            // worker inventory; a wrong PID or extra event still fails
            // immediately, and missing attribution fails at the deadline.
            let deadline = Instant::now() + Duration::from_secs(5);
            let (udp_event, dns_event) = loop {
                let (tx, mut rx) = tokio::sync::mpsc::channel(8);
                let (attribution_tx, attribution_rx) = std::sync::mpsc::sync_channel(8);
                let health = crate::telemetry::NetworkInspectionHealth::default();
                let flow_pids: FlowPidCache = Default::default();
                let local_ips: LocalIpSet = Arc::new(RwLock::new(HashSet::from([local.ip()])));
                let udp_limiter: SharedUdpFlowLimiter =
                    Arc::new(Mutex::new(UdpFlowLimiter::new_nanos()));
                let udp_flows = crate::telemetry::MacosUdpFlowCounters::default();
                for_each_packet(&record, |time, packet, wire_len| {
                    handle_packet(
                        dlt,
                        time,
                        packet,
                        wire_len,
                        &tx,
                        &attribution_tx,
                        None,
                        &health,
                        &flow_pids,
                        &local_ips,
                        &udp_limiter,
                        &udp_flows,
                    )
                });
                drop(attribution_tx);
                run_attribution_worker(attribution_rx, tx, flow_pids);
                let mut udp_ev = None;
                let mut dns_ev = None;
                while let Ok(ev) = rx.try_recv() {
                    match &ev.payload {
                        RawPayload::Network(_) => {
                            assert!(udp_ev.is_none(), "one UDP network event per record");
                            udp_ev = Some(ev);
                        }
                        RawPayload::Dns(_) => {
                            assert!(dns_ev.is_none(), "one DNS event per record");
                            dns_ev = Some(ev);
                        }
                        other => panic!("unexpected payload: {other:?}"),
                    }
                }
                let udp_ev = udp_ev.expect("UDP network event forwarded");
                let dns_ev = dns_ev.expect("DNS event forwarded");
                if (udp_ev.pid.is_some() && dns_ev.pid.is_some()) || Instant::now() >= deadline {
                    break (udp_ev, dns_ev);
                }
                std::thread::sleep(Duration::from_millis(25));
            };
            assert_eq!(
                udp_event.pid,
                Some(std::process::id()),
                "UDP {address}, DLT {dlt}"
            );
            assert_eq!(udp_event.action, SensorAction::UdpSend);
            assert_eq!(
                dns_event.pid,
                Some(std::process::id()),
                "DNS {address}, DLT {dlt}"
            );
            let normalized = test_normalizer()
                .normalize(&dns_event)
                .expect("DNS normalizes");
            assert_eq!(
                normalized.get_field("QueryName"),
                Some("collector.example.test")
            );
            let pid = std::process::id().to_string();
            assert_eq!(normalized.get_field("ProcessId"), Some(pid.as_str()));
            assert!(
                normalized.get_field("Image").is_some(),
                "socket owner image is exposed"
            );
        }
    }
}

fn ethernet_udp_frame(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (payload.len() + 8) as u16;
    let (mut ip, ethertype) = match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut ip = vec![0u8; 20];
            ip[0] = 0x45;
            ip[2..4].copy_from_slice(&(20 + udp_len).to_be_bytes());
            ip[8] = 64;
            ip[9] = 17;
            ip[12..16].copy_from_slice(&s.octets());
            ip[16..20].copy_from_slice(&d.octets());
            (ip, 0x0800u16)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut ip = vec![0u8; 40];
            ip[0] = 0x60;
            ip[4..6].copy_from_slice(&udp_len.to_be_bytes());
            ip[6] = 17;
            ip[7] = 64;
            ip[8..24].copy_from_slice(&s.octets());
            ip[24..40].copy_from_slice(&d.octets());
            (ip, 0x86ddu16)
        }
        _ => panic!("mismatched IP families"),
    };
    ip.extend_from_slice(&src_port.to_be_bytes());
    ip.extend_from_slice(&dst_port.to_be_bytes());
    ip.extend_from_slice(&udp_len.to_be_bytes());
    ip.extend_from_slice(&[0, 0]);
    ip.extend_from_slice(payload);

    let mut ethernet = vec![0u8; 12];
    ethernet.extend_from_slice(&ethertype.to_be_bytes());
    ethernet.extend_from_slice(&ip);
    ethernet
}

#[test]
fn normalize_bsd_ipv6_strips_link_local_scope_id_only() {
    // fe80:0004::1 -> fe80::1
    let mut link_local = [0u8; 16];
    link_local[0] = 0xfe;
    link_local[1] = 0x80;
    link_local[2] = 0x00;
    link_local[3] = 0x04;
    link_local[15] = 0x01;
    assert_eq!(
        normalize_bsd_ipv6_octets(link_local),
        "fe80::1".parse::<Ipv6Addr>().unwrap()
    );

    // Global unicast 2001:0db8::1 is untouched.
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    assert_eq!(normalize_bsd_ipv6_octets(global.octets()), global);
}

#[test]
fn udp_direction_classifies_ipv4_ipv6_send_receive_loopback_and_unmatched() {
    let local_v4: IpAddr = "192.168.1.10".parse().unwrap();
    let remote_v4: IpAddr = "198.51.100.20".parse().unwrap();
    let local_v6: IpAddr = "2001:db8::10".parse().unwrap();
    let remote_v6: IpAddr = "2001:db8::20".parse().unwrap();
    let loopback: IpAddr = "127.0.0.1".parse().unwrap();
    let local_ips = HashSet::from([local_v4, local_v6, loopback]);

    assert_eq!(
        classify_udp_direction(&local_ips, local_v4, remote_v4),
        Some(UdpDirection::Send)
    );
    assert_eq!(
        classify_udp_direction(&local_ips, remote_v4, local_v4),
        Some(UdpDirection::Receive)
    );
    assert_eq!(
        classify_udp_direction(&local_ips, local_v6, remote_v6),
        Some(UdpDirection::Send)
    );
    assert_eq!(
        classify_udp_direction(&local_ips, remote_v6, local_v6),
        Some(UdpDirection::Receive)
    );
    // Loopback / host-to-self resolves to Send.
    assert_eq!(
        classify_udp_direction(&local_ips, loopback, loopback),
        Some(UdpDirection::Send)
    );
    // Neighbor multicast/broadcast with neither endpoint local is ignored.
    assert_eq!(
        classify_udp_direction(
            &local_ips,
            "192.168.1.99".parse().unwrap(),
            "224.0.0.251".parse().unwrap()
        ),
        None
    );
}

#[test]
fn udp_send_and_receive_normalize_and_serialize_ecs_correctly() {
    use crate::models::ecs::EcsAlert;
    use crate::models::{Alert, AlertSeverity, DetectionEngine};

    let local_v4: IpAddr = "10.0.0.5".parse().unwrap();
    let remote_v4: IpAddr = "198.51.100.42".parse().unwrap();
    let local_v6: IpAddr = "2001:db8::5".parse().unwrap();
    let remote_v6: IpAddr = "2001:db8::42".parse().unwrap();
    let local_ips: LocalIpSet = Arc::new(RwLock::new(HashSet::from([local_v4, local_v6])));
    let udp_limiter: SharedUdpFlowLimiter = Arc::new(Mutex::new(UdpFlowLimiter::new_nanos()));
    let udp_flows = crate::telemetry::MacosUdpFlowCounters::default();
    let health = crate::telemetry::NetworkInspectionHealth::default();
    let flow_pids: FlowPidCache = Default::default();
    let (tx, _rx) = tokio::sync::mpsc::channel(16);
    let (attribution_tx, attribution_rx) = std::sync::mpsc::sync_channel(16);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    let cases = [
        (
            local_v4,
            remote_v4,
            51234,
            443,
            SensorAction::UdpSend,
            NETWORK_UDP_SEND_CODE,
            "network-udp-send",
            "egress",
            local_v4,
            51234,
            remote_v4,
            443,
        ),
        (
            remote_v4,
            local_v4,
            5353,
            51234,
            SensorAction::UdpReceive,
            NETWORK_UDP_RECEIVE_CODE,
            "network-udp-receive",
            "ingress",
            local_v4,
            51234,
            remote_v4,
            5353,
        ),
        (
            local_v6,
            remote_v6,
            60000,
            4444,
            SensorAction::UdpSend,
            NETWORK_UDP_SEND_CODE,
            "network-udp-send",
            "egress",
            local_v6,
            60000,
            remote_v6,
            4444,
        ),
        (
            remote_v6,
            local_v6,
            4444,
            60000,
            SensorAction::UdpReceive,
            NETWORK_UDP_RECEIVE_CODE,
            "network-udp-receive",
            "ingress",
            local_v6,
            60000,
            remote_v6,
            4444,
        ),
    ];

    for (
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        expected_action,
        expected_code,
        expected_ecs_action,
        expected_direction,
        expected_flow_local_ip,
        expected_flow_local_port,
        expected_flow_remote_ip,
        expected_flow_remote_port,
    ) in cases
    {
        let frame = ethernet_udp_frame(src_ip, dst_ip, src_port, dst_port, b"hello");
        handle_packet(
            DLT_EN10MB,
            t0,
            &frame,
            frame.len(),
            &tx,
            &attribution_tx,
            None,
            &health,
            &flow_pids,
            &local_ips,
            &udp_limiter,
            &udp_flows,
        );

        let job = attribution_rx
            .try_recv()
            .expect("UDP event queued for attribution");
        assert_eq!(job.flow.protocol, socket::Protocol::Udp);
        assert_eq!(job.flow.local_ip, expected_flow_local_ip);
        assert_eq!(job.flow.local_port, expected_flow_local_port);
        assert_eq!(job.flow.remote_ip, expected_flow_remote_ip);
        assert_eq!(job.flow.remote_port, expected_flow_remote_port);

        let event = job.event;
        assert_eq!(event.action, expected_action);
        assert_eq!(event.normalization.event_id, EVENT_ID_NETWORK_CONNECT);
        assert_eq!(event.normalization.action_code, expected_code);

        let normalized = test_normalizer()
            .normalize(&event)
            .expect("UDP event normalizes");
        assert_eq!(normalized.get_field("Protocol"), Some("udp"));
        assert_eq!(normalized.get_field("Initiated"), None);
        assert_eq!(normalized.get_field("Action"), Some(expected_ecs_action));
        assert_eq!(
            normalized.get_field("SourceIp"),
            Some(src_ip.to_string().as_str())
        );
        assert_eq!(
            normalized.get_field("DestinationIp"),
            Some(dst_ip.to_string().as_str())
        );
        assert_eq!(
            normalized.get_field("SourcePort"),
            Some(src_port.to_string().as_str())
        );
        assert_eq!(
            normalized.get_field("DestinationPort"),
            Some(dst_port.to_string().as_str())
        );

        let alert = Alert {
            severity: AlertSeverity::Low,
            rule_name: "macOS UDP Flow".to_string(),
            rule_description: None,
            rule_id: None,
            sigma_metadata: None,
            engine: DetectionEngine::Sigma,
            event: normalized,
            match_details: None,
        };
        let ecs = EcsAlert::from(&alert);
        assert_eq!(ecs.event_action.as_deref(), Some(expected_ecs_action));
        assert_eq!(ecs.event_type, vec!["protocol".to_string()]);
        assert_eq!(ecs.network_transport.as_deref(), Some("udp"));
        assert_eq!(ecs.network_direction.as_deref(), Some(expected_direction));
    }

    let snap = udp_flows.snapshot().expect("UDP snapshot populated");
    assert_eq!(snap.packets_received, 4);
    assert_eq!(snap.events_emitted, 4);
    assert_eq!(snap.deduplicated, 0);
    assert_eq!(snap.rate_limited, 0);
    assert_eq!(snap.unmatched_direction, 0);
}

#[test]
fn high_rate_udp_burst_avoids_attribution_storm_and_reconciles_counters() {
    let local_ip: IpAddr = "10.0.0.5".parse().unwrap();
    let remote_ip: IpAddr = "198.51.100.1".parse().unwrap();
    let neighbor_ip: IpAddr = "10.0.0.99".parse().unwrap();
    let mcast_ip: IpAddr = "224.0.0.251".parse().unwrap();

    let local_ips: LocalIpSet = Arc::new(RwLock::new(HashSet::from([local_ip])));
    let udp_limiter: SharedUdpFlowLimiter = Arc::new(Mutex::new(UdpFlowLimiter::new_nanos()));
    let udp_flows = crate::telemetry::MacosUdpFlowCounters::default();
    let health = crate::telemetry::NetworkInspectionHealth::default();
    let flow_pids: FlowPidCache = Default::default();
    let (tx, mut rx) = tokio::sync::mpsc::channel(256);
    // Channel capacity larger than the 128/s cap so we can count exact
    // attribution jobs enqueued without shedding.
    let (attribution_tx, attribution_rx) = std::sync::mpsc::sync_channel(512);
    let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    // 1. 20,000 repeated datagrams on the same QUIC-like 4-tuple within 1s:
    //    must emit 1 event, deduplicate 19,999, and queue only 1 attribution job.
    let repeated_frame = ethernet_udp_frame(local_ip, remote_ip, 55000, 443, b"quic");
    for i in 0..20_000u64 {
        handle_packet(
            DLT_EN10MB,
            t0 + Duration::from_micros(i * 10),
            &repeated_frame,
            repeated_frame.len(),
            &tx,
            &attribution_tx,
            None,
            &health,
            &flow_pids,
            &local_ips,
            &udp_limiter,
            &udp_flows,
        );
    }

    // 2. 500 novel-port flows within the same 1s window:
    //    127 more admitted (128 total in the 1s window), 373 rate-limited.
    for port in 10_000..10_500u16 {
        let novel_frame = ethernet_udp_frame(local_ip, remote_ip, port, 443, b"scan");
        handle_packet(
            DLT_EN10MB,
            t0 + Duration::from_millis(500),
            &novel_frame,
            novel_frame.len(),
            &tx,
            &attribution_tx,
            None,
            &health,
            &flow_pids,
            &local_ips,
            &udp_limiter,
            &udp_flows,
        );
    }

    // 3. 50 neighbor multicast packets not involving any local host IP:
    //    ignored as unmatched_direction before the limiter.
    let mcast_frame = ethernet_udp_frame(neighbor_ip, mcast_ip, 5353, 5353, b"mdns");
    for _ in 0..50 {
        handle_packet(
            DLT_EN10MB,
            t0 + Duration::from_millis(600),
            &mcast_frame,
            mcast_frame.len(),
            &tx,
            &attribution_tx,
            None,
            &health,
            &flow_pids,
            &local_ips,
            &udp_limiter,
            &udp_flows,
        );
    }

    let mut queued_jobs = 0u64;
    while attribution_rx.try_recv().is_ok() {
        queued_jobs += 1;
    }
    assert!(rx.try_recv().is_err(), "no overflow bypass occurred");
    assert_eq!(
        queued_jobs, 128,
        "20,550 UDP packets must trigger at most 128 attribution jobs in 1s"
    );

    let snap = udp_flows.snapshot().expect("UDP snapshot populated");
    assert_eq!(snap.packets_received, 20_550);
    assert_eq!(snap.events_emitted, 128);
    assert_eq!(snap.deduplicated, 19_999);
    assert_eq!(snap.rate_limited, 373);
    assert_eq!(snap.unmatched_direction, 50);
    assert_eq!(snap.tracked_flows, 128);
    assert_eq!(snap.max_tracked_flows, 128);
    assert_eq!(
        snap.packets_received,
        snap.events_emitted + snap.deduplicated + snap.rate_limited + snap.unmatched_direction,
        "UDP flow counters must reconcile exactly"
    );
}

/// Run alone as root. The override can include a nonexistent interface to
/// verify that its failure does not stop loopback capture.
fn interface_status(
    supervisor: &Supervisor,
    name: &str,
) -> Option<crate::telemetry::BpfInterfaceSnapshot> {
    let collectors = supervisor.collectors.lock().unwrap();
    collectors.bpf.as_ref()?.interfaces.get(name).cloned()
}

#[test]
#[ignore = "requires root and BPF access"]
fn live_supervisor_restarts_isolates_and_removes_workers() {
    let mut supervisor = supervisor();
    let mut now = Instant::now();

    // A bogus interface fails without disturbing healthy loopback capture.
    supervisor.reconcile(&names(&["lo0", "nonexistent-bpf-live0"]), now);
    assert!(interface_status(&supervisor, "lo0").unwrap().active);
    assert!(
        !interface_status(&supervisor, "nonexistent-bpf-live0")
            .unwrap()
            .active
    );

    // Kill the lo0 worker: it is reaped, then restarted after the backoff.
    supervisor.workers["lo0"].stop.store(true, Ordering::SeqCst);
    while !supervisor.workers["lo0"].handle.is_finished() {
        std::thread::sleep(Duration::from_millis(50));
    }
    now += Duration::from_secs(1);
    supervisor.reconcile(&names(&["lo0"]), now);
    assert!(!supervisor.has_workers());
    assert!(!interface_status(&supervisor, "lo0").unwrap().active);
    now += restart_delay(1);
    supervisor.reconcile(&names(&["lo0"]), now);
    let lo0 = interface_status(&supervisor, "lo0").unwrap();
    assert!(lo0.active && lo0.error.is_none());
    assert_eq!(lo0.restarts, 1);

    // Removing the interface stops the worker and clears its status.
    supervisor.reconcile(&BTreeSet::new(), now);
    assert!(!supervisor.has_workers());
    assert!(interface_status(&supervisor, "lo0").is_none());
}

#[test]
#[ignore = "requires root, BPF access, and an available loopback UDP port 53"]
fn live_bpf_capture_attributes_dns() {
    let _server = std::net::UdpSocket::bind("127.0.0.1:53").expect("reserve local DNS test port");
    let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(8192);
    let sensor = BpfSensor::new();
    if let Err(error) = sensor.start(tx) {
        sensor.shutdown();
        panic!("could not start BPF capture: {error}");
    }
    let query_name = format!("collector-{}.invalid", std::process::id());
    let query = dns_query(&query_name, 1);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut found = false;
    while Instant::now() < deadline && !found {
        if client.send_to(&query, "127.0.0.1:53").is_err() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
        while let Ok(event) = rx.try_recv() {
            if let RawPayload::Dns(fields) = event.payload {
                found |= fields.query_name.as_deref() == Some(query_name.as_str())
                    && event.pid == Some(std::process::id())
                    && fields.process_id == Some(std::process::id().to_string());
            }
        }
    }
    let collectors = crate::telemetry::macos::snapshot(&sensor.collectors);
    sensor.shutdown();
    let bpf = collectors.unwrap().bpf.unwrap();
    println!("BPF live interfaces: {:?}", bpf.interfaces);
    assert!(bpf.interfaces["lo0"].active);
    assert_eq!(
        bpf.kernel_dropped,
        bpf.interfaces
            .values()
            .map(|i| i.kernel_dropped)
            .sum::<u64>()
    );
    assert!(
        found,
        "the captured DNS query should carry this process's PID"
    );
}
