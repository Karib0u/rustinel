use std::time::Duration;

use super::super::tls::tests as wire;
use super::stream::Flow;
use super::*;
use crate::sensor::packet::{DLT_RAW, TCP_FLAG_ACK, TCP_FLAG_RST, TCP_FLAG_SYN};
use crate::sensor::stream::{PacketFrame, SocketId, StreamAction, StreamChunk};

const CLIENT: Endpoint = (IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)), 50_000);
const SERVER: Endpoint = (IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)), 443);

fn segment(from: Endpoint, to: Endpoint, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(source), IpAddr::V4(destination)) = (from.0, to.0) else {
        panic!("test addresses are IPv4");
    };
    let mut packet = vec![0x45, 0];
    packet.extend((40 + payload.len() as u16).to_be_bytes());
    packet.extend([0, 0, 0, 0, 64, 6, 0, 0]);
    packet.extend(source.octets());
    packet.extend(destination.octets());
    packet.extend(from.1.to_be_bytes());
    packet.extend(to.1.to_be_bytes());
    packet.extend(seq.to_be_bytes());
    packet.extend([0; 4]);
    packet.extend([0x50, flags, 0, 0, 0, 0, 0, 0]);
    packet.extend(payload);
    packet
}

fn tls(conversation: &Conversation) -> &tls::Handshake {
    match &conversation.protocol {
        Protocol::Tls(handshake) => handshake,
        other => panic!("not TLS: {other:?}"),
    }
}

struct Harness {
    table: FlowTable,
    out: Vec<Conversation>,
    time: u64,
}

impl Harness {
    fn new(limits: Limits) -> Self {
        Self {
            table: FlowTable::new(limits),
            out: Vec::new(),
            time: 0,
        }
    }

    fn send(&mut self, from: Endpoint, to: Endpoint, seq: u32, flags: u8, payload: &[u8]) {
        self.time += 1;
        let frame = segment(from, to, seq, flags, payload);
        self.table
            .push_frame(self.time, DLT_RAW, &frame, frame.len(), &mut self.out);
    }

    fn open(&mut self, client_seq: u32, server_seq: u32) {
        self.send(CLIENT, SERVER, client_seq, TCP_FLAG_SYN, b"");
        self.send(SERVER, CLIENT, server_seq, TCP_FLAG_SYN | TCP_FLAG_ACK, b"");
    }
}

fn client_stream() -> Vec<u8> {
    wire::record(22, &wire::client_hello("api.example.com"))
}

fn server_stream() -> Vec<u8> {
    wire::record(
        22,
        &wire::server_hello(0x1301, [9; 32], &wire::tls13(0x11ec)),
    )
}

#[test]
fn one_connection_yields_one_handshake_with_its_endpoints() {
    let mut flow = Harness::new(Limits::default());
    flow.open(1_000, 5_000);
    flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
    flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
    flow.send(SERVER, CLIENT, 9_000, TCP_FLAG_ACK, &[0; 1_000]);
    assert_eq!(flow.out.len(), 1);
    assert_eq!((flow.out[0].client, flow.out[0].server), (CLIENT, SERVER));
    assert_eq!(flow.out[0].time_ns, 3, "the time of the ClientHello");
    assert_eq!(tls(&flow.out[0]).group(), Some(0x11ec));
    assert_eq!(flow.table.buffered(), 0);
    flow.table.finish(&mut flow.out);
    assert_eq!(flow.out.len(), 1);
}

#[test]
fn reordered_overlapping_and_wrapping_segments_reassemble() {
    let stream = client_stream();
    let start = u32::MAX - 20;
    let mut flow = Harness::new(Limits::default());
    flow.open(start, 5_000);
    let first = start.wrapping_add(1);
    let at = |offset: usize| first.wrapping_add(offset as u32);
    flow.send(CLIENT, SERVER, at(60), TCP_FLAG_ACK, &stream[60..]);
    flow.send(CLIENT, SERVER, at(10), TCP_FLAG_ACK, &stream[10..70]);
    // A retransmission with other content must not replace what was read.
    flow.send(CLIENT, SERVER, at(0), TCP_FLAG_ACK, &stream[..30]);
    flow.send(CLIENT, SERVER, at(0), TCP_FLAG_ACK, &[0xff; 40]);
    flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
    let client = tls(&flow.out[0]).client.as_ref().expect("client");
    assert_eq!(client.server_name.as_deref(), Some(&b"api.example.com"[..]));
}

#[test]
fn a_refused_or_unanswered_hello_is_still_reported() {
    let mut flow = Harness::new(Limits::default());
    flow.open(1_000, 5_000);
    flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
    flow.send(
        SERVER,
        CLIENT,
        5_001,
        TCP_FLAG_ACK,
        &wire::record(21, &[2, 40]),
    );
    assert_eq!(flow.out.len(), 1);
    assert!(tls(&flow.out[0]).server.is_none());

    flow.open(2_000, 6_000);
    flow.send(CLIENT, SERVER, 2_001, TCP_FLAG_ACK, &client_stream());
    flow.send(SERVER, CLIENT, 6_001, TCP_FLAG_RST, b"");
    assert_eq!(flow.out.len(), 2, "a reused port is a new connection");
}

#[test]
fn a_gap_is_counted_and_never_stitched_over() {
    let stream = client_stream();
    let mut flow = Harness::new(Limits::default());
    flow.open(1_000, 5_000);
    flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &stream[..40]);
    flow.send(CLIENT, SERVER, 1_001 + 54, TCP_FLAG_ACK, &stream[54..]);
    flow.table.finish(&mut flow.out);
    assert!(flow.out.is_empty());
    assert_eq!(flow.table.stats().incomplete, 1);
    assert_eq!(flow.table.buffered(), 0);
}

#[test]
fn other_protocols_are_bypassed_on_their_first_segment() {
    let mut flow = Harness::new(Limits::default());
    flow.open(1_000, 5_000);
    flow.send(
        CLIENT,
        SERVER,
        1_001,
        TCP_FLAG_ACK,
        b"\x00\x00\x00\x2f\xffSMB",
    );
    assert!(flow.table.active.is_empty());
    flow.table.finish(&mut flow.out);
    assert!(flow.out.is_empty());
    assert_eq!(flow.table.stats().incomplete, 0);
}

#[test]
fn protocols_are_recognized_on_any_port_and_from_a_split_start() {
    let mut flow = Harness::new(Limits::default());
    flow.open(1_000, 5_000);
    let request = b"POST /x HTTP/1.1\r\nHost: bad.example.test\r\n\r\n";
    for (at, byte) in request.iter().enumerate() {
        flow.send(CLIENT, SERVER, 1_001 + at as u32, TCP_FLAG_ACK, &[*byte]);
    }
    flow.send(
        SERVER,
        CLIENT,
        5_001,
        TCP_FLAG_ACK,
        b"HTTP/1.1 200 OK\r\n\r\n",
    );
    let Protocol::Http(tx) = &flow.out[0].protocol else {
        panic!("not HTTP");
    };
    let req = tx.request.as_ref().expect("HTTP request");
    assert_eq!(req.host.as_deref(), Some(&b"bad.example.test"[..]));
    assert_eq!(req.method, b"POST");
    assert_eq!(req.uri, b"/x");
    assert_eq!(tx.response.as_ref().map(|r| r.status_code), Some(200));
    assert_eq!(flow.table.stats().http, 1);
    assert_eq!(flow.table.buffered(), 0);
}

#[test]
fn an_ssh_client_is_the_side_that_opened_the_connection() {
    let mut flow = Harness::new(Limits::default());
    flow.open(1_000, 5_000);
    // The server speaks first.
    flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, b"SSH-2.0-server\r\n");
    flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, b"SSH-2.0-client\r\n");
    flow.table.finish(&mut flow.out);
    let Protocol::Ssh(handshake) = &flow.out[0].protocol else {
        panic!("not SSH");
    };
    assert_eq!(flow.out[0].client, CLIENT);
    assert_eq!(handshake.client.software.as_deref(), Some("client"));
    assert_eq!(handshake.server.software.as_deref(), Some("server"));
    assert_eq!(flow.table.stats().incomplete, 1, "no algorithms were seen");
}

fn chunk(generation: u64, action: StreamAction, payload: &[u8]) -> StreamChunk {
    StreamChunk {
        socket: SocketId {
            address: 1,
            generation,
        },
        time_ns: 7,
        local: CLIENT,
        remote: SERVER,
        process: StreamProcess {
            pid: 42,
            start_time: 9,
            uid: Some(0),
        },
        action,
        payload: payload.to_vec(),
    }
}

#[test]
fn a_socket_names_its_process_and_who_opened_the_connection() {
    for initiated in [true, false] {
        let mut table = FlowTable::new(Limits::default());
        let mut out = Vec::new();
        let (hello, answer) = (client_stream(), server_stream());
        let sent = |offset| StreamAction::Sent { offset };
        let received = |offset| StreamAction::Received { offset };
        let first = |offset| {
            if initiated {
                sent(offset)
            } else {
                received(offset)
            }
        };
        let second = |offset| {
            if initiated {
                received(offset)
            } else {
                sent(offset)
            }
        };
        // OpenSSL reads the record header and its body apart.
        table.push_chunk(&chunk(1, first(0), &hello[..5]), &mut out);
        table.push_chunk(&chunk(1, first(5), &hello[5..]), &mut out);
        table.push_chunk(&chunk(1, second(0), &answer), &mut out);
        assert_eq!(out.len(), 1);
        let local = out[0].local.expect("a live conversation");
        assert_eq!(
            (local.initiated, local.process.map(|p| p.pid)),
            (initiated, Some(42))
        );
        let ends = if initiated {
            (CLIENT, SERVER)
        } else {
            (SERVER, CLIENT)
        };
        assert_eq!((out[0].client, out[0].server), ends);

        // The kernel reuses the address for the next socket.
        table.push_chunk(&chunk(1, StreamAction::Closed, b""), &mut out);
        table.push_chunk(&chunk(2, first(0), &hello), &mut out);
        table.push_chunk(&chunk(2, StreamAction::Closed, b""), &mut out);
        assert_eq!(out.len(), 2, "an unanswered hello is reported at close");
        assert!(tls(&out[1]).server.is_none());
        assert_eq!(table.active(), 0);
    }
}

#[test]
fn a_quiet_connection_is_reported_once_and_then_ignored() {
    let mut table = FlowTable::new(Limits::default());
    let mut out = Vec::new();
    let sent = StreamAction::Sent { offset: 0 };
    table.push_chunk(&chunk(1, sent, &client_stream()), &mut out);
    table.expire(7 + 999, Duration::from_nanos(1_000), &mut out);
    assert!(out.is_empty());
    table.expire(7 + 1_000, Duration::from_nanos(1_000), &mut out);
    assert_eq!(out.len(), 1);
    table.push_chunk(
        &chunk(1, StreamAction::Received { offset: 0 }, &server_stream()),
        &mut out,
    );
    table.finish(&mut out);
    assert_eq!(out.len(), 1);
}

#[test]
fn every_ceiling_holds_under_a_flood_of_partial_handshakes() {
    let limits = Limits {
        max_flows: 50,
        max_inspect_bytes: 4_096,
        max_buffered_bytes: 20_000,
    };
    let mut flow = Harness::new(limits);
    // A record that promises more than it delivers.
    let mut partial = vec![22, 3, 1, 0x3f, 0xff];
    partial.resize(3_000, 1);
    for port in 1..=500 {
        let client = (CLIENT.0, port);
        flow.send(client, SERVER, 1, TCP_FLAG_ACK, &partial);
        flow.send(client, SERVER, 8_000, TCP_FLAG_ACK, &partial);
        assert!(flow.table.flows.len() <= limits.max_flows);
        assert!(flow.table.buffered() <= limits.max_buffered_bytes);
        let held: usize = flow
            .table
            .flows
            .values()
            .map(|flow| match flow {
                Flow::Active(active) => active.buffered(),
                Flow::Bypassed(_) => 0,
            })
            .sum();
        assert_eq!(held, flow.table.buffered(), "the running total is exact");
    }
    assert!(flow.table.stats().evicted > 0);
    flow.table.finish(&mut flow.out);
    assert_eq!(flow.table.buffered(), 0);
}

#[test]
fn a_direction_is_given_up_at_its_byte_limit() {
    let mut flow = Harness::new(Limits {
        // Less than the test ClientHello.
        max_inspect_bytes: 60,
        ..Limits::default()
    });
    flow.open(1_000, 5_000);
    flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
    flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
    assert!(flow.table.active.is_empty());
    assert_eq!(flow.table.buffered(), 0);
    assert_eq!(flow.table.stats().incomplete, 1);
}

#[test]
fn live_frames_preserve_process_direction_and_stop_on_truncation() {
    let mut table = FlowTable::new(Limits::default());
    let mut out = Vec::new();
    let proc = StreamProcess {
        pid: 9012,
        start_time: 0,
        uid: None,
    };
    let tx_hello = segment(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
    let rx_answer = segment(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
    table.push_live_frame(
        &PacketFrame {
            time_ns: 10,
            link_type: DLT_RAW,
            wire_len: tx_hello.len(),
            payload: tx_hello,
            process: Some(proc),
            outbound: Some(true),
        },
        &mut out,
    );
    table.push_live_frame(
        &PacketFrame {
            time_ns: 20,
            link_type: DLT_RAW,
            wire_len: rx_answer.len(),
            payload: rx_answer,
            process: None,
            outbound: Some(false),
        },
        &mut out,
    );
    assert_eq!(out.len(), 1);
    let local = out[0].local.expect("local end");
    assert!(local.initiated);
    assert_eq!(local.process.map(|p| p.pid), Some(9012));
    assert_eq!(tls(&out[0]).group(), Some(0x11ec));

    // A truncated packet must stop reading its direction rather than stall.
    let full = segment(CLIENT, SERVER, 2_001, TCP_FLAG_ACK, &client_stream());
    let cut = full[..full.len() - 10].to_vec();
    let mut out2 = Vec::new();
    let mut table2 = FlowTable::new(Limits::default());
    table2.push_live_frame(
        &PacketFrame {
            time_ns: 30,
            link_type: DLT_RAW,
            wire_len: full.len(),
            payload: cut,
            process: None,
            outbound: Some(true),
        },
        &mut out2,
    );
    assert_eq!(table2.stats().cut_packets, 1);
    table2.finish(&mut out2);
    assert_eq!(table2.stats().incomplete, 1);
}

#[test]
fn udp_datagram_chunk_decodes_quic_initial_with_process_attribution() {
    let mut table = FlowTable::new(Limits::default());
    let mut out = Vec::new();
    let proc = StreamProcess {
        pid: 4242,
        start_time: 77,
        uid: Some(1000),
    };
    let payload = crate::netinspect::quic::tests::test_quic_v1_initial_packet();
    table.push_chunk(
        &StreamChunk {
            socket: SocketId {
                address: 0xffff_8880_0000_2000,
                generation: 1,
            },
            time_ns: 99,
            local: CLIENT,
            remote: SERVER,
            process: proc,
            action: StreamAction::UdpDatagram,
            payload,
        },
        &mut out,
    );
    assert_eq!(out.len(), 1);
    let local = out[0].local.expect("local end");
    assert!(local.initiated);
    assert_eq!(local.process, Some(proc));
    let handshake = tls(&out[0]);
    assert!(handshake.is_quic);
    let client = handshake.client.as_ref().expect("client hello");
    assert_eq!(
        client.server_name.as_deref(),
        Some(&b"quic.example.test"[..])
    );
    assert_eq!(client.alpn, vec![b"h3".to_vec()]);
    assert!(client.groups.contains(&0x11ec));
    assert!(
        super::super::tls::fingerprint::ja4_with_transport(client, handshake.is_quic)
            .starts_with("q13d0204h3_")
    );
}
