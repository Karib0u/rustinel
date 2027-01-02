//! Live check of the stream tap: what the kernel copies is exactly what a
//! process exchanged, once, and only from connections worth reading.
//!
//! Needs root, kernel BTF, and an address that is not loopback. The first
//! routed address is used unless `RUSTINEL_TEST_ADDRESS` names one.
#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{IoSlice, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Duration;

use rustinel::sensor::linux::{EbpfSensor, StreamTap};
use rustinel::sensor::stream::{NetworkInput, SocketId, StreamAction, StreamChunk};
use rustinel::sensor::Sensor;
use tokio::sync::mpsc;

const MAX_BYTES: u32 = 16_384;

fn address() -> IpAddr {
    if let Ok(address) = std::env::var("RUSTINEL_TEST_ADDRESS") {
        return address.parse().expect("RUSTINEL_TEST_ADDRESS");
    }
    let socket = UdpSocket::bind("0.0.0.0:0").expect("bind");
    socket.connect("192.0.2.1:9").expect("a route");
    socket.local_addr().expect("address").ip()
}

fn record(kind: u8, length: usize) -> Vec<u8> {
    let mut record = vec![kind, 3, 3];
    record.extend((length as u16).to_be_bytes());
    record.extend((0..length).map(|at| (at % 251) as u8));
    record
}

/// Run one connection between two threads of this process.
fn exchange(
    ip: &str,
    client: impl FnOnce(&mut TcpStream),
    server: impl FnOnce(&mut TcpStream) + Send,
) -> u16 {
    let listener = TcpListener::bind(format!("{ip}:0")).expect("bind");
    let target = listener.local_addr().expect("address");
    std::thread::scope(|scope| {
        scope.spawn(move || server(&mut listener.accept().expect("accept").0));
        client(&mut TcpStream::connect(target).expect("connect"));
    });
    target.port()
}

/// The copied bytes of each socket on `port`: sent, received, and closed.
fn streams(chunks: &[StreamChunk], port: u16) -> Vec<(Vec<u8>, Vec<u8>, bool)> {
    let mut sockets: HashMap<SocketId, (Vec<u8>, Vec<u8>, bool)> = HashMap::new();
    for chunk in chunks {
        if chunk.local.1 != port && chunk.remote.1 != port {
            continue;
        }
        let socket = sockets.entry(chunk.socket).or_default();
        let (stream, offset) = match chunk.action {
            StreamAction::Sent { offset } => (&mut socket.0, offset),
            StreamAction::Received { offset } => (&mut socket.1, offset),
            StreamAction::Closed => {
                socket.2 = true;
                continue;
            }
            StreamAction::UdpDatagram => continue,
        };
        assert_eq!(chunk.process.pid, std::process::id());
        // Every piece follows the last: no gap, and nothing copied twice.
        assert_eq!(offset as usize, stream.len(), "{chunk:?}");
        stream.extend(&chunk.payload);
    }
    sockets.into_values().collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs root and kernel BTF"]
async fn live_stream_tap_copies_each_handshake_byte_once() {
    let (tx, _events) = mpsc::channel(4_096);
    let (chunks, mut queue) = mpsc::channel(4_096);
    let mut sensor = EbpfSensor::new();
    sensor.tap_streams(StreamTap {
        chunks,
        max_bytes: MAX_BYTES,
    });
    sensor.start(tx).expect("sensor starts");
    let telemetry = sensor.telemetry().expect("telemetry");
    let feature = telemetry
        .features
        .iter()
        .find(|feature| feature.feature == "network_inspection")
        .expect("feature");
    assert!(feature.active, "{:?}", feature.unavailable_hooks);

    let ip = address().to_string();
    let (hello, answer) = (record(22, 1_700), record(22, 6_000));
    let encrypted = record(23, 3_000);
    let long = [b"SSH-2.0-test\r\n".to_vec(), vec![b'x'; 40_000]].concat();
    let http_req: &[u8] = b"GET / HTTP/1.1\r\n\r\n";
    let mut quic_initial = vec![0xaa; 1_200];
    quic_initial[..5].copy_from_slice(&[0xc3, 0x00, 0x00, 0x00, 0x01]);
    let (tls, ssh, http, other, loopback, quic_port, udp_other_port, udp_small_port) =
        tokio::task::spawn_blocking({
            let (hello, answer, encrypted, long, quic_initial) = (
                hello.clone(),
                answer.clone(),
                encrypted.clone(),
                long.clone(),
                quic_initial.clone(),
            );
            move || {
                let read = |stream: &mut TcpStream, length: usize| {
                    let mut buffer = vec![0; length];
                    stream.read_exact(&mut buffer).expect("read");
                    buffer
                };
                let tls = exchange(
                    &ip,
                    |stream| {
                        // Two buffers in one call, as `writev`.
                        let parts = [IoSlice::new(&hello[..5]), IoSlice::new(&hello[5..])];
                        assert_eq!(stream.write_vectored(&parts).expect("write"), hello.len());
                        assert_eq!(read(stream, answer.len()), answer);
                        stream.write_all(&encrypted).expect("write");
                        read(stream, 1);
                    },
                    |stream| {
                        // A peek returns bytes that a read returns again.
                        stream.peek(&mut [0; 5]).expect("peek");
                        let mut received = read(stream, 5);
                        received.extend(read(stream, hello.len() - 5));
                        assert_eq!(received, hello);
                        stream.write_all(&answer).expect("write");
                        read(stream, encrypted.len());
                        stream.write_all(b"\x17").expect("write");
                    },
                );
                let send = |ip: &str, bytes: &[u8]| {
                    exchange(
                        ip,
                        |stream| stream.write_all(bytes).expect("write"),
                        |stream| drop(read(stream, bytes.len())),
                    )
                };
                let send_udp = |ip: &str, bytes: &[u8]| -> u16 {
                    let receiver = UdpSocket::bind(format!("{ip}:0")).expect("udp receiver");
                    let target = receiver.local_addr().expect("udp target");
                    let sender = UdpSocket::bind("0.0.0.0:0").expect("udp sender");
                    sender.send_to(bytes, target).expect("udp send_to");
                    let mut buf = vec![0u8; bytes.len()];
                    let _ = receiver.recv(&mut buf);
                    target.port()
                };
                let mut non_quic_udp = vec![0x40; 1_200];
                non_quic_udp[..5].copy_from_slice(&[0x40, 0x00, 0x00, 0x00, 0x01]);
                (
                    tls,
                    send(&ip, &long),
                    send(&ip, http_req),
                    send(&ip, b"EHLO example.com\r\n"),
                    send("127.0.0.1", &hello),
                    send_udp(&ip, &quic_initial),
                    send_udp(&ip, &non_quic_udp),
                    send_udp(&ip, &quic_initial[..64]),
                )
            }
        })
        .await
        .expect("exchanges");

    let mut seen = Vec::new();
    while let Ok(Some(input)) = tokio::time::timeout(Duration::from_secs(1), queue.recv()).await {
        if let NetworkInput::Chunk(chunk) = input {
            seen.push(chunk);
        }
    }
    sensor.shutdown();

    let mut ends = streams(&seen, tls);
    ends.sort_by_key(|(sent, ..)| sent.len());
    let [client, server] = &ends[..] else {
        panic!("{} sockets for one connection", ends.len());
    };
    assert!(client.0 == hello, "what the client sent");
    assert!(client.1.starts_with(&answer), "what the client received");
    assert!(server.1 == hello, "what the server received");
    assert!(server.0.starts_with(&answer), "what the server sent");
    assert!(server.0.len() <= answer.len() + 1);
    assert!(client.2 && server.2, "both sockets were closed");

    let mut ends = streams(&seen, ssh);
    ends.sort_by_key(|(sent, ..)| sent.len());
    assert_eq!(ends.len(), 2);
    let limit = MAX_BYTES as usize;
    assert!(ends[1].0 == long[..limit], "the client is cut at the limit");
    assert!(ends[0].1 == long[..limit], "the server is cut at the limit");

    let mut ends = streams(&seen, http);
    ends.sort_by_key(|(sent, ..)| sent.len());
    assert_eq!(ends.len(), 2);
    assert!(ends[1].0 == http_req, "the client http request is copied");
    assert!(ends[0].1 == http_req, "the server http request is copied");

    assert!(
        streams(&seen, other).is_empty(),
        "other protocols are not copied"
    );
    assert!(
        streams(&seen, loopback).is_empty(),
        "loopback is not copied"
    );

    let quic_chunks: Vec<&StreamChunk> = seen
        .iter()
        .filter(|chunk| chunk.action == StreamAction::UdpDatagram && chunk.remote.1 == quic_port)
        .collect();
    assert_eq!(quic_chunks.len(), 1, "QUIC Initial UDP datagram is copied");
    assert_eq!(quic_chunks[0].process.pid, std::process::id());
    assert_eq!(quic_chunks[0].payload, quic_initial);
    assert!(
        !seen.iter().any(|chunk| {
            chunk.action == StreamAction::UdpDatagram
                && (chunk.remote.1 == udp_other_port || chunk.remote.1 == udp_small_port)
        }),
        "non-QUIC and short UDP datagrams are not copied"
    );
}
