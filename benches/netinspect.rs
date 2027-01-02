//! Cost of reading conversations from packets.
//!
//! `handshakes` is every packet of the test capture: 22 conversations read from
//! start to end. `bypassed` is one full-size packet of a connection whose start
//! was already read, which is most of the traffic on a busy host.
//!
//! ```sh
//! cargo bench --bench netinspect
//! ```

use std::hint::black_box;
use std::path::Path;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use rustinel::netinspect::capture_file::{CaptureReader, Packet};
use rustinel::netinspect::flow::{Conversation, FlowTable, Limits};

fn packets() -> Vec<Packet> {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/netinspect/handshakes.pcap");
    let file = std::fs::read(path).expect("read fixture");
    CaptureReader::new(file.as_slice())
        .expect("header")
        .collect::<Result<_, _>>()
        .expect("packets")
}

fn push(table: &mut FlowTable, packet: &Packet, out: &mut Vec<Conversation>) {
    table.push_frame(
        packet.time_ns,
        packet.link_type,
        &packet.data,
        packet.wire_len,
        out,
    );
}

fn read_all(packets: &[Packet]) -> Vec<Conversation> {
    let mut table = FlowTable::new(Limits::default());
    let mut out = Vec::new();
    for packet in packets {
        push(&mut table, packet, &mut out);
    }
    table.finish(&mut out);
    out
}

fn bench(c: &mut Criterion) {
    let packets = packets();
    let mut group = c.benchmark_group("netinspect");

    group.throughput(Throughput::Elements(read_all(&packets).len() as u64));
    group.bench_function("handshakes", |b| b.iter(|| black_box(read_all(&packets))));

    // Everything up to the first handshake, then its first full-size packet
    // over and over.
    let full = packets
        .iter()
        .find(|packet| packet.data.len() == 1_514)
        .expect("a full frame");
    let mut table = FlowTable::new(Limits::default());
    let mut out = Vec::new();
    for packet in &packets {
        push(&mut table, packet, &mut out);
        if !out.is_empty() {
            break;
        }
    }
    assert_eq!(table.buffered(), 0, "the connection was read");
    group.throughput(Throughput::Bytes(full.data.len() as u64));
    group.bench_function("bypassed", |b| {
        b.iter(|| push(&mut table, black_box(full), &mut out))
    });
    assert_eq!(out.len(), 1);
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
