//! Segments of a few connections, in any order, with valid IP and TCP headers.
//!
//! Headers that always parse let the fuzzer spend its time in reassembly.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::netinspect::flow::{FlowTable, Limits};

const DLT_RAW: u32 = 12;

fuzz_target!(|data: &[u8]| {
    let limits = Limits {
        max_flows: 3,
        max_inspect_bytes: 600,
        max_buffered_bytes: 900,
    };
    let mut table = FlowTable::new(limits);
    let mut out = Vec::new();
    let mut rest = data;
    // Each segment: connection and side, flags, offset, then its payload.
    while let Some((&[link, flags, high, low, length], tail)) = rest.split_first_chunk::<5>() {
        let (payload, tail) = tail.split_at(usize::from(length).min(tail.len()));
        rest = tail;
        let (client, server) = ([10, 0, 0, link & 7], [192, 0, 2, 1]);
        let ends = [(client, 50_000u16), (server, 443)];
        let side = usize::from(link >> 7);
        let (from, to) = (ends[side], ends[1 - side]);
        // Start near the wrap of the sequence space.
        let seq = (u32::MAX - 200).wrapping_add(u32::from(u16::from_be_bytes([high, low])));

        let mut frame = vec![0x45, 0];
        frame.extend((40 + payload.len() as u16).to_be_bytes());
        frame.extend([0, 0, 0, 0, 64, 6, 0, 0]);
        frame.extend(from.0);
        frame.extend(to.0);
        frame.extend(from.1.to_be_bytes());
        frame.extend(to.1.to_be_bytes());
        frame.extend(seq.to_be_bytes());
        frame.extend([0, 0, 0, 0, 0x50, flags, 0, 0, 0, 0, 0, 0]);
        frame.extend(payload);
        table.push_frame(1, DLT_RAW, &frame, frame.len(), &mut out);
        assert!(table.buffered() <= limits.max_buffered_bytes);
    }
    table.finish(&mut out);
    assert_eq!(table.buffered(), 0);
});
