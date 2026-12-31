//! A whole capture file, from its header to the fingerprints of each handshake.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::netinspect::capture_file::CaptureReader;
use rustinel_fuzz::netinspect::flow::{FlowTable, Limits, Protocol};
use rustinel_fuzz::netinspect::tls::fingerprint::{ja3, ja4};

fuzz_target!(|data: &[u8]| {
    let Ok(reader) = CaptureReader::new(data) else {
        return;
    };
    let limits = Limits {
        max_flows: 8,
        max_inspect_bytes: 4_096,
        max_buffered_bytes: 8_192,
    };
    let mut table = FlowTable::new(limits);
    let mut out = Vec::new();
    for packet in reader.map_while(Result::ok) {
        table.push_frame(
            packet.time_ns,
            packet.link_type,
            &packet.data,
            packet.wire_len,
            &mut out,
        );
        assert!(table.buffered() <= limits.max_buffered_bytes);
    }
    table.finish(&mut out);
    assert_eq!(table.buffered(), 0);
    for conversation in &out {
        match &conversation.protocol {
            Protocol::Tls(handshake) => {
                if let Some(client) = &handshake.client {
                    ja3(client);
                    ja4(client);
                }
            }
            Protocol::Ssh(handshake) => {
                handshake.mac();
                handshake.dh_bits();
                handshake.client.hassh();
            }
            Protocol::Http(_) | Protocol::Dns(_) => {}
        }
    }
});
