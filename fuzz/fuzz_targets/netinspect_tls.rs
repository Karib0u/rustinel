//! One direction of a TLS connection. The split into segments must not change
//! what is read.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::netinspect::tls::fingerprint::{ja3, ja3s, ja4};
use rustinel_fuzz::netinspect::tls::{Handshake, HelloReader};

fuzz_target!(|data: &[u8]| {
    let Some((&step, stream)) = data.split_first() else {
        return;
    };
    let read = |step: usize| {
        let mut reader = HelloReader::default();
        let mut handshake = Handshake::default();
        for segment in stream.chunks(step) {
            reader.push(segment, &mut handshake);
        }
        handshake
    };
    let whole = read(stream.len().max(1));
    assert_eq!(whole, read(usize::from(step).max(1)));
    if let Some(client) = &whole.client {
        ja3(client);
        assert!(ja4(client).is_ascii());
    }
    if let Some(server) = &whole.server {
        ja3s(server);
    }
});
