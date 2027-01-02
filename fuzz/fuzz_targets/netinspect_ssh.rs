//! One direction of an SSH connection. The split into segments must not change
//! what is read.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::netinspect::ssh::{Handshake, Side, SshReader};

fuzz_target!(|data: &[u8]| {
    let Some((&step, stream)) = data.split_first() else {
        return;
    };
    let read = |step: usize| {
        let mut reader = SshReader::default();
        let mut side = Side::default();
        for segment in stream.chunks(step) {
            reader.push(segment, &mut side);
        }
        side
    };
    let whole = read(stream.len().max(1));
    assert_eq!(whole, read(usize::from(step).max(1)));
    let handshake = Handshake {
        client: whole.clone(),
        server: whole,
    };
    handshake.kex();
    handshake.mac();
    handshake.dh_bits();
    handshake.client.hassh();
    handshake.server.hassh_server();
    handshake.client.claims_client();
});
