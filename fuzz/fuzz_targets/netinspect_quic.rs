//! Arbitrary UDP datagrams fed to the QUIC v1/v2 Initial packet decryptor.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::netinspect::quic::parse_initial_client_hello;

fuzz_target!(|data: &[u8]| {
    let _ = parse_initial_client_hello(data);
});
