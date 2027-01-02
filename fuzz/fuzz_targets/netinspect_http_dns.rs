//! An HTTP/1.x request or response, split anywhere, and a DNS message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::netinspect::flow::dns_conversation;
use rustinel_fuzz::netinspect::http::{RequestReader, ResponseReader, Transaction};

fuzz_target!(|data: &[u8]| {
    let Some((&step, stream)) = data.split_first() else {
        return;
    };
    let read_req = |step: usize| {
        let mut reader = RequestReader::default();
        let mut tx = Transaction::default();
        for segment in stream.chunks(step) {
            reader.push(segment, &mut tx);
        }
        tx.request
    };
    assert_eq!(
        read_req(stream.len().max(1)),
        read_req(usize::from(step).max(1))
    );
    let read_resp = |step: usize| {
        let mut reader = ResponseReader::default();
        let mut tx = Transaction::default();
        for segment in stream.chunks(step) {
            reader.push(segment, &mut tx);
        }
        tx.response
    };
    assert_eq!(
        read_resp(stream.len().max(1)),
        read_resp(usize::from(step).max(1))
    );
    let client = ([10, 0, 0, 2].into(), 50_000);
    let server = ([192, 0, 2, 1].into(), 53);
    dns_conversation(1, [client, server], stream);
    dns_conversation(1, [server, client], stream);
});
