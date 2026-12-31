//! An HTTP request, split anywhere, and a DNS message.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::netinspect::flow::dns_conversation;
use rustinel_fuzz::netinspect::http::RequestReader;

fuzz_target!(|data: &[u8]| {
    let Some((&step, stream)) = data.split_first() else {
        return;
    };
    let read = |step: usize| {
        let mut reader = RequestReader::default();
        let mut request = None;
        for segment in stream.chunks(step) {
            reader.push(segment, &mut request);
        }
        request
    };
    assert_eq!(
        read(stream.len().max(1)),
        read(usize::from(step).max(1))
    );
    let client = ([10, 0, 0, 2].into(), 50_000);
    let server = ([192, 0, 2, 1].into(), 53);
    dns_conversation(1, [client, server], stream);
    dns_conversation(1, [server, client], stream);
});
