//! The unencrypted part of a TLS handshake.
//!
//! [`HelloReader`] reads one direction of a connection and stops as soon as it
//! has what that direction can offer: the ClientHello, or the ServerHello and,
//! for TLS 1.2 and older, the server certificate and the key exchange that
//! names the negotiated group.
//! In TLS 1.3 everything after the ServerHello is encrypted.

pub mod certificate;
pub mod fingerprint;
pub mod names;

use super::wire::{bit_length, Progress, Reader};
use certificate::Certificate;

/// Largest record body: 2^14 plus the expansion a protected record may add.
const MAX_RECORD_BYTES: usize = 16_384 + 2_048;

const RECORD_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_APPLICATION_DATA: u8 = 23;

const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const SERVER_KEY_EXCHANGE: u8 = 12;
const SERVER_HELLO_DONE: u8 = 14;

const EXTENSION_SERVER_NAME: u16 = 0;
const EXTENSION_SUPPORTED_GROUPS: u16 = 10;
const EXTENSION_POINT_FORMATS: u16 = 11;
const EXTENSION_SIGNATURE_ALGORITHMS: u16 = 13;
const EXTENSION_ALPN: u16 = 16;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;
const EXTENSION_KEY_SHARE: u16 = 51;

const TLS_1_3: u16 = 0x0304;

/// `ServerHello.random` that marks a HelloRetryRequest (RFC 8446, 4.1.3).
const HELLO_RETRY_REQUEST: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Values a client sends only to keep servers tolerant of unknown ones
/// (RFC 8701). They say nothing about the client and change per connection.
pub fn is_grease(code: u16) -> bool {
    code & 0x0f0f == 0x0a0a && code >> 8 == code & 0xff
}

/// What a client offered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientHello {
    pub legacy_version: u16,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<u16>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub signature_algorithms: Vec<u16>,
    pub supported_versions: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    /// Raw protocol names: a client can put any bytes in them.
    pub alpn: Vec<Vec<u8>>,
    /// The raw host name of the server name extension.
    pub server_name: Option<Vec<u8>>,
}

impl ClientHello {
    pub(crate) fn parse(body: &[u8]) -> Option<Self> {
        let mut body = Reader(body);
        let mut hello = Self {
            legacy_version: body.u16()?,
            ..Self::default()
        };
        body.bytes(32)?;
        body.vector8()?;
        hello.cipher_suites = body.vector16()?.u16_list();
        body.vector8()?;
        if body.is_empty() {
            // SSL 3.0 and TLS 1.0 hellos may carry no extensions at all.
            return Some(hello);
        }
        let mut extensions = body.vector16()?;
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let value = extensions.vector16()?;
            hello.extensions.push(kind);
            // A malformed extension is dropped and the rest are still read.
            let _ = hello.read_extension(kind, value);
        }
        Some(hello)
    }

    fn read_extension(&mut self, kind: u16, mut value: Reader<'_>) -> Option<()> {
        match kind {
            EXTENSION_SERVER_NAME => {
                let mut names = value.vector16()?;
                while !names.is_empty() {
                    let name_type = names.u8()?;
                    let name = names.vector16()?;
                    if name_type == 0 {
                        self.server_name = Some(name.0.to_vec());
                        break;
                    }
                }
            }
            EXTENSION_SUPPORTED_GROUPS => self.groups = value.vector16()?.u16_list(),
            EXTENSION_POINT_FORMATS => self.point_formats = value.vector8()?.0.to_vec(),
            EXTENSION_SIGNATURE_ALGORITHMS => {
                self.signature_algorithms = value.vector16()?.u16_list();
            }
            EXTENSION_ALPN => {
                let mut protocols = value.vector16()?;
                while !protocols.is_empty() {
                    self.alpn.push(protocols.vector8()?.0.to_vec());
                }
            }
            EXTENSION_SUPPORTED_VERSIONS => self.supported_versions = value.vector8()?.u16_list(),
            EXTENSION_KEY_SHARE => {
                let mut shares = value.vector16()?;
                while !shares.is_empty() {
                    self.key_share_groups.push(shares.u16()?);
                    shares.vector16()?;
                }
            }
            _ => {}
        }
        Some(())
    }

    /// The newest version the client offered.
    pub fn version(&self) -> u16 {
        self.supported_versions
            .iter()
            .copied()
            .filter(|version| !is_grease(*version))
            .max()
            .unwrap_or(self.legacy_version)
    }
}

/// What the server chose.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerHello {
    pub legacy_version: u16,
    pub cipher_suite: u16,
    pub extensions: Vec<u16>,
    pub selected_version: Option<u16>,
    /// The TLS 1.3 key share group.
    pub key_share_group: Option<u16>,
}

impl ServerHello {
    /// Parse the message, and say whether it asks the client to try again.
    fn parse(body: &[u8]) -> Option<(Self, bool)> {
        let mut body = Reader(body);
        let mut hello = Self {
            legacy_version: body.u16()?,
            ..Self::default()
        };
        let retry = body.bytes(32)? == HELLO_RETRY_REQUEST;
        body.vector8()?;
        hello.cipher_suite = body.u16()?;
        body.u8()?;
        if body.is_empty() {
            return Some((hello, retry));
        }
        let mut extensions = body.vector16()?;
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let mut value = extensions.vector16()?;
            hello.extensions.push(kind);
            match kind {
                EXTENSION_SUPPORTED_VERSIONS => hello.selected_version = value.u16(),
                EXTENSION_KEY_SHARE => hello.key_share_group = value.u16(),
                _ => {}
            }
        }
        Some((hello, retry))
    }

    /// The negotiated version.
    pub fn version(&self) -> u16 {
        self.selected_version.unwrap_or(self.legacy_version)
    }
}

/// The ephemeral parameters a TLS 1.2 or older server sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExchange {
    /// A named elliptic curve or group.
    Group(u16),
    /// A finite-field prime of this many bits. The cipher suite does not say.
    FiniteField { bits: usize },
}

impl KeyExchange {
    /// Parse a ServerKeyExchange. Its layout depends on the cipher suite.
    fn parse(cipher_suite: u16, body: &[u8]) -> Option<Self> {
        const NAMED_CURVE: u8 = 3;
        let mut body = Reader(body);
        match KeyAgreement::of(cipher_suite) {
            KeyAgreement::EllipticCurve => {
                (body.u8()? == NAMED_CURVE).then_some(())?;
                body.u16().map(Self::Group)
            }
            KeyAgreement::FiniteField => {
                let prime = body.vector16()?.0;
                bit_length(prime).map(|bits| Self::FiniteField { bits })
            }
            KeyAgreement::Other => None,
        }
    }
}

/// How a TLS 1.2 or older cipher suite agrees on keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyAgreement {
    EllipticCurve,
    FiniteField,
    /// No ServerKeyExchange with parameters this module reads.
    Other,
}

impl KeyAgreement {
    fn of(cipher_suite: u16) -> Self {
        let name = names::cipher_suite(cipher_suite);
        // The pre-shared key variants put an identity hint first.
        if name.contains("_PSK_") {
            Self::Other
        } else if name.starts_with("TLS_ECDHE_") || name.starts_with("TLS_ECDH_anon_") {
            Self::EllipticCurve
        } else if name.starts_with("TLS_DHE_") || name.starts_with("TLS_DH_anon_") {
            Self::FiniteField
        } else {
            Self::Other
        }
    }
}

/// The hello messages of one connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Handshake {
    pub client: Option<ClientHello>,
    pub server: Option<ServerHello>,
    /// The server's own certificate, without the rest of its chain.
    pub certificate: Option<Certificate>,
    pub key_exchange: Option<KeyExchange>,
    /// True when this ClientHello was decrypted from a QUIC Initial packet.
    pub is_quic: bool,
}

impl Handshake {
    pub fn is_empty(&self) -> bool {
        self.client.is_none() && self.server.is_none()
    }

    /// The negotiated group, when the server named one.
    pub fn group(&self) -> Option<u16> {
        match self.key_exchange {
            Some(KeyExchange::Group(group)) => Some(group),
            Some(KeyExchange::FiniteField { .. }) => None,
            None => self.server.as_ref()?.key_share_group,
        }
    }
}

/// Reads the handshake messages of one direction of a connection.
#[derive(Debug, Default)]
pub struct HelloReader {
    /// Bytes of the record being received.
    record: Vec<u8>,
    /// Bytes of the handshake message being received, which can span records.
    message: Vec<u8>,
    /// Bytes left of a message that is not read, such as the certificates that
    /// follow the server's own.
    skip: usize,
    started: bool,
    retried: bool,
    finished: Option<Progress>,
}

impl HelloReader {
    /// Bytes held until a record or a message is complete.
    pub fn buffered(&self) -> usize {
        self.record.len() + self.message.len()
    }

    /// Read the next in-order bytes of the stream.
    pub fn push(&mut self, data: &[u8], handshake: &mut Handshake) -> Progress {
        if let Some(finished) = self.finished {
            return finished;
        }
        self.record.extend_from_slice(data);
        let mut consumed = 0;
        let progress = loop {
            match next_record(&self.record[consumed..], self.started) {
                Record::Incomplete => break Progress::NeedMore,
                Record::Invalid => {
                    break if self.started {
                        Progress::Done
                    } else {
                        Progress::Unrecognized
                    }
                }
                Record::Complete { kind, length } => {
                    let start = consumed + RECORD_HEADER_BYTES;
                    consumed = start + length;
                    self.started = true;
                    match kind {
                        RECORD_HANDSHAKE => {
                            self.message
                                .extend_from_slice(&self.record[start..start + length]);
                            if !self.read_messages(handshake) {
                                break Progress::Done;
                            }
                        }
                        // After a HelloRetryRequest the server can send this
                        // for middleboxes, before its real ServerHello.
                        RECORD_CHANGE_CIPHER_SPEC if self.retried => {}
                        _ => break Progress::Done,
                    }
                }
            }
        };
        if progress == Progress::NeedMore {
            self.record.drain(..consumed);
        } else {
            self.finished = Some(progress);
            self.record = Vec::new();
            self.message = Vec::new();
        }
        progress
    }

    /// Read every complete message, and say whether more are worth reading.
    fn read_messages(&mut self, handshake: &mut Handshake) -> bool {
        const HEADER_BYTES: usize = 4;
        let mut consumed = 0;
        let more = loop {
            let rest = &self.message[consumed..];
            if self.skip > 0 {
                let skipped = self.skip.min(rest.len());
                self.skip -= skipped;
                consumed += skipped;
                if self.skip > 0 {
                    break true;
                }
                continue;
            }
            let Some(header) = rest.get(..HEADER_BYTES) else {
                break true;
            };
            let kind = header[0];
            let length =
                usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
            if kind == CERTIFICATE {
                // The chain length, then the length of the first certificate.
                const PREFIX_BYTES: usize = 6;
                if length < PREFIX_BYTES {
                    consumed += HEADER_BYTES;
                    self.skip = length;
                    continue;
                }
                let mut body = Reader(&rest[HEADER_BYTES..]);
                let Some((_, first)) = body.u24().zip(body.u24()) else {
                    break true;
                };
                if first <= length - PREFIX_BYTES {
                    let Some(der) = body.bytes(first) else {
                        break true;
                    };
                    handshake.certificate = Certificate::parse(der);
                    consumed += HEADER_BYTES + PREFIX_BYTES + first;
                    self.skip = length - PREFIX_BYTES - first;
                } else {
                    consumed += HEADER_BYTES;
                    self.skip = length;
                }
                continue;
            }
            if !matches!(
                kind,
                CLIENT_HELLO | SERVER_HELLO | SERVER_KEY_EXCHANGE | SERVER_HELLO_DONE
            ) {
                consumed += HEADER_BYTES;
                self.skip = length;
                continue;
            }
            let Some(body) = rest.get(HEADER_BYTES..HEADER_BYTES + length) else {
                break true;
            };
            consumed += HEADER_BYTES + length;
            match kind {
                CLIENT_HELLO => {
                    handshake.client = ClientHello::parse(body);
                    break false;
                }
                SERVER_HELLO => {
                    let Some((hello, retry)) = ServerHello::parse(body) else {
                        break false;
                    };
                    if retry {
                        self.retried = true;
                        continue;
                    }
                    let finished = hello.version() >= TLS_1_3;
                    handshake.server = Some(hello);
                    if finished {
                        break false;
                    }
                }
                SERVER_KEY_EXCHANGE => {
                    handshake.key_exchange = handshake
                        .server
                        .as_ref()
                        .and_then(|server| KeyExchange::parse(server.cipher_suite, body));
                    break false;
                }
                _ => break false,
            }
        };
        self.message.drain(..consumed);
        more
    }
}

const RECORD_HEADER_BYTES: usize = 5;

enum Record {
    Complete { kind: u8, length: usize },
    Incomplete,
    Invalid,
}

/// Look at the record at the start of `bytes`.
///
/// Each header byte is checked as soon as it arrives, so a stream of another
/// protocol is dropped on its first segment.
fn next_record(bytes: &[u8], started: bool) -> Record {
    let Some(&kind) = bytes.first() else {
        return Record::Incomplete;
    };
    // A connection opens with a handshake, or with the alert that refuses it.
    let expected = match kind {
        RECORD_HANDSHAKE | RECORD_ALERT => true,
        RECORD_CHANGE_CIPHER_SPEC | RECORD_APPLICATION_DATA => started,
        _ => false,
    };
    if !expected || bytes.get(1).is_some_and(|major| *major != 3) {
        return Record::Invalid;
    }
    let Some(header) = bytes.get(..RECORD_HEADER_BYTES) else {
        return Record::Incomplete;
    };
    let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if length == 0 || length > MAX_RECORD_BYTES {
        return Record::Invalid;
    }
    if bytes.len() < RECORD_HEADER_BYTES + length {
        return Record::Incomplete;
    }
    Record::Complete { kind, length }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn vector16(body: &[u8]) -> Vec<u8> {
        [&(body.len() as u16).to_be_bytes()[..], body].concat()
    }

    fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
        [&kind.to_be_bytes()[..], &vector16(body)].concat()
    }

    pub(crate) fn message(kind: u8, body: &[u8]) -> Vec<u8> {
        let length = (body.len() as u32).to_be_bytes();
        [&[kind], &length[1..], body].concat()
    }

    pub(crate) fn record(kind: u8, body: &[u8]) -> Vec<u8> {
        [&[kind, 3, 3][..], &vector16(body)].concat()
    }

    pub(crate) fn client_hello(server_name: &str) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7; 32]);
        body.push(0);
        body.extend(vector16(&[0x13, 0x01, 0xc0, 0x2f]));
        body.extend([1, 0]);
        let name = [&[0][..], &vector16(server_name.as_bytes())].concat();
        let extensions = [
            extension(EXTENSION_SERVER_NAME, &vector16(&name)),
            extension(EXTENSION_SUPPORTED_GROUPS, &vector16(&[0x11, 0xec, 0, 29])),
            extension(EXTENSION_SUPPORTED_VERSIONS, &[4, 3, 4, 3, 3]),
        ]
        .concat();
        body.extend(vector16(&extensions));
        message(CLIENT_HELLO, &body)
    }

    pub(crate) fn server_hello(cipher: u16, random: [u8; 32], extensions: &[Vec<u8>]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend(random);
        body.push(0);
        body.extend(cipher.to_be_bytes());
        body.push(0);
        body.extend(vector16(&extensions.concat()));
        message(SERVER_HELLO, &body)
    }

    pub(crate) fn tls13(group: u16) -> Vec<Vec<u8>> {
        vec![
            extension(EXTENSION_SUPPORTED_VERSIONS, &[3, 4]),
            extension(EXTENSION_KEY_SHARE, &group.to_be_bytes()),
        ]
    }

    fn read(stream: &[u8], step: usize) -> (Handshake, Progress) {
        let mut reader = HelloReader::default();
        let mut handshake = Handshake::default();
        let mut progress = Progress::NeedMore;
        for chunk in stream.chunks(step) {
            progress = reader.push(chunk, &mut handshake);
        }
        (handshake, progress)
    }

    #[test]
    fn a_client_hello_reads_the_same_at_every_segment_size() {
        let stream = record(RECORD_HANDSHAKE, &client_hello("api.example.com"));
        let (whole, _) = read(&stream, stream.len());
        let client = whole.client.as_ref().expect("client hello");
        assert_eq!(client.server_name.as_deref(), Some(&b"api.example.com"[..]));
        assert_eq!(client.groups, [0x11ec, 29]);
        assert_eq!(client.version(), TLS_1_3);
        for step in 1..stream.len() {
            assert_eq!(
                read(&stream, step),
                (whole.clone(), Progress::Done),
                "{step}"
            );
        }
    }

    #[test]
    fn a_message_can_span_records() {
        let hello = client_hello("split.example");
        let stream: Vec<u8> = hello
            .chunks(20)
            .flat_map(|part| record(RECORD_HANDSHAKE, part))
            .collect();
        assert!(read(&stream, 7).0.client.is_some());
    }

    #[test]
    fn a_hello_retry_request_is_not_the_final_answer() {
        let retry = server_hello(0x1301, HELLO_RETRY_REQUEST, &tls13(24));
        let hello = server_hello(0x1301, [9; 32], &tls13(24));
        let stream = [
            record(RECORD_HANDSHAKE, &retry),
            record(RECORD_CHANGE_CIPHER_SPEC, &[1]),
        ]
        .concat();
        assert_eq!(
            read(&stream, stream.len()),
            (Handshake::default(), Progress::NeedMore)
        );
        let stream = [stream, record(RECORD_HANDSHAKE, &hello)].concat();
        let (handshake, progress) = read(&stream, stream.len());
        assert_eq!(progress, Progress::Done);
        assert_eq!(handshake.group(), Some(24));
    }

    #[test]
    fn tls12_groups_come_from_the_key_exchange_after_a_skipped_certificate() {
        let flight = |cipher: u16, key_exchange: &[u8]| {
            let messages = [
                server_hello(cipher, [9; 32], &[]),
                message(11, &[0xaa; 5_000]),
                message(SERVER_KEY_EXCHANGE, key_exchange),
                message(SERVER_HELLO_DONE, &[]),
            ]
            .concat();
            record(RECORD_HANDSHAKE, &messages)
        };
        let (ecdhe, progress) = read(&flight(0xc02f, &[3, 0, 23, 0, 0]), 1_000);
        assert_eq!((ecdhe.group(), progress), (Some(23), Progress::Done));

        let mut prime = vec![0u8, 0x7f];
        prime.extend([0xff; 127]);
        let (dhe, _) = read(&flight(0x0033, &vector16(&prime)), 1_000);
        assert_eq!(dhe.group(), None);
        assert_eq!(
            dhe.key_exchange,
            Some(KeyExchange::FiniteField { bits: 1_023 })
        );
    }

    #[test]
    fn a_static_rsa_handshake_ends_without_a_key_exchange() {
        let messages = [
            server_hello(0x002f, [9; 32], &[]),
            message(CERTIFICATE, &[0, 0, 9, 0, 0, 6, 1, 2, 3, 4, 5, 6]),
            message(SERVER_HELLO_DONE, &[]),
        ]
        .concat();
        let stream = record(RECORD_HANDSHAKE, &messages);
        let (handshake, progress) = read(&stream, stream.len());
        assert_eq!(progress, Progress::Done);
        assert_eq!(handshake.server.unwrap().version(), 0x0303);
        assert_eq!(handshake.certificate, None, "damaged, and not fatal");
    }

    #[test]
    fn other_protocols_stop_on_the_first_bytes() {
        for stream in [
            &b"GET / HTTP/1.1"[..],
            b"SSH-2.0-OpenSSH",
            &[22, 9],
            &[23, 3, 3],
        ] {
            assert_eq!(
                read(stream, stream.len()).1,
                Progress::Unrecognized,
                "{stream:?}"
            );
        }
    }

    #[test]
    fn grease_values_are_recognized() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa));
        assert!(!is_grease(0x0a1a) && !is_grease(0x1301));
    }

    #[test]
    fn damaged_hellos_never_panic() {
        let stream = record(RECORD_HANDSHAKE, &client_hello("api.example.com"));
        for at in 0..stream.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut damaged = stream.clone();
                damaged[at] = value;
                read(&damaged, 11);
            }
            read(&stream[..at], 11);
        }
    }
}
