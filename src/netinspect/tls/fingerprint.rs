//! JA3, JA3S, and JA4 fingerprints.
//!
//! Only the JA4 TLS client fingerprint is here. The rest of the JA4+ family is
//! under a license that restricts commercial use.

use std::fmt::Write;

use md5::{Digest, Md5};
use sha2::Sha256;

use super::{is_grease, ClientHello, ServerHello, EXTENSION_ALPN, EXTENSION_SERVER_NAME};

fn joined(values: impl IntoIterator<Item = u16>) -> String {
    let mut out = String::new();
    for value in values {
        if !out.is_empty() {
            out.push('-');
        }
        let _ = write!(out, "{value}");
    }
    out
}

fn known(values: &[u16]) -> impl Iterator<Item = u16> + '_ {
    values.iter().copied().filter(|value| !is_grease(*value))
}

/// MD5 of the client's version, ciphers, extensions, groups, and formats.
pub fn ja3(hello: &ClientHello) -> String {
    let text = format!(
        "{},{},{},{},{}",
        hello.legacy_version,
        joined(known(&hello.cipher_suites)),
        joined(known(&hello.extensions)),
        joined(known(&hello.groups)),
        joined(hello.point_formats.iter().copied().map(u16::from)),
    );
    hex::encode(Md5::digest(text))
}

/// MD5 of the server's version, cipher, and extensions.
pub fn ja3s(hello: &ServerHello) -> String {
    let text = format!(
        "{},{},{}",
        hello.legacy_version,
        hello.cipher_suite,
        joined(hello.extensions.iter().copied()),
    );
    hex::encode(Md5::digest(text))
}

/// First 12 hex digits of the SHA-256 of `text`, or zeros when it is empty.
fn short_hash(text: &str) -> String {
    if text.is_empty() {
        return "0".repeat(12);
    }
    hex::encode(&Sha256::digest(text)[..6])
}

fn hex_list(values: impl IntoIterator<Item = u16>) -> String {
    let mut out = String::new();
    for value in values {
        if !out.is_empty() {
            out.push(',');
        }
        let _ = write!(out, "{value:04x}");
    }
    out
}

/// The JA4 fingerprint of a client over TCP.
pub fn ja4(hello: &ClientHello) -> String {
    ja4_with_transport(hello, false)
}

/// The JA4 fingerprint of a client over TCP (`t`) or QUIC (`q`).
pub fn ja4_with_transport(hello: &ClientHello, is_quic: bool) -> String {
    let transport = if is_quic { 'q' } else { 't' };
    let version = match hello.version() {
        0x0300 => "s3",
        0x0301 => "10",
        0x0302 => "11",
        0x0303 => "12",
        0x0304 => "13",
        _ => "00",
    };
    let server_name = if hello.extensions.contains(&EXTENSION_SERVER_NAME) {
        'd'
    } else {
        'i'
    };
    let mut ciphers: Vec<u16> = known(&hello.cipher_suites).collect();
    let extension_count = known(&hello.extensions).count();
    let mut extensions: Vec<u16> = known(&hello.extensions)
        .filter(|kind| !matches!(*kind, EXTENSION_SERVER_NAME | EXTENSION_ALPN))
        .collect();
    ciphers.sort_unstable();
    extensions.sort_unstable();

    let mut described = hex_list(extensions);
    let signatures = hex_list(known(&hello.signature_algorithms));
    if !signatures.is_empty() {
        described.push('_');
        described.push_str(&signatures);
    }

    format!(
        "{transport}{version}{server_name}{:02}{:02}{}_{}_{}",
        ciphers.len().min(99),
        extension_count.min(99),
        alpn_marker(hello.alpn.first().map(Vec::as_slice)),
        short_hash(&hex_list(ciphers.iter().copied())),
        short_hash(&described),
    )
}

/// First and last character of the first protocol, from its hex form when they
/// are not both alphanumeric.
fn alpn_marker(protocol: Option<&[u8]>) -> String {
    let Some((first, last)) = protocol.and_then(|name| Some((*name.first()?, *name.last()?)))
    else {
        return "00".to_string();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        return String::from_iter([char::from(first), char::from(last)]);
    }
    let first = format!("{first:02x}");
    let last = format!("{last:02x}");
    format!("{}{}", &first[..1], &last[1..])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Chrome example from the JA4 technical specification.
    #[test]
    fn ja4_matches_the_published_example() {
        let hello = ClientHello {
            legacy_version: 0x0303,
            cipher_suites: vec![
                0x0a0a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ],
            extensions: vec![
                0x1a1a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005,
                0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015,
            ],
            signature_algorithms: vec![
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ],
            supported_versions: vec![0x2a2a, 0x0304, 0x0303],
            alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            ..ClientHello::default()
        };
        assert_eq!(ja4(&hello), "t13d1516h2_8daaf6152771_e5627efa2ab1");
    }

    /// The first example of the original JA3 description.
    #[test]
    fn ja3_matches_the_published_example() {
        let hello = ClientHello {
            legacy_version: 769,
            cipher_suites: vec![47, 53, 5, 10, 49161, 49162, 49171, 49172, 50, 56, 19, 4],
            extensions: vec![0, 10, 11],
            groups: vec![23, 24, 25],
            point_formats: vec![0],
            ..ClientHello::default()
        };
        assert_eq!(ja3(&hello), "ada70206e40642a3e4461f35503241d5");
    }

    #[test]
    fn ja4_marks_missing_and_unprintable_protocols() {
        assert_eq!(alpn_marker(None), "00");
        assert_eq!(alpn_marker(Some(b"")), "00");
        assert_eq!(alpn_marker(Some(b"h")), "hh");
        assert_eq!(alpn_marker(Some(&[0xab, 0xcd])), "ad");
        assert_eq!(
            ja4(&ClientHello::default()),
            "t00i000000_000000000000_000000000000"
        );
    }
}
