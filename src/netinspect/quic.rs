//! RFC 9001 (QUIC v1) and RFC 9369 (QUIC v2) Initial packet decryption.
//!
//! QUIC Initial packets are obfuscated with a public, version-specific salt
//! derived solely from the client's Destination Connection ID (DCID) — no TLS
//! interception or private keys are needed. Removing header protection and
//! decrypting the Initial payload yields the embedded TLS 1.3 `ClientHello`
//! (`ServerName`, `TlsAlpn`, `TlsOfferedGroups`, `TlsKeyShareGroups`, and
//! `Ja4` with the `q` transport prefix).
//!
//! Zero `unsafe`, checked slicing everywhere, panic-free under untrusted wire
//! input.

use ring::aead::quic::{HeaderProtectionKey, AES_128 as QUIC_HP_AES_128};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::hkdf::{KeyType, Prk, Salt, HKDF_SHA256};

use super::tls::ClientHello;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

/// RFC 9001 Section 5.2 Initial salt for QUIC v1.
const QUIC_V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 Section 3.3.1 Initial salt for QUIC v2.
const QUIC_V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Maximum decrypted QUIC Initial payload we inspect.
const MAX_INITIAL_PAYLOAD: usize = 4_096;
/// Maximum CRYPTO stream bytes reassembled from one Initial packet.
const MAX_CRYPTO_BYTES: usize = 4_096;

#[derive(Clone, Copy)]
struct VersionParams {
    salt: &'static [u8; 20],
    initial_type: u8,
    key_label: &'static [u8],
    iv_label: &'static [u8],
    hp_label: &'static [u8],
}

fn version_params(version: u32) -> Option<VersionParams> {
    match version {
        QUIC_V1 => Some(VersionParams {
            salt: &QUIC_V1_SALT,
            initial_type: 0,
            key_label: b"quic key",
            iv_label: b"quic iv",
            hp_label: b"quic hp",
        }),
        QUIC_V2 => Some(VersionParams {
            salt: &QUIC_V2_SALT,
            initial_type: 1,
            key_label: b"quicv2 key",
            iv_label: b"quicv2 iv",
            hp_label: b"quicv2 hp",
        }),
        _ => None,
    }
}

/// Attempt to decrypt a UDP datagram as a QUIC v1/v2 Initial packet and parse
/// the TLS 1.3 `ClientHello` carried in its `CRYPTO` frame(s).
pub fn parse_initial_client_hello(udp_payload: &[u8]) -> Option<ClientHello> {
    // Quick reject: Long Header (0x80) + Fixed Bit (0x40) and at least 32 bytes.
    if udp_payload.len() < 32 {
        return None;
    }
    let first = udp_payload[0];
    if first & 0xc0 != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([
        udp_payload[1],
        udp_payload[2],
        udp_payload[3],
        udp_payload[4],
    ]);
    let params = version_params(version)?;
    if ((first & 0x30) >> 4) != params.initial_type {
        return None;
    }

    let mut pos = 5usize;
    let dcid_len = *udp_payload.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 || pos.checked_add(dcid_len)? > udp_payload.len() {
        return None;
    }
    let dcid = &udp_payload[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *udp_payload.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos.checked_add(scid_len)? > udp_payload.len() {
        return None;
    }
    pos += scid_len;

    let token_len = read_varint(udp_payload, &mut pos)? as usize;
    if pos.checked_add(token_len)? > udp_payload.len() {
        return None;
    }
    pos += token_len;

    let payload_len = read_varint(udp_payload, &mut pos)? as usize;
    if !(20..=MAX_INITIAL_PAYLOAD).contains(&payload_len) {
        return None;
    }
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > udp_payload.len() {
        return None;
    }
    // Header protection sample is 16 bytes starting at pn_offset + 4.
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    let sample: [u8; 16] = udp_payload.get(sample_start..sample_end)?.try_into().ok()?;

    let keys = derive_client_initial_keys(dcid, params)?;
    let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &keys.hp).ok()?;
    let mask = hp_key.new_mask(&sample).ok()?;

    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(unmasked_first & 0x03) + 1;
    let ciphertext_start = pn_offset.checked_add(pn_len)?;
    if ciphertext_start + 16 > packet_end {
        return None;
    }

    let mut pn_bytes = [0u8; 4];
    let mut packet_number = 0u64;
    for i in 0..pn_len {
        let b = udp_payload[pn_offset + i] ^ mask[1 + i];
        pn_bytes[i] = b;
        packet_number = (packet_number << 8) | u64::from(b);
    }

    let mut aad = Vec::with_capacity(pn_offset + pn_len);
    aad.push(unmasked_first);
    aad.extend_from_slice(&udp_payload[1..pn_offset]);
    aad.extend_from_slice(&pn_bytes[..pn_len]);

    let mut nonce_bytes = keys.iv;
    let pn_be = packet_number.to_be_bytes();
    for i in 0..8 {
        nonce_bytes[4 + i] ^= pn_be[i];
    }

    let aead_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).ok()?);
    let mut buf = udp_payload[ciphertext_start..packet_end].to_vec();
    let plaintext = aead_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(&aad),
            &mut buf,
        )
        .ok()?;

    let crypto_stream = extract_crypto_stream(plaintext)?;
    parse_tls_client_hello_message(&crypto_stream)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ClientInitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp: [u8; 16],
}

struct ExactLen(usize);

impl KeyType for ExactLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn hkdf_expand_label(prk: &Prk, label: &[u8], out: &mut [u8]) -> Option<()> {
    let full_len = 6usize.checked_add(label.len())?;
    let full_len_u8 = u8::try_from(full_len).ok()?;
    let out_len_u16 = u16::try_from(out.len()).ok()?;
    let mut info = Vec::with_capacity(3 + full_len + 1);
    info.extend_from_slice(&out_len_u16.to_be_bytes());
    info.push(full_len_u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context

    let info_slices = [info.as_slice()];
    let okm = prk.expand(&info_slices, ExactLen(out.len())).ok()?;
    okm.fill(out).ok()
}

fn derive_client_initial_keys(dcid: &[u8], params: VersionParams) -> Option<ClientInitialKeys> {
    let initial_prk = Salt::new(HKDF_SHA256, params.salt).extract(dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_prk, b"client in", &mut client_secret)?;
    let client_prk = Prk::new_less_safe(HKDF_SHA256, &client_secret);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    hkdf_expand_label(&client_prk, params.key_label, &mut key)?;
    hkdf_expand_label(&client_prk, params.iv_label, &mut iv)?;
    hkdf_expand_label(&client_prk, params.hp_label, &mut hp)?;
    Some(ClientInitialKeys { key, iv, hp })
}

/// Read an RFC 9000 Section 16 variable-length integer.
fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let first = *data.get(*pos)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let end = pos.checked_add(len)?;
    let slice = data.get(*pos..end)?;
    *pos = end;
    let mut val = u64::from(first & 0x3f);
    for &b in &slice[1..] {
        val = (val << 8) | u64::from(b);
    }
    Some(val)
}

/// Walk QUIC frames in a decrypted Initial packet and reassemble the contiguous
/// prefix of the `CRYPTO` stream starting at offset 0.
fn extract_crypto_stream(plaintext: &[u8]) -> Option<Vec<u8>> {
    let mut pos = 0usize;
    let mut fragments: Vec<(usize, &[u8])> = Vec::new();
    while pos < plaintext.len() {
        let frame_type = read_varint(plaintext, &mut pos)?;
        match frame_type {
            0x00 | 0x01 => {
                // PADDING / PING: no payload.
            }
            0x06 => {
                // CRYPTO frame: offset (varint), length (varint), data.
                let offset = usize::try_from(read_varint(plaintext, &mut pos)?).ok()?;
                let length = usize::try_from(read_varint(plaintext, &mut pos)?).ok()?;
                let end = pos.checked_add(length)?;
                let chunk = plaintext.get(pos..end)?;
                pos = end;
                if offset < MAX_CRYPTO_BYTES {
                    let take = chunk.len().min(MAX_CRYPTO_BYTES - offset);
                    fragments.push((offset, &chunk[..take]));
                }
            }
            0x02 | 0x03 => {
                // ACK frame: skip safely if present before CRYPTO.
                let _largest = read_varint(plaintext, &mut pos)?;
                let _delay = read_varint(plaintext, &mut pos)?;
                let range_count = read_varint(plaintext, &mut pos)?;
                let _first_range = read_varint(plaintext, &mut pos)?;
                for _ in 0..range_count.min(64) {
                    let _gap = read_varint(plaintext, &mut pos)?;
                    let _ack = read_varint(plaintext, &mut pos)?;
                }
                if frame_type == 0x03 {
                    let _ect0 = read_varint(plaintext, &mut pos)?;
                    let _ect1 = read_varint(plaintext, &mut pos)?;
                    let _ce = read_varint(plaintext, &mut pos)?;
                }
            }
            _ => break,
        }
    }
    if fragments.is_empty() {
        return None;
    }
    fragments.sort_by_key(|(off, _)| *off);
    let mut stream = Vec::new();
    for (offset, chunk) in fragments {
        if offset > stream.len() {
            break;
        }
        let overlap = stream.len() - offset;
        if overlap < chunk.len() {
            stream.extend_from_slice(&chunk[overlap..]);
        }
    }
    (!stream.is_empty()).then_some(stream)
}

/// Parse a TLS 1.3 handshake message (`ClientHello` = type 1) from CRYPTO bytes.
fn parse_tls_client_hello_message(crypto: &[u8]) -> Option<ClientHello> {
    if crypto.len() < 4 || crypto[0] != 1 {
        return None;
    }
    let body_len =
        ((crypto[1] as usize) << 16) | ((crypto[2] as usize) << 8) | (crypto[3] as usize);
    let body_end = 4usize.checked_add(body_len)?;
    let body = crypto.get(4..body_end)?;
    ClientHello::parse(body)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::netinspect::tls::fingerprint::ja4_with_transport;

    fn encode_varint(val: u64, out: &mut Vec<u8>) {
        if val < 64 {
            out.push(val as u8);
        } else if val < 16_384 {
            out.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
        } else {
            out.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
        }
    }

    fn build_encrypted_initial(version: u32, dcid: &[u8], client_hello_body: &[u8]) -> Vec<u8> {
        let params = version_params(version).unwrap();
        let keys = derive_client_initial_keys(dcid, params).unwrap();

        // Build CRYPTO frame containing TLS handshake message (type=1, len=3B, body).
        let mut tls_msg = Vec::with_capacity(4 + client_hello_body.len());
        tls_msg.push(1);
        let len = client_hello_body.len();
        tls_msg.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        tls_msg.extend_from_slice(client_hello_body);

        let mut plaintext = Vec::new();
        plaintext.push(0x06); // CRYPTO
        encode_varint(0, &mut plaintext);
        encode_varint(tls_msg.len() as u64, &mut plaintext);
        plaintext.extend_from_slice(&tls_msg);
        // Ensure at least 20 bytes for header protection sample.
        while plaintext.len() < 32 {
            plaintext.push(0x00); // PADDING
        }

        let pn: u32 = 2;
        let pn_bytes = pn.to_be_bytes(); // 4-byte packet number (pn_len = 4 => low bits = 3)
        let first_unmasked = 0xc0 | (params.initial_type << 4) | 0x03;

        let mut header = Vec::new();
        header.push(first_unmasked);
        header.extend_from_slice(&version.to_be_bytes());
        header.push(dcid.len() as u8);
        header.extend_from_slice(dcid);
        header.push(0); // scid len
        encode_varint(0, &mut header); // token len
        let payload_len = pn_bytes.len() + plaintext.len() + 16;
        encode_varint(payload_len as u64, &mut header);
        let pn_offset = header.len();
        header.extend_from_slice(&pn_bytes);

        let mut nonce_bytes = keys.iv;
        let pn_be = u64::from(pn).to_be_bytes();
        for i in 0..8 {
            nonce_bytes[4 + i] ^= pn_be[i];
        }

        let aead_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &keys.key).unwrap());
        let mut ciphertext = plaintext;
        aead_key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(&header),
                &mut ciphertext,
            )
            .unwrap();

        let mut packet = header;
        packet.extend_from_slice(&ciphertext);

        // Apply header protection.
        let sample: [u8; 16] = packet[pn_offset + 4..pn_offset + 20].try_into().unwrap();
        let hp_key = HeaderProtectionKey::new(&QUIC_HP_AES_128, &keys.hp).unwrap();
        let mask = hp_key.new_mask(&sample).unwrap();
        packet[0] ^= mask[0] & 0x0f;
        for i in 0..4 {
            packet[pn_offset + i] ^= mask[1 + i];
        }
        packet
    }

    fn sample_tls13_h3_client_hello() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy version
        body.extend_from_slice(&[0x11; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&4u16.to_be_bytes());
        body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        body.extend_from_slice(&0x1302u16.to_be_bytes()); // TLS_AES_256_GCM_SHA384
        body.push(1);
        body.push(0); // compression

        let mut exts = Vec::new();
        // SNI: quic.example.test
        let sni = b"quic.example.test";
        exts.extend_from_slice(&0u16.to_be_bytes());
        exts.extend_from_slice(&((sni.len() + 5) as u16).to_be_bytes());
        exts.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
        exts.push(0);
        exts.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        exts.extend_from_slice(sni);
        // ALPN: h3
        exts.extend_from_slice(&16u16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(b"h3");
        // supported_versions: TLS 1.3
        exts.extend_from_slice(&43u16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        // supported_groups: X25519MLKEM768 (0x11ec), x25519 (0x001d)
        exts.extend_from_slice(&10u16.to_be_bytes());
        exts.extend_from_slice(&6u16.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&0x11ecu16.to_be_bytes());
        exts.extend_from_slice(&0x001du16.to_be_bytes());

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        body
    }

    pub(crate) fn test_quic_v1_initial_packet() -> Vec<u8> {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        build_encrypted_initial(QUIC_V1, &dcid, &sample_tls13_h3_client_hello())
    }

    #[test]
    fn rfc9001_appendix_a1_client_initial_keys_match_exactly() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let keys = derive_client_initial_keys(&dcid, version_params(QUIC_V1).unwrap()).unwrap();
        assert_eq!(hex::encode(keys.key), "1f369613dd76d5467730efcbe3b1a22d");
        assert_eq!(hex::encode(keys.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(hex::encode(keys.hp), "9f50449e04a0e810283a1e9933adedd2");
    }

    #[test]
    fn decrypts_quic_v1_and_v2_initial_client_hello_and_computes_q_ja4() {
        let dcid = hex::decode("8394c8f03e515708").unwrap();
        let ch_body = sample_tls13_h3_client_hello();

        for version in [QUIC_V1, QUIC_V2] {
            let packet = build_encrypted_initial(version, &dcid, &ch_body);
            let parsed = parse_initial_client_hello(&packet).expect("decrypt QUIC Initial");
            assert_eq!(
                parsed.server_name.as_deref(),
                Some(&b"quic.example.test"[..])
            );
            assert_eq!(parsed.alpn, vec![b"h3".to_vec()]);
            assert_eq!(parsed.version(), 0x0304);
            assert!(parsed.groups.contains(&0x11ec));
            let ja4 = ja4_with_transport(&parsed, true);
            assert!(ja4.starts_with("q13d0204h3_"), "unexpected JA4: {ja4}");
        }
    }

    #[test]
    fn damaged_udp_packets_never_panic() {
        for bad in [&[][..], &[0xc0; 10][..], &[0xc0; 64][..], &[0xff; 200][..]] {
            assert!(parse_initial_client_hello(bad).is_none());
        }
    }
}
