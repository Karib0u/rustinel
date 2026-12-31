//! The unencrypted part of an SSH handshake (RFC 4253).
//!
//! Each side sends a version line and then the algorithms it supports, in its
//! order of preference. Both are readable, and so is the prime a server picks
//! for a group exchange. Everything after `SSH_MSG_NEWKEYS` is encrypted.

use md5::{Digest, Md5};

use super::wire::{bit_length, printable, Progress, Reader};

/// Longest version line, with its line ending.
const MAX_VERSION_BYTES: usize = 255;
/// Largest packet an implementation must accept.
const MAX_PACKET_BYTES: usize = 35_000;

const MESSAGE_KEXINIT: u8 = 20;
const MESSAGE_NEWKEYS: u8 = 21;
/// `SSH_MSG_KEX_DH_GEX_GROUP`. Other key exchanges use the number for a
/// message of another shape.
const MESSAGE_GEX_GROUP: u8 = 31;

/// The algorithms one side offered, each list as sent.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KexInit {
    pub kex: String,
    pub host_key: String,
    /// Client to server, then server to client.
    pub ciphers: [String; 2],
    pub macs: [String; 2],
    pub compression: [String; 2],
}

impl KexInit {
    fn parse(payload: &[u8]) -> Option<Self> {
        let mut payload = Reader(payload);
        payload.bytes(16)?;
        let mut list = || payload.vector32().map(|list| printable(list.0));
        Some(Self {
            kex: list()?,
            host_key: list()?,
            ciphers: [list()?, list()?],
            macs: [list()?, list()?],
            compression: [list()?, list()?],
        })
    }
}

/// What one side said about itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Side {
    /// Protocol version, such as `2.0`.
    pub protocol: Option<String>,
    /// Software version and comments, such as `OpenSSH_9.6p1 Ubuntu-3`.
    pub software: Option<String>,
    pub kexinit: Option<KexInit>,
    group_exchange_bits: Option<usize>,
}

/// Both sides of one connection, client first.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Handshake {
    pub client: Side,
    pub server: Side,
}

/// The first algorithm of the client's list that the server also has.
fn agreed(client: &str, server: &str) -> Option<String> {
    client
        .split(',')
        .filter(|name| !name.is_empty())
        .find(|name| server.split(',').any(|other| other == *name))
        .map(str::to_string)
}

impl Handshake {
    fn agree(&self, list: impl Fn(&KexInit) -> &str) -> Option<String> {
        let (client, server) = (self.client.kexinit.as_ref()?, self.server.kexinit.as_ref()?);
        agreed(list(client), list(server))
    }

    pub fn kex(&self) -> Option<String> {
        self.agree(|init| &init.kex)
    }

    pub fn host_key(&self) -> Option<String> {
        self.agree(|init| &init.host_key)
    }

    /// The cipher from the server to the client, which carries the output.
    pub fn cipher(&self) -> Option<String> {
        self.agree(|init| &init.ciphers[1])
    }

    /// The MAC from the server to the client. An authenticated cipher has its
    /// own, and then the negotiated MAC is not used.
    pub fn mac(&self) -> Option<String> {
        let cipher = self.cipher()?;
        if cipher.contains("gcm") || cipher.contains("poly1305") {
            return None;
        }
        self.agree(|init| &init.macs[1])
    }

    /// Size of the prime of a finite-field key exchange, when it is known.
    pub fn dh_bits(&self) -> Option<usize> {
        let kex = self.kex()?;
        if kex.starts_with("diffie-hellman-group-exchange") {
            return self.server.group_exchange_bits;
        }
        let group = kex.strip_prefix("diffie-hellman-group")?;
        match group.split('-').next()? {
            "1" => Some(1_024),
            "14" => Some(2_048),
            "15" => Some(3_072),
            "16" => Some(4_096),
            "17" => Some(6_144),
            "18" => Some(8_192),
            _ => None,
        }
    }

    /// Whether the key exchange includes a post-quantum algorithm.
    pub fn is_post_quantum(&self) -> Option<bool> {
        self.kex()
            .map(|kex| kex.contains("mlkem") || kex.contains("sntrup"))
    }
}

fn hassh(init: &KexInit, direction: usize) -> String {
    let text = [
        init.kex.as_str(),
        &init.ciphers[direction],
        &init.macs[direction],
        &init.compression[direction],
    ]
    .join(";");
    hex::encode(Md5::digest(text))
}

impl Side {
    pub fn is_empty(&self) -> bool {
        self.software.is_none()
    }

    /// The HASSH fingerprint of this side as a client.
    pub fn hassh(&self) -> Option<String> {
        self.kexinit.as_ref().map(|init| hassh(init, 0))
    }

    /// The HASSH fingerprint of this side as a server.
    pub fn hassh_server(&self) -> Option<String> {
        self.kexinit.as_ref().map(|init| hassh(init, 1))
    }

    /// Whether this side's key exchange list says it is the client, and `None`
    /// when it does not say. OpenSSH marks both roles.
    pub fn claims_client(&self) -> Option<bool> {
        let kex = &self.kexinit.as_ref()?.kex;
        let has = |marker: &str| kex.split(',').any(|name| name.starts_with(marker));
        if has("ext-info-c") || has("kex-strict-c-") {
            Some(true)
        } else if has("ext-info-s") || has("kex-strict-s-") {
            Some(false)
        } else {
            None
        }
    }
}

/// Reads one direction of an SSH connection.
#[derive(Debug, Default)]
pub struct SshReader {
    buffer: Vec<u8>,
    finished: Option<Progress>,
}

impl SshReader {
    pub fn buffered(&self) -> usize {
        self.buffer.len()
    }

    /// Read the next in-order bytes of the stream.
    pub fn push(&mut self, data: &[u8], side: &mut Side) -> Progress {
        if let Some(finished) = self.finished {
            return finished;
        }
        self.buffer.extend_from_slice(data);
        let progress = self.read(side);
        if progress != Progress::NeedMore {
            self.finished = Some(progress);
            self.buffer = Vec::new();
        }
        progress
    }

    fn read(&mut self, side: &mut Side) -> Progress {
        let mut consumed = 0;
        if side.software.is_none() {
            let head = &self.buffer[..self.buffer.len().min(MAX_VERSION_BYTES)];
            let Some(end) = head.iter().position(|byte| *byte == b'\n') else {
                return if head.len() == MAX_VERSION_BYTES {
                    Progress::Unrecognized
                } else {
                    Progress::NeedMore
                };
            };
            let line = head[..end].strip_suffix(b"\r").unwrap_or(&head[..end]);
            let Some((protocol, software)) = line.strip_prefix(b"SSH-").and_then(|rest| {
                let dash = rest.iter().position(|byte| *byte == b'-')?;
                Some((&rest[..dash], &rest[dash + 1..]))
            }) else {
                return Progress::Unrecognized;
            };
            side.protocol = Some(printable(protocol));
            side.software = Some(printable(software));
            consumed = end + 1;
        }
        let progress = loop {
            let mut rest = Reader(&self.buffer[consumed..]);
            let Some(length) = rest.u32() else {
                break Progress::NeedMore;
            };
            let length = length as usize;
            // A packet holds at least its padding length and one byte.
            if !(2..=MAX_PACKET_BYTES).contains(&length) {
                break Progress::Done;
            }
            let Some(packet) = rest.bytes(length) else {
                break Progress::NeedMore;
            };
            consumed += 4 + length;
            let padding = usize::from(packet[0]);
            let Some(([kind], body)) = packet[1..]
                .get(..(length - 1).saturating_sub(padding))
                .and_then(|payload| payload.split_first_chunk::<1>())
            else {
                break Progress::Done;
            };
            match *kind {
                MESSAGE_KEXINIT if side.kexinit.is_none() => {
                    side.kexinit = KexInit::parse(body);
                    if side.kexinit.is_none() {
                        break Progress::Done;
                    }
                }
                MESSAGE_GEX_GROUP => {
                    side.group_exchange_bits = group_exchange_bits(body);
                    break Progress::Done;
                }
                MESSAGE_NEWKEYS => break Progress::Done,
                _ => {}
            }
        };
        self.buffer.drain(..consumed);
        progress
    }
}

/// The size of the prime when the message is exactly a prime and a generator.
fn group_exchange_bits(body: &[u8]) -> Option<usize> {
    let mut body = Reader(body);
    let prime = body.vector32()?;
    body.vector32()?;
    body.is_empty().then(|| bit_length(prime.0)).flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(value: &[u8]) -> Vec<u8> {
        [&(value.len() as u32).to_be_bytes()[..], value].concat()
    }

    fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
        let padding = 4;
        let mut packet = ((body.len() + 2 + padding) as u32).to_be_bytes().to_vec();
        packet.extend([padding as u8, kind]);
        packet.extend(body);
        packet.extend(vec![0; padding]);
        packet
    }

    fn kexinit(lists: [&str; 8]) -> Vec<u8> {
        let mut body = vec![7; 16];
        for list in lists {
            body.extend(string(list.as_bytes()));
        }
        body.extend([0; 13]);
        packet(MESSAGE_KEXINIT, &body)
    }

    fn read(stream: &[u8], step: usize) -> (Side, Progress) {
        let mut reader = SshReader::default();
        let mut side = Side::default();
        let mut progress = Progress::NeedMore;
        for chunk in stream.chunks(step) {
            progress = reader.push(chunk, &mut side);
        }
        (side, progress)
    }

    fn client() -> Vec<u8> {
        let lists = [
            "mlkem768x25519-sha256,diffie-hellman-group-exchange-sha256,ext-info-c",
            "ssh-ed25519,rsa-sha2-512",
            "aes128-ctr,aes128-gcm@openssh.com",
            "aes128-ctr,aes128-gcm@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
        ];
        [&b"SSH-2.0-OpenSSH_10.0 test\r\n"[..], &kexinit(lists)].concat()
    }

    fn server(ciphers: &str) -> Vec<u8> {
        let lists = [
            "diffie-hellman-group-exchange-sha256,ext-info-s",
            "rsa-sha2-512",
            ciphers,
            ciphers,
            "hmac-sha2-256",
            "hmac-sha2-256",
            "none",
            "none",
        ];
        let mut prime = vec![0, 0x80];
        prime.extend([1; 127]);
        let group = [string(&prime), string(&[2])].concat();
        [
            &b"SSH-2.0-dropbear_2022.83\r\n"[..],
            &kexinit(lists),
            &packet(MESSAGE_GEX_GROUP, &group),
        ]
        .concat()
    }

    #[test]
    fn both_sides_agree_on_the_first_common_algorithm() {
        for step in [1, 7, 10_000] {
            let handshake = Handshake {
                client: read(&client(), step).0,
                server: read(&server("aes128-ctr"), step).0,
            };
            assert_eq!(handshake.client.protocol.as_deref(), Some("2.0"));
            assert_eq!(
                handshake.client.software.as_deref(),
                Some("OpenSSH_10.0 test")
            );
            assert_eq!(
                handshake.kex().as_deref(),
                Some("diffie-hellman-group-exchange-sha256")
            );
            assert_eq!(handshake.host_key().as_deref(), Some("rsa-sha2-512"));
            assert_eq!(handshake.cipher().as_deref(), Some("aes128-ctr"));
            assert_eq!(handshake.mac().as_deref(), Some("hmac-sha2-256"));
            assert_eq!(handshake.dh_bits(), Some(1_024));
            assert_eq!(handshake.is_post_quantum(), Some(false));
            assert_eq!(handshake.client.claims_client(), Some(true));
            assert_eq!(handshake.server.claims_client(), Some(false));
        }
    }

    #[test]
    fn an_authenticated_cipher_has_no_separate_mac() {
        let handshake = Handshake {
            client: read(&client(), 100).0,
            server: read(&server("aes128-gcm@openssh.com"), 100).0,
        };
        assert_eq!(
            handshake.cipher().as_deref(),
            Some("aes128-gcm@openssh.com")
        );
        assert_eq!(handshake.mac(), None);
    }

    #[test]
    fn a_curve_reply_is_not_mistaken_for_a_prime() {
        // Host key, public key, and signature: three strings, not two.
        let reply = [string(b"key"), string(&[9; 32]), string(b"signature")].concat();
        assert_eq!(group_exchange_bits(&reply), None);
    }

    #[test]
    fn damaged_streams_never_panic() {
        let stream = server("aes128-ctr");
        for at in 0..stream.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut damaged = stream.clone();
                damaged[at] = value;
                read(&damaged, 13);
            }
        }
        assert_eq!(read(&[b'S'; 400], 400).1, Progress::Unrecognized);
    }
}
