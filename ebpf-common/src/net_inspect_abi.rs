//! TCP stream prefixes copied for network inspection.
//!
//! The kernel copies the first bytes of each direction of a TCP connection
//! that opens like a protocol userspace can read, and nothing else.

/// Runtime layout and limits, written once by the loader.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetInspectConfig {
    /// `msghdr.msg_iter`.
    pub msg_iter: u32,
    /// Fields of `iov_iter`, from its start.
    pub iter_type: u32,
    pub iov_offset: u32,
    /// The `iovec` array pointer, and the user pointer of a single buffer.
    pub iov: u32,
    pub nr_segs: u32,
    /// Bits of the type byte that hold the type. Before Linux 5.14 it also
    /// holds the direction.
    pub type_mask: u32,
    pub type_iovec: u32,
    /// `u32::MAX` before Linux 6.0, which has no single buffer type.
    pub type_ubuf: u32,
    /// Bytes copied per direction.
    pub max_bytes: u32,
    pub enabled: u32,
}

/// Payload capacities of the three record sizes, each a power of two and one
/// more than the longest payload it carries. A short message does not reserve
/// ring space for a long one.
pub const NET_CHUNK_SMALL: usize = 512;
pub const NET_CHUNK_MEDIUM: usize = 2_048;
pub const NET_CHUNK_LARGE: usize = 4_096;

/// [`NetChunkHeader::kind`]: bytes the process sent.
pub const NET_CHUNK_SENT: u8 = 1;
/// [`NetChunkHeader::kind`]: bytes the process received.
pub const NET_CHUNK_RECEIVED: u8 = 2;
/// [`NetChunkHeader::kind`]: the socket was closed. There is no payload.
pub const NET_CHUNK_CLOSED: u8 = 3;
/// [`NetChunkHeader::kind`]: a single outbound UDP datagram (e.g. QUIC Initial).
pub const NET_CHUNK_UDP_DATAGRAM: u8 = 4;

/// What every record starts with. The payload follows it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetChunkHeader {
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Kernel address of the socket. The kernel reuses addresses, so
    /// `flow_id` tells two sockets apart.
    pub socket: u64,
    /// When the kernel side first saw the socket.
    pub flow_id: u64,
    /// Sensor-minted identity of the process that made the call.
    pub process_start_time: u64,
    /// Thread group ID.
    pub pid: u32,
    /// Effective UID.
    pub uid: u32,
    /// Position of the payload in its direction of the stream.
    pub offset: u32,
    /// Number of valid payload bytes.
    pub payload_len: u16,
    pub family: u16,
    pub local_port: u16,
    pub remote_port: u16,
    /// One of the `NET_CHUNK_*` kinds.
    pub kind: u8,
    pub _pad: [u8; 3],
    pub local: [u8; 16],
    pub remote: [u8; 16],
}

const _: () = assert!(core::mem::size_of::<NetChunkHeader>() == 96);
const _: () = assert!(
    core::mem::offset_of!(NetChunkHeader, pid) == 40
        && core::mem::offset_of!(NetChunkHeader, kind) == 60
        && core::mem::offset_of!(NetChunkHeader, local) == 64,
    "NetChunkHeader layout changed"
);

/// Whether a stream that starts with these bytes is worth copying: a TLS
/// record that opens or refuses a handshake, an SSH version line, or a
/// cleartext HTTP/1.x request/response header.
///
/// `length` is how many of the four bytes are valid. Fewer than four are judged
/// on what there is.
#[inline(always)]
pub fn recognized_start(start: [u8; 4], length: u64) -> bool {
    let matches_prefix = |p: [u8; 4]| -> bool {
        (length < 1 || start[0] == p[0])
            && (length < 2 || start[1] == p[1])
            && (length < 3 || start[2] == p[2])
            && (length < 4 || start[3] == p[3])
    };
    match start[0] {
        0x15 | 0x16 => length < 2 || start[1] == 3,
        b'S' => matches_prefix(*b"SSH-"),
        b'G' => matches_prefix(*b"GET "),
        b'P' => matches_prefix(*b"POST") || matches_prefix(*b"PUT ") || matches_prefix(*b"PATC"),
        b'H' => matches_prefix(*b"HEAD") || matches_prefix(*b"HTTP"),
        b'D' => matches_prefix(*b"DELE"),
        b'O' => matches_prefix(*b"OPTI"),
        b'C' => matches_prefix(*b"CONN"),
        b'T' => matches_prefix(*b"TRAC"),
        _ => false,
    }
}

/// Whether a chunk opens a TLS application data record, after which nothing in
/// that direction is readable.
#[inline(always)]
pub fn opens_encrypted_record(start: [u8; 4], length: u64) -> bool {
    length >= 4
        && start[0] == 0x17
        && start[1] == 3
        && (1..=3).contains(&start[2])
        && start[3] <= 0x41
}

/// Whether a UDP datagram begins with a QUIC v1 (RFC 9001) or QUIC v2
/// (RFC 9369) Initial long-header packet.
#[inline(always)]
pub fn is_quic_initial_start(start: [u8; 5]) -> bool {
    let form_and_type = start[0] & 0xf0;
    let version = u32::from_be_bytes([start[1], start[2], start[3], start[4]]);
    (form_and_type == 0xc0 && version == 0x0000_0001)
        || (form_and_type == 0xd0 && version == 0x6b33_43cf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_tls_ssh_and_http_openings_are_copied() {
        assert!(recognized_start([0x16, 3, 1, 2], 4));
        assert!(recognized_start([0x15, 3, 3, 0], 4));
        assert!(recognized_start(*b"SSH-", 4));
        assert!(recognized_start(*b"GET ", 4));
        assert!(recognized_start(*b"POST", 4));
        assert!(recognized_start(*b"HTTP", 4));
        assert!(recognized_start([0x16, 0, 0, 0], 1), "one byte so far");
        assert!(recognized_start([b'S', b'S', 0, 0], 2));
        for start in [*b"SMTP", [0x16, 2, 0, 0], [0x17, 3, 3, 0], [0; 4]] {
            assert!(!recognized_start(start, 4), "{start:?}");
        }
    }

    #[test]
    fn encrypted_records_are_told_from_handshakes() {
        assert!(opens_encrypted_record([0x17, 3, 3, 0x40], 4));
        assert!(opens_encrypted_record([0x17, 3, 1, 0x01], 4));
        assert!(opens_encrypted_record([0x17, 3, 2, 0x01], 4));
        assert!(!opens_encrypted_record([0x17, 3, 0, 0x01], 4));
        assert!(!opens_encrypted_record([0x17, 3, 3, 0x40], 3));
        assert!(!opens_encrypted_record([0x16, 3, 3, 0], 4));
        assert!(!opens_encrypted_record([0x17, 3, 3, 0x50], 4));
    }

    #[test]
    fn only_quic_v1_and_v2_initial_datagrams_are_copied() {
        // QUIC v1 Initial (long header 0x80 | fixed 0x40 | type 0x00 | pn_len bits)
        assert!(is_quic_initial_start([0xc3, 0x00, 0x00, 0x00, 0x01]));
        // QUIC v2 Initial (long header 0x80 | fixed 0x40 | type 0x10 | pn_len bits)
        assert!(is_quic_initial_start([0xd1, 0x6b, 0x33, 0x43, 0xcf]));
        // Wrong packet types / versions / short headers / non-QUIC UDP
        assert!(!is_quic_initial_start([0xd0, 0x00, 0x00, 0x00, 0x01]));
        assert!(!is_quic_initial_start([0xc0, 0x6b, 0x33, 0x43, 0xcf]));
        assert!(!is_quic_initial_start([0x40, 0x00, 0x00, 0x00, 0x01]));
        assert!(!is_quic_initial_start([0x00, 0x00, 0x00, 0x00, 0x01]));
    }
}

#[cfg(feature = "aya")]
crate::impl_pod!(NetInspectConfig, NetChunkHeader);
