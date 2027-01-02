//! Pure packet parsing, shared by the macOS `/dev/bpf` sensor and `netinspect`.
//!
//! Parses a captured link-layer frame down to its transport header. The parser
//! is deliberately defensive: it consumes untrusted bytes off the wire, never
//! panics, and bails out (`None`) on anything malformed or unsupported.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Link-layer header types reported by `BIOCGDLT`.
pub(crate) const DLT_NULL: u32 = 0;
pub(crate) const DLT_RAW: u32 = 12;
pub(crate) const DLT_LOOP: u32 = 108;
pub(crate) const DLT_EN10MB: u32 = 1;
/// Linux cooked captures, which `tcpdump -i any` writes. Capture files only.
pub(crate) const DLT_LINUX_SLL: u32 = 113;
pub(crate) const DLT_LINUX_SLL2: u32 = 276;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const ETHERTYPE_VLAN: u16 = 0x8100;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

/// TCP control-flag bits used to follow a connection.
pub(crate) const TCP_FLAG_FIN: u8 = 0x01;
pub(crate) const TCP_FLAG_SYN: u8 = 0x02;
pub(crate) const TCP_FLAG_RST: u8 = 0x04;
pub(crate) const TCP_FLAG_ACK: u8 = 0x10;

/// Parsed transport header for a captured packet.
pub(crate) enum Transport<'a> {
    Tcp {
        src_port: u16,
        dst_port: u16,
        seq: u32,
        flags: u8,
        payload: &'a [u8],
    },
    /// Only the live macOS sensor reads these.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Udp {
        src_port: u16,
        dst_port: u16,
        payload: &'a [u8],
    },
}

/// A captured packet parsed down to its transport layer.
pub(crate) struct ParsedPacket<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub transport: Transport<'a>,
}

/// Parse a captured link-layer frame into a [`ParsedPacket`].
pub(crate) fn parse(link_type: u32, frame: &[u8]) -> Option<ParsedPacket<'_>> {
    let l3 = strip_link_layer(link_type, frame)?;
    parse_ip(l3)
}

/// Whether the live `/dev/bpf` sensor can open a device with this link type.
#[cfg(target_os = "macos")]
pub(crate) fn supports_link_type(link_type: u32) -> bool {
    matches!(link_type, DLT_NULL | DLT_LOOP | DLT_RAW | DLT_EN10MB)
}

/// Strip the link-layer header and return the network-layer (L3) bytes.
fn strip_link_layer(link_type: u32, frame: &[u8]) -> Option<&[u8]> {
    match link_type {
        // Loopback/null: a 4-byte address-family prefix. The IP version nibble
        // disambiguates v4/v6, so the family value itself is not needed.
        DLT_NULL | DLT_LOOP => frame.get(4..),
        DLT_RAW => Some(frame),
        DLT_EN10MB => {
            let ethertype = u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]);
            match ethertype {
                ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => frame.get(14..),
                ETHERTYPE_VLAN => {
                    let inner = u16::from_be_bytes([*frame.get(16)?, *frame.get(17)?]);
                    match inner {
                        ETHERTYPE_IPV4 | ETHERTYPE_IPV6 => frame.get(18..),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        DLT_LINUX_SLL => cooked_payload(frame, 14, 16),
        DLT_LINUX_SLL2 => cooked_payload(frame, 0, 20),
        _ => None,
    }
}

/// The L3 bytes of a Linux cooked frame, whose protocol field sits at
/// `protocol_at` inside a `header_len` byte header.
fn cooked_payload(frame: &[u8], protocol_at: usize, header_len: usize) -> Option<&[u8]> {
    let protocol = u16::from_be_bytes([*frame.get(protocol_at)?, *frame.get(protocol_at + 1)?]);
    matches!(protocol, ETHERTYPE_IPV4 | ETHERTYPE_IPV6)
        .then(|| frame.get(header_len..))
        .flatten()
}

/// Drop the link-layer padding after an IP packet of `length` bytes.
///
/// Ethernet pads short frames, and those zeros are not payload. A length of
/// zero means the length is not known yet: segmentation offload hands the
/// capture point a packet before the network card has filled it in.
fn trim_padding(l3: &[u8], length: usize) -> &[u8] {
    match length {
        0 => l3,
        length => l3.get(..length).unwrap_or(l3),
    }
}

fn parse_ip(l3: &[u8]) -> Option<ParsedPacket<'_>> {
    match l3.first()? >> 4 {
        4 => parse_ipv4(l3),
        6 => parse_ipv6(l3),
        _ => None,
    }
}

fn parse_ipv4(l3: &[u8]) -> Option<ParsedPacket<'_>> {
    if l3.len() < 20 {
        return None;
    }
    let ihl = usize::from(l3[0] & 0x0f) * 4;
    if ihl < 20 || l3.len() < ihl {
        return None;
    }
    // Only the first fragment carries the transport header.
    if u16::from_be_bytes([l3[6], l3[7]]) & 0x1fff != 0 {
        return None;
    }
    let l3 = trim_padding(l3, usize::from(u16::from_be_bytes([l3[2], l3[3]])));
    let protocol = *l3.get(9)?;
    if l3.len() < 20 {
        return None;
    }
    let src = Ipv4Addr::new(l3[12], l3[13], l3[14], l3[15]);
    let dst = Ipv4Addr::new(l3[16], l3[17], l3[18], l3[19]);
    let transport = parse_transport(protocol, l3.get(ihl..)?)?;
    Some(ParsedPacket {
        src_ip: IpAddr::V4(src),
        dst_ip: IpAddr::V4(dst),
        transport,
    })
}

const IPPROTO_HOPOPTS: u8 = 0;
const IPPROTO_ROUTING: u8 = 43;
const IPPROTO_FRAGMENT: u8 = 44;
const IPPROTO_DSTOPTS: u8 = 60;
const MAX_IPV6_EXT_HEADERS: usize = 8;

fn parse_ipv6(l3: &[u8]) -> Option<ParsedPacket<'_>> {
    if l3.len() < 40 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([l3[4], l3[5]]));
    let l3 = trim_padding(
        l3,
        if payload_len == 0 {
            0
        } else {
            40 + payload_len
        },
    );
    let mut next_header = l3[6];
    let mut src = [0u8; 16];
    src.copy_from_slice(&l3[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&l3[24..40]);

    let mut offset = 40usize;
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_header {
            IPPROTO_HOPOPTS | IPPROTO_ROUTING | IPPROTO_DSTOPTS => {
                let hdr = l3.get(offset..offset + 2)?;
                let len = (usize::from(hdr[1]) + 1) * 8;
                if offset.checked_add(len)? > l3.len() {
                    return None;
                }
                next_header = hdr[0];
                offset += len;
            }
            IPPROTO_FRAGMENT => {
                let hdr = l3.get(offset..offset + 8)?;
                let frag_offset = u16::from_be_bytes([hdr[2], hdr[3]]) >> 3;
                if frag_offset != 0 {
                    return None;
                }
                next_header = hdr[0];
                offset += 8;
            }
            _ => break,
        }
    }

    let transport = parse_transport(next_header, l3.get(offset..)?)?;
    Some(ParsedPacket {
        src_ip: IpAddr::V6(Ipv6Addr::from(src)),
        dst_ip: IpAddr::V6(Ipv6Addr::from(dst)),
        transport,
    })
}

fn parse_transport(protocol: u8, l4: &[u8]) -> Option<Transport<'_>> {
    match protocol {
        IPPROTO_TCP => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_offset = usize::from(l4[12] >> 4) * 4;
            if data_offset < 20 || l4.len() < data_offset {
                return None;
            }
            Some(Transport::Tcp {
                src_port,
                dst_port,
                seq: u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]),
                flags: l4[13],
                payload: l4.get(data_offset..).unwrap_or(&[]),
            })
        }
        IPPROTO_UDP => {
            if l4.len() < 8 {
                return None;
            }
            Some(Transport::Udp {
                src_port: u16::from_be_bytes([l4[0], l4[1]]),
                dst_port: u16::from_be_bytes([l4[2], l4[3]]),
                payload: l4.get(8..).unwrap_or(&[]),
            })
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build an Ethernet + IPv4 + TCP frame with the given ports and flags.
    fn ethernet_ipv4_tcp(
        src: [u8; 4],
        dst: [u8; 4],
        src_port: u16,
        dst_port: u16,
        flags: u8,
    ) -> Vec<u8> {
        let mut frame = vec![0u8; 14];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        // IPv4 header (20 bytes, IHL=5).
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = IPPROTO_TCP;
        ip[12..16].copy_from_slice(&src);
        ip[16..20].copy_from_slice(&dst);
        // TCP header (20 bytes, data offset = 5).
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = flags;
        frame.extend(ip);
        frame.extend(tcp);
        frame
    }

    #[test]
    fn parses_ethernet_ipv4_tcp() {
        let frame = ethernet_ipv4_tcp([10, 0, 0, 5], [93, 184, 216, 34], 51324, 443, TCP_FLAG_SYN);
        let parsed = parse(DLT_EN10MB, &frame).expect("frame should parse");
        assert_eq!(parsed.src_ip.to_string(), "10.0.0.5");
        assert_eq!(parsed.dst_ip.to_string(), "93.184.216.34");
        match parsed.transport {
            Transport::Tcp {
                src_port,
                dst_port,
                flags,
                ..
            } => {
                assert_eq!(src_port, 51324);
                assert_eq!(dst_port, 443);
                assert_eq!(flags, TCP_FLAG_SYN);
            }
            other => panic!("unexpected transport: {}", transport_kind(&other)),
        }
    }

    fn transport_kind(transport: &Transport) -> &'static str {
        match transport {
            Transport::Tcp { .. } => "tcp",
            Transport::Udp { .. } => "udp",
        }
    }

    /// Build an Ethernet + IPv4 + UDP frame carrying `udp_payload`.
    fn ethernet_ipv4_udp(dst_port: u16, udp_payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0u8; 14];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = IPPROTO_UDP;
        ip[12..16].copy_from_slice(&[10, 0, 0, 5]);
        ip[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let mut udp = vec![0u8; 8];
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        frame.extend(ip);
        frame.extend(udp);
        frame.extend_from_slice(udp_payload);
        frame
    }

    #[test]
    fn parses_ethernet_ipv4_udp() {
        let frame = ethernet_ipv4_udp(53, &[0xab, 0xcd]);
        let parsed = parse(DLT_EN10MB, &frame).expect("udp frame should parse");
        match parsed.transport {
            Transport::Udp {
                dst_port, payload, ..
            } => {
                assert_eq!(dst_port, 53);
                assert_eq!(payload, &[0xab, 0xcd]);
            }
            other => panic!("unexpected transport: {}", transport_kind(&other)),
        }
    }

    #[test]
    fn parses_null_link_layer() {
        let mut frame = vec![0u8; 4]; // 4-byte address family prefix
        frame[0] = 2; // AF_INET, ignored by the parser
        let tcp_frame = ethernet_ipv4_tcp([127, 0, 0, 1], [127, 0, 0, 1], 1, 53, TCP_FLAG_SYN);
        frame.extend_from_slice(&tcp_frame[14..]); // IP + TCP, no ethernet header
        let parsed = parse(DLT_NULL, &frame).expect("null frame should parse");
        assert_eq!(parsed.dst_ip.to_string(), "127.0.0.1");
    }

    #[test]
    fn rejects_non_ip_ethertype() {
        let mut frame = vec![0u8; 60];
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes()); // ARP
        assert!(parse(DLT_EN10MB, &frame).is_none());
    }

    #[test]
    fn rejects_truncated_ip_header() {
        let mut frame = vec![0u8; 14];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        frame.extend_from_slice(&[0x45, 0, 0]); // partial IPv4 header
        assert!(parse(DLT_EN10MB, &frame).is_none());
    }
    #[test]
    fn parses_raw_and_loop_ipv4_and_ipv6() {
        let ethernet = ethernet_ipv4_tcp([127, 0, 0, 1], [127, 0, 0, 1], 51000, 53, TCP_FLAG_SYN);
        let ipv4 = &ethernet[14..];
        let mut ipv6 = vec![0u8; 40];
        ipv6[0] = 0x60;
        ipv6[6] = IPPROTO_TCP;
        ipv6.extend_from_slice(&ethernet[34..]);
        for ip in [ipv4, ipv6.as_slice()] {
            assert!(parse(DLT_RAW, ip).is_some());
            for dlt in [DLT_NULL, DLT_LOOP] {
                let family = if ip[0] >> 4 == 4 { 2u32 } else { 30u32 };
                let prefix = if dlt == DLT_NULL {
                    family.to_ne_bytes()
                } else {
                    family.to_be_bytes()
                };
                let mut frame = prefix.to_vec();
                frame.extend_from_slice(ip);
                assert!(parse(dlt, &frame).is_some());
                assert!(parse(dlt, &frame[..3]).is_none());
            }
        }
        assert!(parse(DLT_RAW, &[]).is_none());
        assert!(parse(DLT_RAW, &[0xff; 64]).is_none());
    }

    fn payload_len(frame: &[u8]) -> Option<usize> {
        match parse(DLT_EN10MB, frame)?.transport {
            Transport::Tcp { payload, .. } | Transport::Udp { payload, .. } => Some(payload.len()),
        }
    }

    #[test]
    fn ethernet_padding_is_not_payload_and_an_offloaded_length_is_unknown() {
        let mut frame = ethernet_ipv4_tcp([10, 0, 0, 5], [192, 0, 2, 1], 51000, 443, TCP_FLAG_ACK);
        frame[16..18].copy_from_slice(&43u16.to_be_bytes());
        frame.extend([1, 2, 3, 0, 0, 0]);
        assert_eq!(payload_len(&frame), Some(3));
        // Segmentation offload leaves the length for the network card to fill.
        frame[16..18].copy_from_slice(&[0, 0]);
        assert_eq!(payload_len(&frame), Some(6));
        // A capture that kept less than the packet yields what it kept.
        frame[16..18].copy_from_slice(&1_500u16.to_be_bytes());
        assert_eq!(payload_len(&frame), Some(6));
    }

    #[test]
    fn a_later_ipv4_fragment_has_no_ports_to_read() {
        let mut frame = ethernet_ipv4_tcp([10, 0, 0, 5], [192, 0, 2, 1], 51000, 443, TCP_FLAG_SYN);
        frame[20..22].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(parse(DLT_EN10MB, &frame).is_some(), "the first fragment");
        frame[20..22].copy_from_slice(&0x0010u16.to_be_bytes());
        assert!(parse(DLT_EN10MB, &frame).is_none());
    }

    #[test]
    fn linux_cooked_frames_parse() {
        let ethernet = ethernet_ipv4_tcp([10, 0, 0, 5], [192, 0, 2, 1], 51000, 443, TCP_FLAG_SYN);
        for (link_type, protocol_at, header_len) in
            [(DLT_LINUX_SLL, 14, 16), (DLT_LINUX_SLL2, 0, 20)]
        {
            let mut frame = vec![0u8; header_len];
            frame[protocol_at..protocol_at + 2].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            frame.extend_from_slice(&ethernet[14..]);
            assert!(parse(link_type, &frame).is_some());
            assert!(parse(link_type, &frame[..header_len - 1]).is_none());
        }
    }
}
