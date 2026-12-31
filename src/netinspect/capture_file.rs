//! Reader for `pcap` and `pcapng` capture files.
//!
//! The file is untrusted. Every length is checked against a fixed ceiling
//! before anything is allocated, and a file that ends in the middle of a record
//! (a killed `tcpdump` leaves one) yields the packets before it.

use std::io::{self, Read};

use anyhow::{bail, Context};

use crate::sensor::packet;

/// Largest packet accepted, which is libpcap's own snap length ceiling.
const MAX_PACKET_BYTES: usize = 262_144;
/// Largest `pcapng` block that is read into memory: a packet and its options.
const MAX_BLOCK_BYTES: usize = MAX_PACKET_BYTES + 65_536;
/// Interfaces one `pcapng` section may describe.
const MAX_INTERFACES: usize = 4_096;

const PCAPNG_SECTION: u32 = 0x0a0d_0d0a;
const PCAPNG_INTERFACE: u32 = 1;
const PCAPNG_SIMPLE_PACKET: u32 = 3;
const PCAPNG_ENHANCED_PACKET: u32 = 6;
const PCAPNG_BYTE_ORDER: u32 = 0x1a2b_3c4d;
const OPTION_TIME_RESOLUTION: u16 = 9;
const OPTION_TIME_OFFSET: u16 = 14;

/// Whether a file that starts with `magic` is a capture file.
pub fn is_capture_file(magic: [u8; 4]) -> bool {
    classic_format(magic).is_some() || u32::from_be_bytes(magic) == PCAPNG_SECTION
}

/// One captured packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    /// Nanoseconds since the Unix epoch.
    pub time_ns: u64,
    /// `DLT_*` link type of `data`.
    pub link_type: u32,
    pub data: Vec<u8>,
    /// Length on the wire, which exceeds `data` when the capture cut the packet.
    pub wire_len: usize,
}

#[derive(Debug, Clone, Copy)]
struct Order {
    big_endian: bool,
}

impl Order {
    fn u16(self, bytes: &[u8], at: usize) -> Option<u16> {
        let bytes = bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.big_endian {
            u16::from_be_bytes(bytes)
        } else {
            u16::from_le_bytes(bytes)
        })
    }

    fn u32(self, bytes: &[u8], at: usize) -> Option<u32> {
        let bytes = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.big_endian {
            u32::from_be_bytes(bytes)
        } else {
            u32::from_le_bytes(bytes)
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct Interface {
    link_type: u32,
    /// Clock ticks per second.
    ticks: u64,
    offset_secs: i64,
}

enum Format {
    Classic {
        order: Order,
        link_type: u32,
        nanoseconds: bool,
    },
    Pcapng {
        order: Order,
        interfaces: Vec<Interface>,
    },
}

/// Streams the packets of one capture file.
pub struct CaptureReader<R> {
    input: R,
    format: Format,
    cut_short: bool,
    done: bool,
}

/// What a fixed-size read found.
enum Filled {
    Full,
    /// The input ended before the first byte.
    End,
    /// The input ended part way through.
    Partial,
}

fn fill(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<Filled> {
    let mut filled = 0;
    while filled < buffer.len() {
        match input.read(&mut buffer[filled..]) {
            Ok(0) if filled == 0 => return Ok(Filled::End),
            Ok(0) => return Ok(Filled::Partial),
            Ok(read) => filled += read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }
    Ok(Filled::Full)
}

/// Byte order and time resolution of a classic `pcap` magic number.
fn classic_format(magic: [u8; 4]) -> Option<(Order, bool)> {
    let format = |big_endian, nanoseconds| Some((Order { big_endian }, nanoseconds));
    match u32::from_be_bytes(magic) {
        0xa1b2_c3d4 => format(true, false),
        0xa1b2_3c4d => format(true, true),
        0xd4c3_b2a1 => format(false, false),
        0x4d3c_b2a1 => format(false, true),
        _ => None,
    }
}

/// Map a capture file's `LINKTYPE_*` to the `DLT_*` the packet parser knows.
/// The two differ only for raw IP.
fn dlt(link_type: u32) -> u32 {
    match link_type {
        14 | 101 | 228 | 229 => packet::DLT_RAW,
        other => other,
    }
}

impl<R: Read> CaptureReader<R> {
    /// Read the file header.
    pub fn new(mut input: R) -> anyhow::Result<Self> {
        let mut magic = [0; 4];
        input
            .read_exact(&mut magic)
            .context("the capture file has no header")?;
        let format = if let Some((order, nanoseconds)) = classic_format(magic) {
            let mut header = [0; 20];
            input
                .read_exact(&mut header)
                .context("the capture file header is incomplete")?;
            // The top bits can carry the frame check sequence length.
            let link_type = order.u32(&header, 16).unwrap_or_default() & 0xffff;
            Format::Classic {
                order,
                link_type: dlt(link_type),
                nanoseconds,
            }
        } else if u32::from_be_bytes(magic) == PCAPNG_SECTION {
            Format::Pcapng {
                order: read_section(&mut input)?,
                interfaces: Vec::new(),
            }
        } else {
            bail!("not a pcap or pcapng capture file");
        };
        Ok(Self {
            input,
            format,
            cut_short: false,
            done: false,
        })
    }

    /// Whether the file ended in the middle of a record.
    pub fn cut_short(&self) -> bool {
        self.cut_short
    }

    fn read_packet(&mut self) -> anyhow::Result<Option<Packet>> {
        match self.format {
            Format::Classic {
                order,
                link_type,
                nanoseconds,
            } => self.read_classic(order, link_type, nanoseconds),
            Format::Pcapng { .. } => self.read_pcapng(),
        }
    }

    /// Fill `buffer`, or record that the file ends here.
    fn take(&mut self, buffer: &mut [u8], at_boundary: bool) -> anyhow::Result<bool> {
        match fill(&mut self.input, buffer).context("failed to read the capture file")? {
            Filled::Full => Ok(true),
            Filled::End if at_boundary => Ok(false),
            Filled::End | Filled::Partial => {
                self.cut_short = true;
                Ok(false)
            }
        }
    }

    fn read_classic(
        &mut self,
        order: Order,
        link_type: u32,
        nanoseconds: bool,
    ) -> anyhow::Result<Option<Packet>> {
        let mut header = [0; 16];
        if !self.take(&mut header, true)? {
            return Ok(None);
        }
        let word = |at| order.u32(&header, at).unwrap_or_default();
        let captured = word(8) as usize;
        if captured > MAX_PACKET_BYTES {
            bail!("the capture file is damaged: a packet claims {captured} bytes");
        }
        let mut data = vec![0; captured];
        if !self.take(&mut data, false)? {
            return Ok(None);
        }
        let fraction = u64::from(word(4)) * if nanoseconds { 1 } else { 1_000 };
        Ok(Some(Packet {
            time_ns: u64::from(word(0)) * 1_000_000_000 + fraction,
            link_type,
            data,
            wire_len: word(12) as usize,
        }))
    }

    fn read_pcapng(&mut self) -> anyhow::Result<Option<Packet>> {
        loop {
            let mut header = [0; 4];
            if !self.take(&mut header, true)? {
                return Ok(None);
            }
            if u32::from_be_bytes(header) == PCAPNG_SECTION {
                // A new section restarts interface numbering and can change
                // the byte order.
                self.format = Format::Pcapng {
                    order: read_section(&mut self.input)?,
                    interfaces: Vec::new(),
                };
                continue;
            }
            let Format::Pcapng { order, .. } = self.format else {
                bail!("the capture file changed format");
            };
            let kind = order.u32(&header, 0).unwrap_or_default();
            if !self.take(&mut header, false)? {
                return Ok(None);
            }
            let total = order.u32(&header, 0).unwrap_or_default() as usize;
            if total < 12 || !total.is_multiple_of(4) {
                bail!("the capture file is damaged: a block claims {total} bytes");
            }
            // The body and the repeated length that ends every block.
            let remaining = total - 8;
            let wanted = matches!(
                kind,
                PCAPNG_INTERFACE | PCAPNG_SIMPLE_PACKET | PCAPNG_ENHANCED_PACKET
            );
            if !wanted {
                let skipped = io::copy(
                    &mut self.input.by_ref().take(remaining as u64),
                    &mut io::sink(),
                )
                .context("failed to read the capture file")?;
                if skipped < remaining as u64 {
                    self.cut_short = true;
                    return Ok(None);
                }
                continue;
            }
            if remaining > MAX_BLOCK_BYTES {
                bail!("the capture file is damaged: a block claims {total} bytes");
            }
            let mut body = vec![0; remaining];
            if !self.take(&mut body, false)? {
                return Ok(None);
            }
            body.truncate(remaining - 4);

            let Format::Pcapng { interfaces, .. } = &mut self.format else {
                bail!("the capture file changed format");
            };
            if kind == PCAPNG_INTERFACE {
                if interfaces.len() == MAX_INTERFACES {
                    bail!("the capture file describes more than {MAX_INTERFACES} interfaces");
                }
                interfaces.push(
                    interface(order, &body)
                        .context("the capture file has an invalid interface description")?,
                );
                continue;
            }
            let packet = if kind == PCAPNG_ENHANCED_PACKET {
                enhanced_packet(order, interfaces, body)
            } else {
                simple_packet(order, interfaces, body)
            };
            return packet
                .context("the capture file has an invalid packet block")
                .map(Some);
        }
    }
}

impl<R: Read> Iterator for CaptureReader<R> {
    type Item = anyhow::Result<Packet>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let packet = self.read_packet().transpose();
        self.done = !matches!(packet, Some(Ok(_)));
        packet
    }
}

/// Read a section header after its block type and return its byte order.
fn read_section(input: &mut impl Read) -> anyhow::Result<Order> {
    let mut header = [0; 8];
    input
        .read_exact(&mut header)
        .context("the capture file section header is incomplete")?;
    let order = [true, false]
        .map(|big_endian| Order { big_endian })
        .into_iter()
        .find(|order| order.u32(&header, 4) == Some(PCAPNG_BYTE_ORDER))
        .context("the capture file section header is invalid")?;
    let total = order.u32(&header, 0).unwrap_or_default();
    let rest = u64::from(total.checked_sub(12).context("invalid section length")?);
    let skipped = io::copy(&mut input.by_ref().take(rest), &mut io::sink())
        .context("failed to read the capture file")?;
    if skipped < rest {
        bail!("the capture file section header is incomplete");
    }
    Ok(order)
}

fn interface(order: Order, body: &[u8]) -> Option<Interface> {
    let mut interface = Interface {
        link_type: dlt(u32::from(order.u16(body, 0)?)),
        ticks: 1_000_000,
        offset_secs: 0,
    };
    let mut at = 8;
    while let (Some(code), Some(length)) = (order.u16(body, at), order.u16(body, at + 2)) {
        let length = usize::from(length);
        let value = body.get(at + 4..at + 4 + length)?;
        match (code, value) {
            (0, _) => break,
            (OPTION_TIME_RESOLUTION, [resolution, ..]) => {
                let base = if resolution & 0x80 == 0 { 10u64 } else { 2 };
                interface.ticks = base.checked_pow(u32::from(resolution & 0x7f))?;
            }
            (OPTION_TIME_OFFSET, value) => {
                let bytes = value.try_into().ok()?;
                interface.offset_secs = if order.big_endian {
                    i64::from_be_bytes(bytes)
                } else {
                    i64::from_le_bytes(bytes)
                };
            }
            _ => {}
        }
        at += 4 + length.next_multiple_of(4);
    }
    Some(interface)
}

fn enhanced_packet(order: Order, interfaces: &[Interface], mut body: Vec<u8>) -> Option<Packet> {
    let interface = interfaces.get(order.u32(&body, 0)? as usize)?;
    let ticks = u64::from(order.u32(&body, 4)?) << 32 | u64::from(order.u32(&body, 8)?);
    let captured = order.u32(&body, 12)? as usize;
    let wire_len = order.u32(&body, 16)? as usize;
    let nanos = u128::from(ticks) * 1_000_000_000 / u128::from(interface.ticks);
    let offset = i128::from(interface.offset_secs) * 1_000_000_000;
    let time_ns = i128::try_from(nanos).ok()?.checked_add(offset)?;
    if captured > MAX_PACKET_BYTES || body.len() < 20usize.checked_add(captured)? {
        return None;
    }
    body.drain(..20);
    body.truncate(captured);
    Some(Packet {
        time_ns: u64::try_from(time_ns).unwrap_or_default(),
        link_type: interface.link_type,
        data: body,
        wire_len,
    })
}

/// A block with no timestamp and no interface number: it belongs to the first.
fn simple_packet(order: Order, interfaces: &[Interface], mut body: Vec<u8>) -> Option<Packet> {
    let interface = interfaces.first()?;
    let wire_len = order.u32(&body, 0)? as usize;
    body.drain(..4);
    body.truncate(wire_len);
    Some(Packet {
        time_ns: 0,
        link_type: interface.link_type,
        data: body,
        wire_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn classic(magic: u32, packets: &[&[u8]]) -> Vec<u8> {
        let mut file = magic.to_le_bytes().to_vec();
        file.extend([2, 0, 4, 0]);
        file.extend([0; 8]);
        file.extend(65_535u32.to_le_bytes());
        file.extend(1u32.to_le_bytes());
        for packet in packets {
            for word in [100, 5, packet.len() as u32, packet.len() as u32 + 1] {
                file.extend(word.to_le_bytes());
            }
            file.extend(*packet);
        }
        file
    }

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut body = body.to_vec();
        body.resize(body.len().next_multiple_of(4), 0);
        let total = (body.len() as u32 + 12).to_le_bytes();
        [&kind.to_le_bytes()[..], &total, &body, &total].concat()
    }

    fn section() -> Vec<u8> {
        let mut body = PCAPNG_BYTE_ORDER.to_le_bytes().to_vec();
        body.extend([1, 0, 0, 0]);
        body.extend([0xff; 8]);
        block(PCAPNG_SECTION, &body)
    }

    fn enhanced(interface: u32, ticks: u64, data: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        for word in [
            interface,
            (ticks >> 32) as u32,
            ticks as u32,
            data.len() as u32,
            data.len() as u32,
        ] {
            body.extend(word.to_le_bytes());
        }
        body.extend(data);
        block(PCAPNG_ENHANCED_PACKET, &body)
    }

    fn read(file: &[u8]) -> (Vec<Packet>, bool) {
        let mut reader = CaptureReader::new(file).expect("header");
        let packets = reader
            .by_ref()
            .collect::<anyhow::Result<Vec<_>>>()
            .expect("packets");
        (packets, reader.cut_short())
    }

    #[test]
    fn classic_files_keep_time_resolution_and_wire_length() {
        for (magic, nanos) in [(0xa1b2_c3d4, 5_000), (0xa1b2_3c4d, 5)] {
            let (packets, cut_short) = read(&classic(magic, &[b"abc"]));
            assert_eq!(packets[0].time_ns, 100_000_000_000 + nanos);
            assert_eq!(
                (packets[0].data.as_slice(), packets[0].wire_len),
                (&b"abc"[..], 4)
            );
            assert!(!cut_short);
        }
    }

    #[test]
    fn a_file_cut_in_a_record_keeps_the_packets_before_it() {
        let file = classic(0xa1b2_c3d4, &[b"abc", b"defgh"]);
        for cut in 1..5 + 16 {
            let (packets, cut_short) = read(&file[..file.len() - cut]);
            assert_eq!(packets.len(), 1, "cut {cut}");
            assert!(cut_short, "cut {cut}");
        }
    }

    #[test]
    fn a_damaged_length_is_an_error_and_not_an_allocation() {
        let mut file = classic(0xa1b2_c3d4, &[b"abc"]);
        file[24 + 8..24 + 12].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut reader = CaptureReader::new(file.as_slice()).unwrap();
        assert!(reader.next().unwrap().is_err());
        assert!(reader.next().is_none(), "an error ends the file");
    }

    #[test]
    fn pcapng_reads_interfaces_resolution_and_skips_unknown_blocks() {
        let mut file = section();
        // Ethernet, microseconds by default.
        file.extend(block(PCAPNG_INTERFACE, &[1, 0, 0, 0, 0, 0, 0, 0]));
        // Raw IP with nanosecond resolution.
        file.extend(block(
            PCAPNG_INTERFACE,
            &[101, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0],
        ));
        file.extend(block(0x0bad, &[0; 32]));
        file.extend(enhanced(0, 7, b"abc"));
        file.extend(enhanced(1, 7, b"de"));
        let (packets, _) = read(&file);
        assert_eq!(packets.len(), 2);
        assert_eq!((packets[0].time_ns, packets[0].link_type), (7_000, 1));
        assert_eq!(packets[0].data, b"abc");
        assert_eq!(
            (packets[1].time_ns, packets[1].link_type),
            (7, packet::DLT_RAW)
        );
    }

    #[test]
    fn pcapng_rejects_a_packet_for_an_unknown_interface() {
        let mut file = section();
        file.extend(enhanced(0, 7, b"abc"));
        let mut reader = CaptureReader::new(file.as_slice()).unwrap();
        assert!(reader.next().unwrap().is_err());
    }

    #[test]
    fn other_files_are_not_captures() {
        assert!(CaptureReader::new(&b"{\"event_time\":1}"[..]).is_err());
        assert!(!is_capture_file(*b"{\"ev"));
        assert!(is_capture_file([0xd4, 0xc3, 0xb2, 0xa1]));
        assert!(is_capture_file([0x0a, 0x0d, 0x0d, 0x0a]));
    }
}
