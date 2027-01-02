//! Loads the stream tap and hands what it copies to the inspection worker.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result};
use aya::maps::{Array, MapData, RingBuf};
use aya::programs::{FEntry, FExit};
use tokio::sync::mpsc::{error::TrySendError, Sender};

use super::super::net_inspect_abi::{
    NetChunkHeader, NetInspectConfig, NET_CHUNK_CLOSED, NET_CHUNK_RECEIVED, NET_CHUNK_SENT,
    NET_CHUNK_UDP_DATAGRAM,
};
use super::super::socket_tuple_abi::{AF_INET, AF_INET6};
use super::super::task_btf::NetInspectLayout;
use super::super::telemetry::{LinuxEbpfCounters, LinuxEbpfFamily};
use super::{parse_event, record_network_hook, BootTimeConverter, LoadedEbpf, RingSource};
use crate::sensor::stream::{NetworkInput, SocketId, StreamAction, StreamChunk, StreamProcess};
use crate::telemetry::NetworkInspectionHealth;

pub(super) const FEATURE: &str = "network_inspection";
const HEADER_BYTES: usize = std::mem::size_of::<NetChunkHeader>();

/// Where the sensor sends copied streams, and how much it copies.
#[derive(Clone)]
pub struct StreamTap {
    pub chunks: Sender<NetworkInput>,
    /// Bytes copied per direction of a connection.
    pub max_bytes: u32,
}

/// Attach the tap, or record why this kernel cannot run it. The other hooks do
/// not depend on it. Returns its ring when every program is attached.
pub(super) fn attach(bpf: &mut LoadedEbpf, tap: &StreamTap) -> Option<RingBuf<MapData>> {
    match try_attach(bpf, tap) {
        Ok(ring) => Some(ring),
        Err(error) => {
            record_network_hook(bpf, FEATURE, "stream_tap", Err(error));
            None
        }
    }
}

fn try_attach(bpf: &mut LoadedEbpf, tap: &StreamTap) -> Result<RingBuf<MapData>> {
    let layout = NetInspectLayout::load()?;
    let btf = aya::Btf::from_sys_fs()?;
    Array::<_, NetInspectConfig>::try_from(
        bpf.map_mut("NET_INSPECT_CONFIG")
            .context("missing network inspection config map")?,
    )?
    .set(
        0,
        &NetInspectConfig {
            max_bytes: tap.max_bytes,
            ..layout.config
        },
        0,
    )?;
    // The close hook first: a socket address must never outlive its entry. An
    // exit hook comes before its entry hook for the same reason.
    let programs = [
        ("handle_tcp_close", "tcp_close", false),
        ("handle_tcp_send_exit", "tcp_sendmsg", true),
        ("handle_tcp_send", "tcp_sendmsg", false),
        (layout.receive_exit, "tcp_recvmsg", true),
        (layout.receive, "tcp_recvmsg", false),
    ];
    let mut loaded = Vec::new();
    let result = programs.into_iter().try_for_each(|(name, target, exit)| {
        let program = bpf
            .program_mut(name)
            .with_context(|| format!("missing program {name}"))?;
        if exit {
            let program: &mut FExit = program.try_into()?;
            program
                .load(target, &btf)
                .with_context(|| format!("load {target}"))?;
            loaded.push((name, exit));
            program
                .attach()
                .with_context(|| format!("attach {target}"))?;
        } else {
            let program: &mut FEntry = program.try_into()?;
            program
                .load(target, &btf)
                .with_context(|| format!("load {target}"))?;
            loaded.push((name, exit));
            program
                .attach()
                .with_context(|| format!("attach {target}"))?;
        }
        Ok(())
    });
    if let Err(error) = result {
        // Half a tap would copy one direction and never finish a handshake.
        for (name, exit) in loaded {
            let program = bpf.program_mut(name).context("loaded program")?;
            if exit {
                <&mut FExit>::try_from(program)?.unload()?;
            } else {
                <&mut FEntry>::try_from(program)?.unload()?;
            }
        }
        return Err(error);
    }
    for (name, ..) in programs {
        record_network_hook(bpf, FEATURE, name, Ok(()));
    }
    // Optional UDP QUIC Initial capture: best-effort so kernels without UDP BTF
    // or IPv6 keep full TCP TLS/SSH/HTTP inspection.
    for (enabled, name, target) in [
        (layout.udp4, "handle_udp4_quic_send", "udp_sendmsg"),
        (layout.udp6, "handle_udp6_quic_send", "udpv6_sendmsg"),
    ] {
        if !enabled {
            continue;
        }
        let attach_udp = (|| -> Result<()> {
            let program: &mut FEntry = bpf
                .program_mut(name)
                .with_context(|| format!("missing program {name}"))?
                .try_into()?;
            program
                .load(target, &btf)
                .with_context(|| format!("load {target}"))?;
            program
                .attach()
                .with_context(|| format!("attach {target}"))?;
            Ok(())
        })();
        record_network_hook(bpf, FEATURE, name, attach_udp);
    }
    Ok(RingBuf::try_from(
        bpf.take_map("NET_INSPECT_RING")
            .context("NET_INSPECT_RING map not found in eBPF object")?,
    )?)
}

/// Read every record and queue it, counting what a full queue refuses.
pub(super) fn drain(
    ring: &mut impl RingSource,
    chunks: &Sender<NetworkInput>,
    counters: &LinuxEbpfCounters,
    health: &NetworkInspectionHealth,
    clock: BootTimeConverter,
) {
    const FAMILY: LinuxEbpfFamily = LinuxEbpfFamily::NetworkInspection;
    let mut dropped = 0;
    while let Some(record) = ring.next_record() {
        counters.record_received(FAMILY);
        let Some(chunk) = decode(&record, clock) else {
            counters.record_short_read(FAMILY);
            continue;
        };
        counters.record_decoded(FAMILY);
        match chunks.try_send(NetworkInput::Chunk(chunk)) {
            Ok(()) => counters.record_internal(FAMILY),
            Err(TrySendError::Full(_) | TrySendError::Closed(_)) => {
                counters.record_dropped(FAMILY);
                dropped += 1;
            }
        }
    }
    if dropped > 0 {
        health.update(|snapshot| snapshot.queue_dropped += dropped);
    }
}

fn decode(record: &[u8], clock: BootTimeConverter) -> Option<StreamChunk> {
    let header: NetChunkHeader = parse_event(record)?;
    let action = match header.kind {
        NET_CHUNK_SENT => StreamAction::Sent {
            offset: header.offset,
        },
        NET_CHUNK_RECEIVED => StreamAction::Received {
            offset: header.offset,
        },
        NET_CHUNK_CLOSED => StreamAction::Closed,
        NET_CHUNK_UDP_DATAGRAM => StreamAction::UdpDatagram,
        _ => return None,
    };
    let payload = record.get(HEADER_BYTES..)?;
    let address = |bytes: [u8; 16]| -> Option<IpAddr> {
        match header.family {
            AF_INET => Some(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).into()),
            // A dual-stack socket reports IPv4 peers as mapped addresses.
            AF_INET6 => Some(Ipv6Addr::from(bytes).to_canonical()),
            _ => None,
        }
    };
    Some(StreamChunk {
        socket: SocketId {
            address: header.socket,
            generation: header.flow_id,
        },
        time_ns: clock
            .system_time(header.event_time_ns)
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos() as u64),
        local: (address(header.local)?, header.local_port),
        remote: (address(header.remote)?, header.remote_port),
        process: StreamProcess {
            pid: header.pid,
            start_time: header.process_start_time,
            uid: (header.uid != u32::MAX).then_some(header.uid),
        },
        action,
        payload: payload.get(..usize::from(header.payload_len))?.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(kind: u8, family: u16, payload: &[u8]) -> Vec<u8> {
        let mut address = [0u8; 16];
        if family == AF_INET {
            address[..4].copy_from_slice(&[192, 0, 2, 7]);
        } else {
            address[10..].copy_from_slice(&[0xff, 0xff, 192, 0, 2, 7]);
        }
        let header = NetChunkHeader {
            event_time_ns: 5,
            source_seq: 1,
            socket: 0xffff_8880_0000_1000,
            flow_id: 9,
            process_start_time: 77,
            pid: 42,
            uid: 1_000,
            offset: 300,
            payload_len: payload.len() as u16,
            family,
            local_port: 50_000,
            remote_port: 443,
            kind,
            _pad: [0; 3],
            local: address,
            remote: address,
        };
        // SAFETY: the header is repr(C), made of integers, and has no padding.
        let bytes =
            unsafe { std::slice::from_raw_parts((&raw const header).cast::<u8>(), HEADER_BYTES) };
        // The kernel reserves a fixed size, so bytes follow the payload.
        [bytes, payload, &[0xee; 32]].concat()
    }

    #[test]
    fn a_record_keeps_its_payload_and_process() {
        let clock = BootTimeConverter::capture();
        for family in [AF_INET, AF_INET6] {
            let chunk = decode(&record(NET_CHUNK_SENT, family, b"\x16\x03\x01"), clock).unwrap();
            assert_eq!(chunk.action, StreamAction::Sent { offset: 300 });
            assert_eq!(chunk.payload, b"\x16\x03\x01");
            assert_eq!(chunk.remote, ("192.0.2.7".parse().unwrap(), 443));
            assert_eq!((chunk.process.pid, chunk.process.uid), (42, Some(1_000)));
        }
        let closed = decode(&record(NET_CHUNK_CLOSED, AF_INET, b""), clock).unwrap();
        assert_eq!(closed.action, StreamAction::Closed);
        let udp = decode(
            &record(NET_CHUNK_UDP_DATAGRAM, AF_INET, b"\xc3\x00\x00\x00\x01"),
            clock,
        )
        .unwrap();
        assert_eq!(udp.action, StreamAction::UdpDatagram);
        assert_eq!(udp.payload, b"\xc3\x00\x00\x00\x01");
    }

    #[test]
    fn a_damaged_record_is_refused() {
        let clock = BootTimeConverter::capture();
        let whole = record(NET_CHUNK_SENT, AF_INET, b"abc");
        assert!(decode(&whole[..HEADER_BYTES - 1], clock).is_none());
        assert!(decode(&whole[..HEADER_BYTES + 2], clock).is_none());
        assert!(decode(&record(9, AF_INET, b""), clock).is_none());
        assert!(decode(&record(NET_CHUNK_SENT, 1, b""), clock).is_none());
    }
}
