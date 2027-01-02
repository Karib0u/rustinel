//! Copies the start of TCP streams for network inspection.
//!
//! `tcp_sendmsg` and `tcp_recvmsg` see the bytes a process exchanges, already
//! in order, in the context of that process. Each is hooked twice: `fentry`
//! remembers where the user buffers are, because the call moves the iterator,
//! and `fexit` copies the bytes the call really transferred.
//!
//! Most traffic must cost one map lookup. A connection is dropped for good, in
//! [`NET_FLOWS`], as soon as its first bytes are neither TLS nor SSH, once a
//! direction starts to carry encrypted records, or after a fixed number of
//! bytes. Nothing is copied from it after that.
//!
//! These programs are loaded only when network inspection is enabled.

use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

use aya_ebpf::{
    bindings::BPF_F_RDONLY_PROG,
    helpers::{
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_probe_read_user,
        generated::bpf_probe_read_user as probe_read_user,
    },
    macros::{fentry, fexit, map},
    maps::{Array, LruHashMap, RingBuf},
    programs::{FEntryContext, FExitContext},
};

use crate::{
    events::event_metadata,
    net_inspect_abi::{
        is_quic_initial_start, opens_encrypted_record, recognized_start, NetChunkHeader,
        NetInspectConfig, NET_CHUNK_CLOSED, NET_CHUNK_LARGE, NET_CHUNK_MEDIUM, NET_CHUNK_RECEIVED,
        NET_CHUNK_SENT, NET_CHUNK_SMALL, NET_CHUNK_UDP_DATAGRAM,
    },
    process::current_process_start_time,
    socket_tuple::{SOCKET_OFFSETS, UDP_OFFSETS},
    socket_tuple_abi::{loopback, AF_INET, AF_INET6},
    telemetry::{
        record_map_full, record_read_error, record_ring_full, record_submitted, NET_INSPECT_FAMILY,
    },
};

/// Buffers followed in one call. A handshake message is one or two.
const MAX_SEGMENTS: usize = 4;
/// Records one call can produce: 16 KiB in full records, plus segment splits.
const MAX_STEPS: usize = 10;

const MSG_PEEK: i32 = 0x02;
const MSG_ERRQUEUE: i32 = 0x2000;

/// Written once by the loader, then frozen.
#[map]
pub static NET_INSPECT_CONFIG: Array<NetInspectConfig> =
    Array::with_max_entries(1, BPF_F_RDONLY_PROG);

/// Sized by the loader, and one page when inspection is off.
#[map]
pub static NET_INSPECT_RING: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// One socket. Send and receive can run at once on two CPUs, so each writes
/// only its own fields.
#[repr(C)]
#[derive(Clone, Copy)]
struct FlowState {
    id: u64,
    sent: u32,
    received: u32,
    /// Nothing more is copied in this direction.
    sent_done: u8,
    received_done: u8,
    /// Nothing more is copied at all.
    bypassed: u8,
    /// Userspace knows the socket, so its end is worth a record.
    reported: u8,
    _pad: u32,
}

/// LRU: a socket whose close is missed ages out.
#[map]
static NET_FLOWS: LruHashMap<u64, FlowState> = LruHashMap::with_max_entries(16_384, 0);

#[repr(C)]
#[derive(Clone, Copy)]
struct Segment {
    base: u64,
    length: u64,
}

/// The user buffers of a call in progress, and how far the copy has gone.
///
/// The copy keeps its position here and not in registers: the verifier then
/// starts every step from the same state, instead of following each length and
/// buffer combination on its own.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendingCall {
    sk: u64,
    segments: [Segment; MAX_SEGMENTS],
    index: u32,
    offset: u32,
    left: u32,
    limit: u32,
}

/// Keyed by thread. LRU: a thread killed inside the call never reaches the exit.
#[map]
static NET_PENDING: LruHashMap<u64, PendingCall> = LruHashMap::with_max_entries(4_096, 0);

#[repr(C)]
struct NetChunk<const CAPACITY: usize> {
    header: NetChunkHeader,
    payload: [u8; CAPACITY],
}

// ── Programs ─────────────────────────────────────────────────────────────────
//
// The number of `tcp_recvmsg` arguments changed twice, and each context access
// must have a constant index, so only the variant BTF selects is loaded.

#[fentry]
pub fn handle_tcp_send(ctx: FEntryContext) -> u32 {
    unsafe { remember(ctx.arg(0), ctx.arg(1), ctx.arg(2), true) };
    0
}

#[fexit]
pub fn handle_tcp_send_exit(ctx: FExitContext) -> u32 {
    unsafe { copy(ctx.arg(0), ctx.arg::<i32>(3), NET_CHUNK_SENT) };
    0
}

/// `tcp_recvmsg(sk, msg, len, flags[, addr_len])`, Linux 5.19 and later.
#[fentry]
pub fn handle_tcp_recv(ctx: FEntryContext) -> u32 {
    if ctx.arg::<i32>(3) & (MSG_PEEK | MSG_ERRQUEUE) == 0 {
        unsafe { remember(ctx.arg(0), ctx.arg(1), ctx.arg(2), false) };
    }
    0
}

/// `tcp_recvmsg(sk, msg, len, nonblock, flags, addr_len)`.
#[fentry]
pub fn handle_tcp_recv_nonblock(ctx: FEntryContext) -> u32 {
    if ctx.arg::<i32>(4) & (MSG_PEEK | MSG_ERRQUEUE) == 0 {
        unsafe { remember(ctx.arg(0), ctx.arg(1), ctx.arg(2), false) };
    }
    0
}

#[fexit]
pub fn handle_tcp_recv_exit4(ctx: FExitContext) -> u32 {
    unsafe { copy(ctx.arg(0), ctx.arg::<i32>(4), NET_CHUNK_RECEIVED) };
    0
}

#[fexit]
pub fn handle_tcp_recv_exit5(ctx: FExitContext) -> u32 {
    unsafe { copy(ctx.arg(0), ctx.arg::<i32>(5), NET_CHUNK_RECEIVED) };
    0
}

#[fexit]
pub fn handle_tcp_recv_exit6(ctx: FExitContext) -> u32 {
    unsafe { copy(ctx.arg(0), ctx.arg::<i32>(6), NET_CHUNK_RECEIVED) };
    0
}

/// `tcp_close(sk, timeout)`. The address can be reused once this returns.
#[fentry]
pub fn handle_tcp_close(ctx: FEntryContext) -> u32 {
    let sk = ctx.arg::<u64>(0);
    unsafe {
        let Some(flow) = NET_FLOWS.get_ptr(&sk) else {
            return 0;
        };
        let (id, reported) = ((*flow).id, (*flow).reported);
        let _ = NET_FLOWS.remove(&sk);
        if reported != 0 {
            if let Some(header) = header(sk, id, NET_CHUNK_CLOSED) {
                emit_header(&header);
            }
        }
    }
    0
}

/// `udp_sendmsg(sk, msg, len)` — copies outbound QUIC v1/v2 Initial datagrams
/// (`>= 1200` bytes) and drops all other UDP traffic in a few instructions.
#[fentry]
pub fn handle_udp4_quic_send(ctx: FEntryContext) -> u32 {
    unsafe { capture_quic_udp(ctx.arg(0), ctx.arg(1), ctx.arg(2), AF_INET) };
    0
}

/// `udpv6_sendmsg(sk, msg, len)` — IPv6 counterpart of `handle_udp4_quic_send`.
#[fentry]
pub fn handle_udp6_quic_send(ctx: FEntryContext) -> u32 {
    unsafe { capture_quic_udp(ctx.arg(0), ctx.arg(1), ctx.arg(2), AF_INET6) };
    0
}

// ── Entry ────────────────────────────────────────────────────────────────────

#[inline(always)]
unsafe fn read<T: Copy>(pointer: u64, offset: u32) -> Option<T> {
    bpf_probe_read_kernel((pointer + (offset & 0xffff) as u64) as *const T).ok()
}

/// Remember the user buffers of a call on a connection that is still read.
#[inline(always)]
unsafe fn remember(sk: u64, msg: u64, length: u64, sent: bool) {
    match NET_FLOWS.get_ptr(&sk) {
        Some(flow)
            if (*flow).bypassed != 0
                || (if sent {
                    (*flow).sent_done
                } else {
                    (*flow).received_done
                }) != 0 =>
        {
            return;
        }
        Some(_) => {}
        None => {
            if !start_flow(sk) {
                return;
            }
        }
    }
    let Some(config) = NET_INSPECT_CONFIG.get(0) else {
        return;
    };
    let mut call = PendingCall {
        sk,
        segments: [Segment { base: 0, length: 0 }; MAX_SEGMENTS],
        index: 0,
        offset: 0,
        left: 0,
        limit: 0,
    };
    // Kernel memory, such as `sendfile`, or a layout that failed to read,
    // leaves the segments empty. The bytes are counted at exit, so userspace
    // sees the gap.
    read_segments(config, msg, length, &mut call.segments);
    if NET_PENDING
        .insert(&bpf_get_current_pid_tgid(), &call, 0)
        .is_err()
    {
        record_map_full(NET_INSPECT_FAMILY);
    }
}

/// Start to follow a socket. Loopback and other families are never read, and
/// are remembered as bypassed so that they are judged once.
#[inline(always)]
unsafe fn start_flow(sk: u64) -> bool {
    let Some(offsets) = SOCKET_OFFSETS.get(0) else {
        return false;
    };
    let Some(family) = read::<u16>(sk, offsets.family) else {
        return false;
    };
    let mut remote = [0u8; 16];
    let wanted = match family {
        AF_INET => match read::<[u8; 4]>(sk, offsets.daddr) {
            Some(address) => {
                remote[..4].copy_from_slice(&address);
                !loopback(AF_INET, &remote)
            }
            None => false,
        },
        AF_INET6 => match read::<[u8; 16]>(sk, offsets.daddr6) {
            Some(address) => !loopback(AF_INET6, &address) && !mapped_loopback(&address),
            None => false,
        },
        _ => false,
    };
    let state = FlowState {
        id: bpf_ktime_get_ns(),
        sent: 0,
        received: 0,
        sent_done: 0,
        received_done: 0,
        bypassed: u8::from(!wanted),
        reported: 0,
        _pad: 0,
    };
    if NET_FLOWS.insert(&sk, &state, 0).is_err() {
        record_map_full(NET_INSPECT_FAMILY);
        return false;
    }
    wanted
}

/// Whether a dual-stack socket talks to 127.0.0.0/8, as `::ffff:127.x.x.x`.
#[inline(always)]
fn mapped_loopback(address: &[u8; 16]) -> bool {
    address[..10] == [0; 10] && address[10] == 0xff && address[11] == 0xff && address[12] == 127
}

/// Read where the bytes of `msg` live in user memory.
#[inline(always)]
unsafe fn read_segments(
    config: &NetInspectConfig,
    msg: u64,
    length: u64,
    segments: &mut [Segment; MAX_SEGMENTS],
) {
    let iter = msg + (config.msg_iter & 0xffff) as u64;
    let Some(kind) = read::<u8>(iter, config.iter_type) else {
        return;
    };
    let kind = kind as u32 & config.type_mask;
    let Some(skip) = read::<u64>(iter, config.iov_offset) else {
        return;
    };
    let Some(pointer) = read::<u64>(iter, config.iov) else {
        return;
    };
    if kind == config.type_ubuf {
        segments[0].base = pointer.wrapping_add(skip);
        segments[0].length = length;
        return;
    }
    if kind != config.type_iovec {
        return;
    }
    let Some(count) = read::<u64>(iter, config.nr_segs) else {
        return;
    };
    // `struct iovec` is a pointer and a length on every 64-bit kernel, like
    // `Segment`. All four are read at once: what lies after the last one is
    // kernel memory that the count then discards.
    if count >= MAX_SEGMENTS as u64 {
        let Some(vectors) = read::<[Segment; MAX_SEGMENTS]>(pointer, 0) else {
            return;
        };
        *segments = vectors;
    } else if count >= 1 {
        let Some(first) = read::<Segment>(pointer, 0) else {
            return;
        };
        segments[0] = first;
        if count >= 2 {
            let Some(second) = read::<Segment>(pointer, 16) else {
                return;
            };
            segments[1] = second;
        }
        if count >= 3 {
            let Some(third) = read::<Segment>(pointer, 32) else {
                return;
            };
            segments[2] = third;
        }
    }
    segments[0].base = segments[0].base.wrapping_add(skip);
    segments[0].length = segments[0].length.saturating_sub(skip);
}

// ── Exit ─────────────────────────────────────────────────────────────────────

/// Copy what the call transferred, up to the limit of its direction.
#[inline(always)]
unsafe fn copy(sk: u64, transferred: i32, kind: u8) {
    let Some(flow) = NET_FLOWS.get_ptr_mut(&sk) else {
        return;
    };
    let sent = kind == NET_CHUNK_SENT;
    let done = if sent {
        (*flow).sent_done
    } else {
        (*flow).received_done
    };
    if (*flow).bypassed != 0 || done != 0 {
        return;
    }
    let thread = bpf_get_current_pid_tgid();
    let Some(call) = NET_PENDING.get_ptr_mut(&thread) else {
        return;
    };
    if transferred > 0 && (*call).sk == sk {
        copy_call(sk, flow, call, transferred as u32, kind);
    }
    let _ = NET_PENDING.remove(&thread);
}

#[inline(always)]
unsafe fn copy_call(
    sk: u64,
    flow: *mut FlowState,
    call: *mut PendingCall,
    transferred: u32,
    kind: u8,
) {
    let sent = kind == NET_CHUNK_SENT;
    let done = if sent {
        (*flow).sent_done
    } else {
        (*flow).received_done
    };
    if done != 0 {
        return;
    }
    let Some(config) = NET_INSPECT_CONFIG.get(0) else {
        return;
    };
    let limit = config.max_bytes;
    let offset = if sent { (*flow).sent } else { (*flow).received };
    let end = offset.saturating_add(transferred);

    // The first bytes of each call say what the stream is, and later whether
    // it has turned to encrypted records.
    let first = (*call).segments[0];
    if first.length != 0 {
        let known = first.length.min(transferred as u64);
        let mut start = [0u8; 4];
        let readable = if known >= 4 {
            bpf_probe_read_user::<[u8; 4]>(first.base as *const _).map(|bytes| start = bytes)
        } else {
            bpf_probe_read_user::<u8>(first.base as *const _).map(|byte| start[0] = byte)
        };
        if readable.is_ok() {
            // Below four bytes only the first was read.
            let valid = if known >= 4 { 4 } else { 1 };
            if offset == 0 && !recognized_start(start, valid) {
                (*flow).bypassed = 1;
                return;
            }
            if offset != 0 && opens_encrypted_record(start, valid) {
                finish_direction(flow, sent);
                return;
            }
        }
    }

    if let Some(mut header) = header(sk, (*flow).id, kind) {
        (*flow).reported = 1;
        (*call).index = 0;
        (*call).offset = offset;
        (*call).left = transferred;
        (*call).limit = limit;
        let mut step = 0;
        while step < MAX_STEPS {
            step += 1;
            if !copy_step(call, &mut header) {
                break;
            }
        }
    }

    if sent {
        (*flow).sent = end;
    } else {
        (*flow).received = end;
    }
    if end >= limit {
        finish_direction(flow, sent);
    }
}

/// Copy one record, or move to the next buffer. Returns whether to go on.
#[inline(always)]
unsafe fn copy_step(call: *mut PendingCall, header: &mut NetChunkHeader) -> bool {
    let index = read_volatile(addr_of!((*call).index));
    let offset = read_volatile(addr_of!((*call).offset));
    let left = read_volatile(addr_of!((*call).left));
    let limit = read_volatile(addr_of!((*call).limit));
    if left == 0 || offset >= limit || index as usize >= MAX_SEGMENTS {
        return false;
    }
    let segment = addr_of_mut!((*call).segments[index as usize & (MAX_SEGMENTS - 1)]);
    let base = read_volatile(addr_of!((*segment).base));
    let available = read_volatile(addr_of!((*segment).length));
    if available == 0 {
        write_volatile(addr_of_mut!((*call).index), index + 1);
        return true;
    }
    let length = (available.min(NET_CHUNK_LARGE as u64 - 1) as u32)
        .min(left)
        .min(limit - offset);
    header.offset = offset;
    if !emit(header, base, length) {
        return false;
    }
    write_volatile(
        addr_of_mut!((*segment).base),
        base.wrapping_add(length as u64),
    );
    let remaining = available - length as u64;
    write_volatile(addr_of_mut!((*segment).length), remaining);
    if remaining == 0 {
        write_volatile(addr_of_mut!((*call).index), index + 1);
    }
    write_volatile(addr_of_mut!((*call).offset), offset + length);
    write_volatile(addr_of_mut!((*call).left), left - length);
    true
}

#[inline(always)]
unsafe fn finish_direction(flow: *mut FlowState, sent: bool) {
    if sent {
        (*flow).sent_done = 1;
    } else {
        (*flow).received_done = 1;
    }
    if (*flow).sent_done != 0 && (*flow).received_done != 0 {
        (*flow).bypassed = 1;
    }
}

// ── Records ──────────────────────────────────────────────────────────────────

#[inline(always)]
unsafe fn header(sk: u64, flow_id: u64, kind: u8) -> Option<NetChunkHeader> {
    let offsets = SOCKET_OFFSETS.get(0)?;
    let family = read::<u16>(sk, offsets.family)?;
    let mut local = [0u8; 16];
    let mut remote = [0u8; 16];
    if family == AF_INET {
        local[..4].copy_from_slice(&read::<[u8; 4]>(sk, offsets.saddr)?);
        remote[..4].copy_from_slice(&read::<[u8; 4]>(sk, offsets.daddr)?);
    } else {
        local = read(sk, offsets.saddr6)?;
        remote = read(sk, offsets.daddr6)?;
    }
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    Some(NetChunkHeader {
        event_time_ns: 0,
        source_seq: 0,
        socket: sk,
        flow_id,
        process_start_time: current_process_start_time(pid),
        pid,
        uid: crate::task_identity::effective_uid().unwrap_or(u32::MAX),
        offset: 0,
        payload_len: 0,
        family,
        local_port: read(sk, offsets.sport)?,
        remote_port: u16::from_be(read(sk, offsets.dport)?),
        kind,
        _pad: [0; 3],
        local,
        remote,
    })
}

/// Copy `length` user bytes into a record of the smallest size that fits.
#[inline(always)]
unsafe fn emit(header: &mut NetChunkHeader, base: u64, length: u32) -> bool {
    if (length as usize) < NET_CHUNK_SMALL {
        emit_sized::<NET_CHUNK_SMALL>(header, base, length)
    } else if (length as usize) < NET_CHUNK_MEDIUM {
        emit_sized::<NET_CHUNK_MEDIUM>(header, base, length)
    } else {
        emit_sized::<NET_CHUNK_LARGE>(header, base, length)
    }
}

#[inline(always)]
unsafe fn emit_sized<const CAPACITY: usize>(
    header: &mut NetChunkHeader,
    base: u64,
    length: u32,
) -> bool {
    let Some(mut entry) = NET_INSPECT_RING.reserve::<NetChunk<CAPACITY>>(0) else {
        record_ring_full(NET_INSPECT_FAMILY);
        return false;
    };
    let chunk = entry.as_mut_ptr();
    // `length` is below the capacity, a power of two, but verifiers before
    // Linux 6.8 lose that when the compiler copies the register. Hide the value
    // from the compiler so that the mask stays, right before its use.
    let mut bounded = length as u64;
    core::arch::asm!("/* {0} */", inout(reg) bounded);
    bounded &= CAPACITY as u64 - 1;
    let copied = probe_read_user(
        addr_of_mut!((*chunk).payload).cast(),
        bounded as u32,
        base as *const _,
    );
    if copied != 0 {
        entry.discard(0);
        record_read_error(NET_INSPECT_FAMILY);
        return false;
    }
    header.payload_len = bounded as u16;
    (header.event_time_ns, header.source_seq) = event_metadata();
    addr_of_mut!((*chunk).header).write(*header);
    entry.submit(0);
    record_submitted(NET_INSPECT_FAMILY);
    true
}

#[inline(always)]
unsafe fn first_user_segment(
    config: &NetInspectConfig,
    msg: u64,
    length: u64,
) -> Option<Segment> {
    let iter = msg + (config.msg_iter & 0xffff) as u64;
    let kind = read::<u8>(iter, config.iter_type)? as u32 & config.type_mask;
    let skip = read::<u64>(iter, config.iov_offset)?;
    let pointer = read::<u64>(iter, config.iov)?;
    if kind == config.type_ubuf {
        return Some(Segment {
            base: pointer.wrapping_add(skip),
            length,
        });
    }
    if kind != config.type_iovec {
        return None;
    }
    let count = read::<u64>(iter, config.nr_segs)?;
    if count == 0 {
        return None;
    }
    let first = read::<Segment>(pointer, 0)?;
    Some(Segment {
        base: first.base.wrapping_add(skip),
        length: first.length.saturating_sub(skip),
    })
}

/// Capture an outbound QUIC v1/v2 Initial datagram directly from `udp_sendmsg`
/// or `udpv6_sendmsg` in the sending process's context.
#[inline(always)]
unsafe fn capture_quic_udp(sk: u64, msg: u64, length: u64, family: u16) {
    // RFC 9000 §14.1 requires QUIC client Initial packets to be at least 1200 bytes.
    if length < 1200 {
        return;
    }
    let Some(config) = NET_INSPECT_CONFIG.get(0) else {
        return;
    };
    let Some(seg) = first_user_segment(config, msg, length) else {
        return;
    };
    let copy_len = seg.length.min(length);
    if copy_len < 1200 {
        return;
    }
    let Ok(start) = bpf_probe_read_user::<[u8; 5]>(seg.base as *const _) else {
        return;
    };
    if !is_quic_initial_start(start) {
        return;
    }
    let Some(o) = SOCKET_OFFSETS.get(0) else {
        return;
    };
    let Some(u) = UDP_OFFSETS.get(0) else {
        return;
    };

    let mut local = [0u8; 16];
    let mut remote = [0u8; 16];
    let remote_port;
    let name = read::<u64>(msg, u.msg_name).unwrap_or(0);
    if name != 0 && read::<u16>(name, 0) == Some(family) {
        let Some(port_be) = read::<u16>(name, 2) else {
            return;
        };
        remote_port = u16::from_be(port_be);
        if family == AF_INET {
            let Some(addr) = read::<[u8; 4]>(name, 4) else {
                return;
            };
            remote[..4].copy_from_slice(&addr);
        } else {
            let Some(addr) = read::<[u8; 16]>(name, 8) else {
                return;
            };
            remote = addr;
        }
    } else {
        let Some(port_be) = read::<u16>(sk, o.dport) else {
            return;
        };
        remote_port = u16::from_be(port_be);
        if family == AF_INET {
            let Some(addr) = read::<[u8; 4]>(sk, o.daddr) else {
                return;
            };
            remote[..4].copy_from_slice(&addr);
        } else {
            let Some(addr) = read::<[u8; 16]>(sk, o.daddr6) else {
                return;
            };
            remote = addr;
        }
    }
    if remote_port == 0 {
        return;
    }
    // `udpv6_sendmsg` delegates IPv4-mapped destinations to `udp_sendmsg`.
    if family == AF_INET6 && remote[..12] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] {
        return;
    }
    if loopback(family, &remote) {
        return;
    }
    if family == AF_INET {
        if let Some(addr) = read::<[u8; 4]>(sk, o.saddr) {
            local[..4].copy_from_slice(&addr);
        }
    } else if let Some(addr) = read::<[u8; 16]>(sk, o.saddr6) {
        local = addr;
    }
    let local_port = read::<u16>(sk, o.sport).unwrap_or(0);
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let mut hdr = NetChunkHeader {
        event_time_ns: 0,
        source_seq: 0,
        socket: sk,
        flow_id: bpf_ktime_get_ns(),
        process_start_time: current_process_start_time(pid),
        pid,
        uid: crate::task_identity::effective_uid().unwrap_or(u32::MAX),
        offset: 0,
        payload_len: 0,
        family,
        local_port,
        remote_port,
        kind: NET_CHUNK_UDP_DATAGRAM,
        _pad: [0; 3],
        local,
        remote,
    };
    let bounded = copy_len.min((NET_CHUNK_LARGE - 1) as u64) as u32;
    let _ = emit(&mut hdr, seg.base, bounded);
}

#[inline(always)]
unsafe fn emit_header(header: &NetChunkHeader) {
    let Some(mut entry) = NET_INSPECT_RING.reserve::<NetChunkHeader>(0) else {
        record_ring_full(NET_INSPECT_FAMILY);
        return;
    };
    let mut header = *header;
    (header.event_time_ns, header.source_seq) = event_metadata();
    entry.write(header);
    entry.submit(0);
    record_submitted(NET_INSPECT_FAMILY);
}
