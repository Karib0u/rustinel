//! Conversations, followed only as far as their readable start.
//!
//! Each TCP connection is reassembled up to a fixed number of bytes per
//! direction, and its protocol is recognized from its first bytes, never from
//! its port. Once its start is read, or it is no protocol known here, its
//! buffers are freed and later packets are dropped after one table lookup.
//! DNS over UDP needs no state: each message is one packet.
//!
//! Traffic comes as packets from a capture file ([`FlowTable::push_frame`]) or
//! as pieces of one socket's streams from a live sensor
//! ([`FlowTable::push_chunk`]).
//!
//! Three ceilings bound memory whatever the traffic looks like: the number of
//! connections, the bytes read per direction, and the bytes held in total. At a
//! ceiling the least recently active connection goes first.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::time::Duration;

use super::http::{RequestReader, ResponseReader, Transaction};
use super::quic;
use super::ssh::{self, SshReader};
use super::tls::{self, HelloReader};
use super::wire::Progress;
use crate::sensor::dns;
use crate::sensor::packet::{
    self, Transport, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use crate::sensor::stream::{PacketFrame, SocketId, StreamAction, StreamChunk, StreamProcess};

/// Out-of-order segments kept per direction.
const MAX_PENDING_SEGMENTS: usize = 32;

const DNS_PORT: u16 = 53;

/// Ceilings for one [`FlowTable`].
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_flows: usize,
    /// Bytes read per direction before a connection is given up.
    pub max_inspect_bytes: usize,
    /// Bytes held across all connections.
    pub max_buffered_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_flows: 16_384,
            max_inspect_bytes: 16_384,
            max_buffered_bytes: 32 * 1024 * 1024,
        }
    }
}

/// What a table has seen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub packets: u64,
    /// Packets the capture stored only in part.
    pub cut_packets: u64,
    /// Packets that are neither TCP nor DNS, or that could not be parsed.
    pub ignored_packets: u64,
    pub tls: u64,
    pub ssh: u64,
    pub http: u64,
    pub dns: u64,
    /// Connections with a direction that opened as a known protocol and could
    /// not be read to the end of its first message.
    pub incomplete: u64,
    /// Connections dropped at a ceiling before their start was read.
    pub evicted: u64,
}

pub type Endpoint = (IpAddr, u16);

/// One DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsMessage {
    pub name: String,
    pub record_type: &'static str,
    /// The answers and response code of a response.
    pub response: Option<(Option<String>, u8)>,
}

/// What a conversation showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protocol {
    Tls(Box<tls::Handshake>),
    Ssh(Box<ssh::Handshake>),
    Http(Box<Transaction>),
    Dns(DnsMessage),
}

/// The readable start of one conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Conversation {
    /// Nanoseconds since the Unix epoch, when its first message was complete.
    pub time_ns: u64,
    pub client: Endpoint,
    pub server: Endpoint,
    pub protocol: Protocol,
    /// This host's end, when a live sensor saw it.
    pub local: Option<LocalEnd>,
}

/// What a live sensor says about this host's end that offline packets do not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalEnd {
    pub process: Option<StreamProcess>,
    /// Whether this host is the client.
    pub initiated: bool,
}

/// What was read of a connection so far.
#[derive(Default)]
struct Observed {
    tls: tls::Handshake,
    /// By side of [`Active::ends`]: the role is not always known yet.
    ssh: [ssh::Side; 2],
    http: Transaction,
}

impl Observed {
    fn is_empty(&self) -> bool {
        self.tls.is_empty() && self.ssh.iter().all(ssh::Side::is_empty) && self.http.is_empty()
    }
}

/// The reader of one direction, chosen from its first bytes.
enum Reader {
    Undecided(Vec<u8>),
    Tls(HelloReader),
    Ssh(SshReader),
    HttpRequest(RequestReader),
    HttpResponse(ResponseReader),
}

impl Default for Reader {
    fn default() -> Self {
        Self::Undecided(Vec::new())
    }
}

/// How a request line starts.
const HTTP_METHODS: [&[u8]; 9] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
];

impl Reader {
    /// Recognize a protocol. `None` asks for more bytes.
    fn detect(start: &[u8]) -> Option<Result<Self, Progress>> {
        // A connection opens with a TLS handshake or with the alert that
        // refuses one. The TLS reader checks the rest of the header.
        if matches!(start.first(), Some(21 | 22)) {
            return Some(Ok(Self::Tls(HelloReader::default())));
        }
        let mut undecided = false;
        let mut is = |prefix: &[u8]| {
            undecided |= prefix.len() > start.len() && prefix.starts_with(start);
            start.starts_with(prefix)
        };
        if is(b"SSH-") {
            return Some(Ok(Self::Ssh(SshReader::default())));
        }
        if is(b"HTTP/1.") {
            return Some(Ok(Self::HttpResponse(ResponseReader::default())));
        }
        if HTTP_METHODS.iter().any(|method| is(method)) {
            return Some(Ok(Self::HttpRequest(RequestReader::default())));
        }
        (!undecided).then_some(Err(Progress::Unrecognized))
    }

    fn buffered(&self) -> usize {
        match self {
            Self::Undecided(start) => start.len(),
            Self::Tls(reader) => reader.buffered(),
            Self::Ssh(reader) => reader.buffered(),
            Self::HttpRequest(reader) => reader.buffered(),
            Self::HttpResponse(reader) => reader.buffered(),
        }
    }

    fn push(&mut self, data: &[u8], side: usize, observed: &mut Observed) -> Progress {
        if let Self::Undecided(start) = self {
            start.extend_from_slice(data);
            let start = std::mem::take(start);
            *self = match Self::detect(&start) {
                None => {
                    *self = Self::Undecided(start);
                    return Progress::NeedMore;
                }
                Some(Err(progress)) => return progress,
                Some(Ok(reader)) => reader,
            };
            return self.push(&start, side, observed);
        }
        match self {
            Self::Tls(reader) => reader.push(data, &mut observed.tls),
            Self::Ssh(reader) => reader.push(data, &mut observed.ssh[side]),
            Self::HttpRequest(reader) => reader.push(data, &mut observed.http),
            Self::HttpResponse(reader) => reader.push(data, &mut observed.http),
            Self::Undecided(_) => Progress::Done,
        }
    }
}

/// What makes two pieces of traffic the same connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum FlowKey {
    /// Both directions of packets share one key: the lower endpoint first.
    Packets([Endpoint; 2]),
    /// Two sockets of this host can be the two ends of one connection, and
    /// each belongs to its own process.
    Socket(SocketId),
}

/// The local end is the first of a socket's two sides.
const LOCAL: usize = 0;

#[derive(Default)]
struct Stream {
    /// Sequence number of the first payload byte.
    base: Option<u32>,
    /// In-order bytes handed to the reader.
    delivered: usize,
    pending: BTreeMap<usize, Vec<u8>>,
    pending_bytes: usize,
    reader: Reader,
    progress: Option<Progress>,
    /// Given up at the byte limit.
    over_limit: bool,
    finished: bool,
}

impl Stream {
    fn buffered(&self) -> usize {
        self.pending_bytes + self.reader.buffered()
    }

    /// Whether a known protocol was started and its first message was lost.
    fn is_incomplete(&self, ssh: &ssh::Side) -> bool {
        match self.reader {
            Reader::Undecided(_) => false,
            // An SSH reader goes on after the algorithms, for a prime that
            // most key exchanges do not send.
            Reader::Ssh(_) => ssh.kexinit.is_none(),
            Reader::Tls(_) | Reader::HttpRequest(_) | Reader::HttpResponse(_) => {
                self.over_limit || self.progress == Some(Progress::NeedMore)
            }
        }
    }

    fn is_open(&self) -> bool {
        matches!(self.progress, None | Some(Progress::NeedMore))
    }

    /// Add one segment. The first copy of a byte wins.
    fn push(
        &mut self,
        seq: u32,
        payload: &[u8],
        limit: usize,
        side: usize,
        observed: &mut Observed,
    ) {
        if payload.is_empty() || !self.is_open() {
            return;
        }
        let base = *self.base.get_or_insert(seq);
        // Sequence numbers wrap, so the distance is signed.
        let distance = seq.wrapping_sub(base) as i32;
        let (offset, payload) = if distance < 0 {
            let before = distance.unsigned_abs() as usize;
            (0, payload.get(before..).unwrap_or_default())
        } else {
            (distance as usize, payload)
        };
        if offset >= limit || payload.is_empty() {
            return;
        }
        let payload = &payload[..payload.len().min(limit - offset)];

        if offset > self.delivered {
            if self.pending.len() < MAX_PENDING_SEGMENTS && !self.pending.contains_key(&offset) {
                self.pending_bytes += payload.len();
                self.pending.insert(offset, payload.to_vec());
            }
            return;
        }
        self.deliver(offset, payload, side, observed);
        while self.is_open() {
            let Some(entry) = self.pending.first_entry() else {
                break;
            };
            if *entry.key() > self.delivered {
                break;
            }
            let (offset, segment) = entry.remove_entry();
            self.pending_bytes -= segment.len();
            self.deliver(offset, &segment, side, observed);
        }
        if self.delivered >= limit && self.is_open() {
            self.progress = Some(Progress::Done);
            self.over_limit = true;
        }
        if !self.is_open() {
            self.pending = BTreeMap::new();
            self.pending_bytes = 0;
        }
    }

    fn deliver(&mut self, offset: usize, segment: &[u8], side: usize, observed: &mut Observed) {
        let fresh = segment.get(self.delivered - offset..).unwrap_or_default();
        if !fresh.is_empty() {
            self.delivered += fresh.len();
            self.progress = Some(self.reader.push(fresh, side, observed));
        }
    }
}

/// A connection whose start is still being read.
struct Active {
    ends: [Endpoint; 2],
    /// The first process seen on the connection, for a live sensor.
    process: Option<StreamProcess>,
    /// Which side of [`Active::ends`] belongs to this host, when known.
    local_side: Option<usize>,
    seen_ns: u64,
    streams: [Stream; 2],
    observed: Observed,
    /// When the first message was complete.
    time_ns: Option<u64>,
    /// The side that opened the connection, or spoke as a client.
    client: Option<usize>,
    /// Position in [`FlowTable::active`].
    tick: u64,
}

impl Active {
    fn new(ends: [Endpoint; 2], tick: u64) -> Self {
        Self {
            ends,
            process: None,
            local_side: None,
            seen_ns: 0,
            streams: Default::default(),
            observed: Observed::default(),
            time_ns: None,
            client: None,
            tick,
        }
    }

    fn buffered(&self) -> usize {
        self.streams.iter().map(Stream::buffered).sum()
    }

    /// Whether nothing more is worth waiting for.
    fn is_settled(&self) -> bool {
        let unrecognized = |stream: &Stream| stream.progress == Some(Progress::Unrecognized);
        self.streams.iter().any(unrecognized) || self.streams.iter().all(|stream| !stream.is_open())
    }

    /// The client's side of [`Active::ends`].
    fn client_side(&self) -> usize {
        let claimed = |side: usize| self.observed.ssh[side].claims_client();
        self.client
            .or_else(|| claimed(0).map(|client| usize::from(!client)))
            .or_else(|| claimed(1).map(usize::from))
            // A capture that starts late can miss every sign of a role.
            // Servers listen on the lower port.
            .unwrap_or_else(|| usize::from(self.ends[0].1 < self.ends[1].1))
    }
}

enum Flow {
    Active(Box<Active>),
    /// Read or given up. The tick is its position in [`FlowTable::bypassed`].
    Bypassed(u64),
}

/// Follows conversations and returns what their start showed.
pub struct FlowTable {
    limits: Limits,
    flows: HashMap<FlowKey, Flow>,
    /// Connections by last activity, oldest first.
    active: BTreeMap<u64, FlowKey>,
    bypassed: BTreeMap<u64, FlowKey>,
    tick: u64,
    buffered: usize,
    stats: Stats,
}

impl FlowTable {
    pub fn new(limits: Limits) -> Self {
        Self {
            limits,
            flows: HashMap::new(),
            active: BTreeMap::new(),
            bypassed: BTreeMap::new(),
            tick: 0,
            buffered: 0,
            stats: Stats::default(),
        }
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Bytes held across all connections.
    pub fn buffered(&self) -> usize {
        self.buffered
    }

    /// Follow one link-layer frame, adding any finished conversation to `out`.
    pub fn push_frame(
        &mut self,
        time_ns: u64,
        link_type: u32,
        frame: &[u8],
        wire_len: usize,
        out: &mut Vec<Conversation>,
    ) {
        self.stats.packets += 1;
        if frame.len() < wire_len {
            self.stats.cut_packets += 1;
        }
        let Some(packet) = packet::parse(link_type, frame) else {
            self.stats.ignored_packets += 1;
            return;
        };
        let (src_port, dst_port, seq, flags, payload) = match packet.transport {
            Transport::Tcp {
                src_port,
                dst_port,
                seq,
                flags,
                payload,
            } => (src_port, dst_port, seq, flags, payload),
            Transport::Udp {
                src_port,
                dst_port,
                payload,
            } => {
                let ends = [(packet.src_ip, src_port), (packet.dst_ip, dst_port)];
                if let Some(conversation) = dns_conversation(time_ns, ends, payload) {
                    self.stats.dns += 1;
                    out.push(conversation);
                } else if let Some(conversation) = quic_conversation(time_ns, ends, payload, None) {
                    self.stats.tls += 1;
                    out.push(conversation);
                } else {
                    self.stats.ignored_packets += 1;
                }
                return;
            }
        };
        let source = (packet.src_ip, src_port);
        let destination = (packet.dst_ip, dst_port);
        let side = usize::from(source > destination);
        let ends = if side == 0 {
            [source, destination]
        } else {
            [destination, source]
        };
        self.push_segment(ends, side, time_ns, seq, flags, payload, out);
    }

    /// Follow one live link-layer frame from Windows PktMon or macOS BPF,
    /// adding any finished TLS or SSH conversation to `out`.
    pub fn push_live_frame(&mut self, frame: &PacketFrame, out: &mut Vec<Conversation>) {
        self.stats.packets += 1;
        let cut = frame.payload.len() < frame.wire_len;
        if cut {
            self.stats.cut_packets += 1;
        }
        let Some(packet) = packet::parse(frame.link_type, &frame.payload) else {
            self.stats.ignored_packets += 1;
            return;
        };
        if packet.src_ip.is_loopback() || packet.dst_ip.is_loopback() {
            self.stats.ignored_packets += 1;
            return;
        }
        let (src_port, dst_port, seq, flags, payload) = match packet.transport {
            Transport::Tcp {
                src_port,
                dst_port,
                seq,
                flags,
                payload,
            } => (src_port, dst_port, seq, flags, payload),
            Transport::Udp {
                src_port,
                dst_port,
                payload,
            } => {
                let ends = [(packet.src_ip, src_port), (packet.dst_ip, dst_port)];
                let local = frame.outbound.map(|initiated| LocalEnd {
                    process: frame.process,
                    initiated,
                });
                if let Some(conversation) = quic_conversation(frame.time_ns, ends, payload, local) {
                    self.stats.tls += 1;
                    out.push(conversation);
                } else {
                    self.stats.ignored_packets += 1;
                }
                return;
            }
        };
        let source = (packet.src_ip, src_port);
        let destination = (packet.dst_ip, dst_port);
        let side = usize::from(source > destination);
        let ends = if side == 0 {
            [source, destination]
        } else {
            [destination, source]
        };
        let key = FlowKey::Packets(ends);
        let syn = flags & TCP_FLAG_SYN != 0;
        if !syn
            && flags & TCP_FLAG_RST == 0
            && matches!(self.flows.get(&key), Some(Flow::Bypassed(_)))
        {
            return;
        }
        let seq = if syn { seq.wrapping_add(1) } else { seq };

        if syn && flags & TCP_FLAG_ACK == 0 {
            let reused = match self.flows.get(&key) {
                Some(Flow::Bypassed(_)) => true,
                Some(Flow::Active(active)) => {
                    active.streams[side].base.is_some_and(|base| base != seq)
                }
                None => false,
            };
            if reused {
                self.close(key, out);
            }
        }

        if !self.flows.contains_key(&key) {
            if !syn && payload.is_empty() {
                return;
            }
            let mut active = self.open(key, ends, out);
            active.seen_ns = frame.time_ns;
            self.flows.insert(key, Flow::Active(active));
        }

        if let Some(Flow::Active(active)) = self.flows.get_mut(&key) {
            if syn {
                active.streams[side].base.get_or_insert(seq);
                let opener = if flags & TCP_FLAG_ACK == 0 {
                    side
                } else {
                    1 - side
                };
                active.client.get_or_insert(opener);
            }
            if let Some(process) = frame.process {
                active.process.get_or_insert(process);
            }
            if let Some(outbound) = frame.outbound {
                let local_side = if outbound { side } else { 1 - side };
                active.local_side.get_or_insert(local_side);
            }
            active.streams[side].finished |= flags & TCP_FLAG_FIN != 0;
        }
        self.feed(key, side, frame.time_ns, seq, payload, out);
        // A truncated TCP payload leaves a hole in the byte stream: stop reading
        // this direction immediately instead of holding out-of-order segments.
        if cut && !payload.is_empty() {
            if let Some(Flow::Active(active)) = self.flows.get_mut(&key) {
                if active.streams[side].is_open() {
                    let before = active.buffered();
                    let stream = &mut active.streams[side];
                    stream.progress = Some(Progress::Done);
                    stream.over_limit = true;
                    stream.pending = BTreeMap::new();
                    stream.pending_bytes = 0;
                    self.buffered = self.buffered - before + active.buffered();
                }
            }
        }
        self.settle(key, flags & TCP_FLAG_RST != 0, out);
    }

    /// Follow one piece of a socket's streams, adding any finished
    /// conversation to `out`.
    pub fn push_chunk(&mut self, chunk: &StreamChunk, out: &mut Vec<Conversation>) {
        self.stats.packets += 1;
        if chunk.action == StreamAction::UdpDatagram {
            let ends = [chunk.local, chunk.remote];
            let local = Some(LocalEnd {
                process: Some(chunk.process),
                initiated: true,
            });
            if let Some(conversation) =
                quic_conversation(chunk.time_ns, ends, &chunk.payload, local)
            {
                self.stats.tls += 1;
                out.push(conversation);
            } else {
                self.stats.ignored_packets += 1;
            }
            return;
        }
        let key = FlowKey::Socket(chunk.socket);
        let (side, offset) = match chunk.action {
            StreamAction::Sent { offset } => (LOCAL, offset),
            StreamAction::Received { offset } => (1 - LOCAL, offset),
            StreamAction::Closed => return self.close(key, out),
            StreamAction::UdpDatagram => unreachable!(),
        };
        if matches!(self.flows.get(&key), Some(Flow::Bypassed(_))) {
            return;
        }
        if !self.flows.contains_key(&key) {
            let mut active = self.open(key, [chunk.local, chunk.remote], out);
            active.process = Some(chunk.process);
            active.local_side = Some(LOCAL);
            active.seen_ns = chunk.time_ns;
            // The sensor counts from the first byte it saw.
            for stream in &mut active.streams {
                stream.base = Some(0);
            }
            self.flows.insert(key, Flow::Active(active));
        }
        self.feed(key, side, chunk.time_ns, offset, &chunk.payload, out);
        self.settle(key, false, out);
    }

    /// Give up connections that have been quiet for `idle`, returning what was
    /// read of them.
    pub fn expire(&mut self, now_ns: u64, idle: Duration, out: &mut Vec<Conversation>) {
        let idle = u64::try_from(idle.as_nanos()).unwrap_or(u64::MAX);
        while let Some((_, key)) = self.active.first_key_value() {
            let key = *key;
            let quiet = match self.flows.get(&key) {
                Some(Flow::Active(active)) => now_ns.saturating_sub(active.seen_ns) >= idle,
                _ => true,
            };
            if !quiet {
                return;
            }
            // Later traffic of the same connection has nothing new to say.
            self.bypass(key, out);
        }
    }

    /// Connections whose start is still being read.
    pub fn active(&self) -> usize {
        self.active.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn push_segment(
        &mut self,
        ends: [Endpoint; 2],
        side: usize,
        time_ns: u64,
        seq: u32,
        flags: u8,
        payload: &[u8],
        out: &mut Vec<Conversation>,
    ) {
        let key = FlowKey::Packets(ends);
        let syn = flags & TCP_FLAG_SYN != 0;
        if !syn
            && flags & TCP_FLAG_RST == 0
            && matches!(self.flows.get(&key), Some(Flow::Bypassed(_)))
        {
            return;
        }
        // The first payload byte follows the sequence number a SYN uses.
        let seq = if syn { seq.wrapping_add(1) } else { seq };

        if syn && flags & TCP_FLAG_ACK == 0 {
            let reused = match self.flows.get(&key) {
                Some(Flow::Bypassed(_)) => true,
                Some(Flow::Active(active)) => {
                    active.streams[side].base.is_some_and(|base| base != seq)
                }
                None => false,
            };
            if reused {
                self.close(key, out);
            }
        }

        if !self.flows.contains_key(&key) {
            // Nothing to follow in a bare acknowledgement or a reset.
            if !syn && payload.is_empty() {
                return;
            }
            let active = self.open(key, ends, out);
            self.flows.insert(key, Flow::Active(active));
        }

        if let Some(Flow::Active(active)) = self.flows.get_mut(&key) {
            if syn {
                active.streams[side].base.get_or_insert(seq);
                let opener = if flags & TCP_FLAG_ACK == 0 {
                    side
                } else {
                    1 - side
                };
                active.client.get_or_insert(opener);
            }
            active.streams[side].finished |= flags & TCP_FLAG_FIN != 0;
        }
        self.feed(key, side, time_ns, seq, payload, out);
        self.settle(key, flags & TCP_FLAG_RST != 0, out);
    }

    /// Make room for a connection and register it. The caller inserts it.
    fn open(
        &mut self,
        key: FlowKey,
        ends: [Endpoint; 2],
        out: &mut Vec<Conversation>,
    ) -> Box<Active> {
        self.make_room(out);
        self.tick += 1;
        self.active.insert(self.tick, key);
        Box::new(Active::new(ends, self.tick))
    }

    /// Give one side's bytes to its reader.
    fn feed(
        &mut self,
        key: FlowKey,
        side: usize,
        time_ns: u64,
        seq: u32,
        payload: &[u8],
        out: &mut Vec<Conversation>,
    ) {
        if payload.is_empty() {
            return;
        }
        let Some(Flow::Active(active)) = self.flows.get_mut(&key) else {
            return;
        };
        let before = active.buffered();
        let had_server = active.observed.tls.server.is_some();
        let had_client = active.observed.tls.client.is_some();
        let had_http_req = active.observed.http.request.is_some();
        active.streams[side].push(
            seq,
            payload,
            self.limits.max_inspect_bytes,
            side,
            &mut active.observed,
        );
        // What a side says outranks who opened the connection.
        if (!had_client && active.observed.tls.client.is_some())
            || (!had_http_req && active.observed.http.request.is_some())
        {
            active.client = Some(side);
        } else if !had_server && !had_client && active.observed.tls.server.is_some() {
            active.client = Some(1 - side);
        }
        if active.time_ns.is_none() && !active.observed.is_empty() {
            active.time_ns = Some(time_ns);
        }
        active.seen_ns = time_ns;
        self.active.remove(&active.tick);
        self.tick += 1;
        active.tick = self.tick;
        self.active.insert(self.tick, key);
        self.buffered = self.buffered - before + active.buffered();
        while self.buffered > self.limits.max_buffered_bytes {
            if !self.evict_active(out) {
                break;
            }
        }
    }

    /// Report a connection that has nothing more to offer.
    fn settle(&mut self, key: FlowKey, reset: bool, out: &mut Vec<Conversation>) {
        let (closed, settled) = match self.flows.get(&key) {
            Some(Flow::Active(active)) => (
                reset || active.streams.iter().all(|stream| stream.finished),
                active.is_settled(),
            ),
            Some(Flow::Bypassed(_)) => (reset, false),
            None => return,
        };
        if closed {
            self.close(key, out);
        } else if settled {
            self.bypass(key, out);
        }
    }

    /// Return what was read of connections that are still open.
    pub fn finish(&mut self, out: &mut Vec<Conversation>) {
        while let Some((_, key)) = self.active.first_key_value() {
            self.close(*key, out);
        }
    }

    /// Free a slot for one more connection.
    fn make_room(&mut self, out: &mut Vec<Conversation>) {
        while self.flows.len() >= self.limits.max_flows.max(1) {
            if let Some((_, key)) = self.bypassed.pop_first() {
                self.flows.remove(&key);
            } else if !self.evict_active(out) {
                return;
            }
        }
    }

    fn evict_active(&mut self, out: &mut Vec<Conversation>) -> bool {
        let Some((_, key)) = self.active.first_key_value() else {
            return false;
        };
        self.stats.evicted += 1;
        self.close(*key, out);
        true
    }

    /// Forget a connection, returning what was read of it.
    fn close(&mut self, key: FlowKey, out: &mut Vec<Conversation>) {
        match self.flows.remove(&key) {
            Some(Flow::Active(active)) => self.report(*active, out),
            Some(Flow::Bypassed(tick)) => {
                self.bypassed.remove(&tick);
            }
            None => {}
        }
    }

    /// Keep only enough of a connection to drop its later packets.
    fn bypass(&mut self, key: FlowKey, out: &mut Vec<Conversation>) {
        self.close(key, out);
        self.tick += 1;
        self.bypassed.insert(self.tick, key);
        self.flows.insert(key, Flow::Bypassed(self.tick));
    }

    fn report(&mut self, active: Active, out: &mut Vec<Conversation>) {
        self.active.remove(&active.tick);
        self.buffered -= active.buffered();
        let incomplete = active
            .streams
            .iter()
            .zip(&active.observed.ssh)
            .any(|(stream, ssh)| stream.is_incomplete(ssh));
        if incomplete {
            self.stats.incomplete += 1;
        }
        let client = active.client_side();
        let local = active.local_side.map(|local_side| LocalEnd {
            process: active.process,
            initiated: client == local_side,
        });
        let ends = active.ends;
        let time_ns = active.time_ns.unwrap_or_default();
        let Observed { tls, ssh, http } = active.observed;
        let protocol = if !tls.is_empty() {
            self.stats.tls += 1;
            Protocol::Tls(Box::new(tls))
        } else if ssh.iter().any(|side| !side.is_empty()) {
            self.stats.ssh += 1;
            let [first, second] = ssh;
            let (client, server) = if client == 0 {
                (first, second)
            } else {
                (second, first)
            };
            Protocol::Ssh(Box::new(ssh::Handshake { client, server }))
        } else if !http.is_empty() {
            self.stats.http += 1;
            Protocol::Http(Box::new(http))
        } else {
            return;
        };
        out.push(Conversation {
            time_ns,
            client: ends[client],
            server: ends[1 - client],
            protocol,
            local,
        });
    }
}

/// One QUIC Initial packet over UDP containing a decrypted TLS 1.3 ClientHello.
pub fn quic_conversation(
    time_ns: u64,
    ends: [Endpoint; 2],
    payload: &[u8],
    local: Option<LocalEnd>,
) -> Option<Conversation> {
    let client_hello = quic::parse_initial_client_hello(payload)?;
    let [client, server] = ends;
    Some(Conversation {
        time_ns,
        client,
        server,
        protocol: Protocol::Tls(Box::new(tls::Handshake {
            client: Some(client_hello),
            is_quic: true,
            ..tls::Handshake::default()
        })),
        local,
    })
}

/// One DNS message over UDP, from its sender to its receiver.
pub fn dns_conversation(time_ns: u64, ends: [Endpoint; 2], payload: &[u8]) -> Option<Conversation> {
    let [source, destination] = ends;
    let record_type = |qtype| dns::record_type_name(qtype).unwrap_or("OTHER");
    let (client, server, message) = if destination.1 == DNS_PORT {
        let (name, qtype) = dns::parse_question(payload)?;
        let message = DnsMessage {
            name,
            record_type: record_type(qtype),
            response: None,
        };
        (source, destination, message)
    } else if source.1 == DNS_PORT {
        let response = dns::parse_response(payload)?;
        let message = DnsMessage {
            name: response.name,
            record_type: record_type(response.qtype),
            response: Some((dns::format_query_results(&response.answers), response.rcode)),
        };
        (destination, source, message)
    } else {
        return None;
    };
    Some(Conversation {
        time_ns,
        client,
        server,
        protocol: Protocol::Dns(message),
        local: None,
    })
}

#[cfg(test)]
mod tests {
    use super::super::tls::tests as wire;
    use super::*;
    use crate::sensor::packet::DLT_RAW;

    const CLIENT: Endpoint = (IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 2)), 50_000);
    const SERVER: Endpoint = (IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)), 443);

    fn segment(from: Endpoint, to: Endpoint, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let (IpAddr::V4(source), IpAddr::V4(destination)) = (from.0, to.0) else {
            panic!("test addresses are IPv4");
        };
        let mut packet = vec![0x45, 0];
        packet.extend((40 + payload.len() as u16).to_be_bytes());
        packet.extend([0, 0, 0, 0, 64, 6, 0, 0]);
        packet.extend(source.octets());
        packet.extend(destination.octets());
        packet.extend(from.1.to_be_bytes());
        packet.extend(to.1.to_be_bytes());
        packet.extend(seq.to_be_bytes());
        packet.extend([0; 4]);
        packet.extend([0x50, flags, 0, 0, 0, 0, 0, 0]);
        packet.extend(payload);
        packet
    }

    fn tls(conversation: &Conversation) -> &tls::Handshake {
        match &conversation.protocol {
            Protocol::Tls(handshake) => handshake,
            other => panic!("not TLS: {other:?}"),
        }
    }

    struct Harness {
        table: FlowTable,
        out: Vec<Conversation>,
        time: u64,
    }

    impl Harness {
        fn new(limits: Limits) -> Self {
            Self {
                table: FlowTable::new(limits),
                out: Vec::new(),
                time: 0,
            }
        }

        fn send(&mut self, from: Endpoint, to: Endpoint, seq: u32, flags: u8, payload: &[u8]) {
            self.time += 1;
            let frame = segment(from, to, seq, flags, payload);
            self.table
                .push_frame(self.time, DLT_RAW, &frame, frame.len(), &mut self.out);
        }

        fn open(&mut self, client_seq: u32, server_seq: u32) {
            self.send(CLIENT, SERVER, client_seq, TCP_FLAG_SYN, b"");
            self.send(SERVER, CLIENT, server_seq, TCP_FLAG_SYN | TCP_FLAG_ACK, b"");
        }
    }

    fn client_stream() -> Vec<u8> {
        wire::record(22, &wire::client_hello("api.example.com"))
    }

    fn server_stream() -> Vec<u8> {
        wire::record(
            22,
            &wire::server_hello(0x1301, [9; 32], &wire::tls13(0x11ec)),
        )
    }

    #[test]
    fn one_connection_yields_one_handshake_with_its_endpoints() {
        let mut flow = Harness::new(Limits::default());
        flow.open(1_000, 5_000);
        flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
        flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
        flow.send(SERVER, CLIENT, 9_000, TCP_FLAG_ACK, &[0; 1_000]);
        assert_eq!(flow.out.len(), 1);
        assert_eq!((flow.out[0].client, flow.out[0].server), (CLIENT, SERVER));
        assert_eq!(flow.out[0].time_ns, 3, "the time of the ClientHello");
        assert_eq!(tls(&flow.out[0]).group(), Some(0x11ec));
        assert_eq!(flow.table.buffered(), 0);
        flow.table.finish(&mut flow.out);
        assert_eq!(flow.out.len(), 1);
    }

    #[test]
    fn reordered_overlapping_and_wrapping_segments_reassemble() {
        let stream = client_stream();
        let start = u32::MAX - 20;
        let mut flow = Harness::new(Limits::default());
        flow.open(start, 5_000);
        let first = start.wrapping_add(1);
        let at = |offset: usize| first.wrapping_add(offset as u32);
        flow.send(CLIENT, SERVER, at(60), TCP_FLAG_ACK, &stream[60..]);
        flow.send(CLIENT, SERVER, at(10), TCP_FLAG_ACK, &stream[10..70]);
        // A retransmission with other content must not replace what was read.
        flow.send(CLIENT, SERVER, at(0), TCP_FLAG_ACK, &stream[..30]);
        flow.send(CLIENT, SERVER, at(0), TCP_FLAG_ACK, &[0xff; 40]);
        flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
        let client = tls(&flow.out[0]).client.as_ref().expect("client");
        assert_eq!(client.server_name.as_deref(), Some(&b"api.example.com"[..]));
    }

    #[test]
    fn a_refused_or_unanswered_hello_is_still_reported() {
        let mut flow = Harness::new(Limits::default());
        flow.open(1_000, 5_000);
        flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
        flow.send(
            SERVER,
            CLIENT,
            5_001,
            TCP_FLAG_ACK,
            &wire::record(21, &[2, 40]),
        );
        assert_eq!(flow.out.len(), 1);
        assert!(tls(&flow.out[0]).server.is_none());

        flow.open(2_000, 6_000);
        flow.send(CLIENT, SERVER, 2_001, TCP_FLAG_ACK, &client_stream());
        flow.send(SERVER, CLIENT, 6_001, TCP_FLAG_RST, b"");
        assert_eq!(flow.out.len(), 2, "a reused port is a new connection");
    }

    #[test]
    fn a_gap_is_counted_and_never_stitched_over() {
        let stream = client_stream();
        let mut flow = Harness::new(Limits::default());
        flow.open(1_000, 5_000);
        flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &stream[..40]);
        flow.send(CLIENT, SERVER, 1_001 + 54, TCP_FLAG_ACK, &stream[54..]);
        flow.table.finish(&mut flow.out);
        assert!(flow.out.is_empty());
        assert_eq!(flow.table.stats().incomplete, 1);
        assert_eq!(flow.table.buffered(), 0);
    }

    #[test]
    fn other_protocols_are_bypassed_on_their_first_segment() {
        let mut flow = Harness::new(Limits::default());
        flow.open(1_000, 5_000);
        flow.send(
            CLIENT,
            SERVER,
            1_001,
            TCP_FLAG_ACK,
            b"\x00\x00\x00\x2f\xffSMB",
        );
        assert!(flow.table.active.is_empty());
        flow.table.finish(&mut flow.out);
        assert!(flow.out.is_empty());
        assert_eq!(flow.table.stats().incomplete, 0);
    }

    #[test]
    fn protocols_are_recognized_on_any_port_and_from_a_split_start() {
        let mut flow = Harness::new(Limits::default());
        flow.open(1_000, 5_000);
        let request = b"POST /x HTTP/1.1\r\nHost: bad.example.test\r\n\r\n";
        for (at, byte) in request.iter().enumerate() {
            flow.send(CLIENT, SERVER, 1_001 + at as u32, TCP_FLAG_ACK, &[*byte]);
        }
        flow.send(
            SERVER,
            CLIENT,
            5_001,
            TCP_FLAG_ACK,
            b"HTTP/1.1 200 OK\r\n\r\n",
        );
        let Protocol::Http(tx) = &flow.out[0].protocol else {
            panic!("not HTTP");
        };
        let req = tx.request.as_ref().expect("HTTP request");
        assert_eq!(req.host.as_deref(), Some(&b"bad.example.test"[..]));
        assert_eq!(req.method, b"POST");
        assert_eq!(req.uri, b"/x");
        assert_eq!(tx.response.as_ref().map(|r| r.status_code), Some(200));
        assert_eq!(flow.table.stats().http, 1);
        assert_eq!(flow.table.buffered(), 0);
    }

    #[test]
    fn an_ssh_client_is_the_side_that_opened_the_connection() {
        let mut flow = Harness::new(Limits::default());
        flow.open(1_000, 5_000);
        // The server speaks first.
        flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, b"SSH-2.0-server\r\n");
        flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, b"SSH-2.0-client\r\n");
        flow.table.finish(&mut flow.out);
        let Protocol::Ssh(handshake) = &flow.out[0].protocol else {
            panic!("not SSH");
        };
        assert_eq!(flow.out[0].client, CLIENT);
        assert_eq!(handshake.client.software.as_deref(), Some("client"));
        assert_eq!(handshake.server.software.as_deref(), Some("server"));
        assert_eq!(flow.table.stats().incomplete, 1, "no algorithms were seen");
    }

    fn chunk(generation: u64, action: StreamAction, payload: &[u8]) -> StreamChunk {
        StreamChunk {
            socket: SocketId {
                address: 1,
                generation,
            },
            time_ns: 7,
            local: CLIENT,
            remote: SERVER,
            process: StreamProcess {
                pid: 42,
                start_time: 9,
                uid: Some(0),
            },
            action,
            payload: payload.to_vec(),
        }
    }

    #[test]
    fn a_socket_names_its_process_and_who_opened_the_connection() {
        for initiated in [true, false] {
            let mut table = FlowTable::new(Limits::default());
            let mut out = Vec::new();
            let (hello, answer) = (client_stream(), server_stream());
            let sent = |offset| StreamAction::Sent { offset };
            let received = |offset| StreamAction::Received { offset };
            let first = |offset| {
                if initiated {
                    sent(offset)
                } else {
                    received(offset)
                }
            };
            let second = |offset| {
                if initiated {
                    received(offset)
                } else {
                    sent(offset)
                }
            };
            // OpenSSL reads the record header and its body apart.
            table.push_chunk(&chunk(1, first(0), &hello[..5]), &mut out);
            table.push_chunk(&chunk(1, first(5), &hello[5..]), &mut out);
            table.push_chunk(&chunk(1, second(0), &answer), &mut out);
            assert_eq!(out.len(), 1);
            let local = out[0].local.expect("a live conversation");
            assert_eq!(
                (local.initiated, local.process.map(|p| p.pid)),
                (initiated, Some(42))
            );
            let ends = if initiated {
                (CLIENT, SERVER)
            } else {
                (SERVER, CLIENT)
            };
            assert_eq!((out[0].client, out[0].server), ends);

            // The kernel reuses the address for the next socket.
            table.push_chunk(&chunk(1, StreamAction::Closed, b""), &mut out);
            table.push_chunk(&chunk(2, first(0), &hello), &mut out);
            table.push_chunk(&chunk(2, StreamAction::Closed, b""), &mut out);
            assert_eq!(out.len(), 2, "an unanswered hello is reported at close");
            assert!(tls(&out[1]).server.is_none());
            assert_eq!(table.active(), 0);
        }
    }

    #[test]
    fn a_quiet_connection_is_reported_once_and_then_ignored() {
        let mut table = FlowTable::new(Limits::default());
        let mut out = Vec::new();
        let sent = StreamAction::Sent { offset: 0 };
        table.push_chunk(&chunk(1, sent, &client_stream()), &mut out);
        table.expire(7 + 999, Duration::from_nanos(1_000), &mut out);
        assert!(out.is_empty());
        table.expire(7 + 1_000, Duration::from_nanos(1_000), &mut out);
        assert_eq!(out.len(), 1);
        table.push_chunk(
            &chunk(1, StreamAction::Received { offset: 0 }, &server_stream()),
            &mut out,
        );
        table.finish(&mut out);
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn every_ceiling_holds_under_a_flood_of_partial_handshakes() {
        let limits = Limits {
            max_flows: 50,
            max_inspect_bytes: 4_096,
            max_buffered_bytes: 20_000,
        };
        let mut flow = Harness::new(limits);
        // A record that promises more than it delivers.
        let mut partial = vec![22, 3, 1, 0x3f, 0xff];
        partial.resize(3_000, 1);
        for port in 1..=500 {
            let client = (CLIENT.0, port);
            flow.send(client, SERVER, 1, TCP_FLAG_ACK, &partial);
            flow.send(client, SERVER, 8_000, TCP_FLAG_ACK, &partial);
            assert!(flow.table.flows.len() <= limits.max_flows);
            assert!(flow.table.buffered() <= limits.max_buffered_bytes);
            let held: usize = flow
                .table
                .flows
                .values()
                .map(|flow| match flow {
                    Flow::Active(active) => active.buffered(),
                    Flow::Bypassed(_) => 0,
                })
                .sum();
            assert_eq!(held, flow.table.buffered(), "the running total is exact");
        }
        assert!(flow.table.stats().evicted > 0);
        flow.table.finish(&mut flow.out);
        assert_eq!(flow.table.buffered(), 0);
    }

    #[test]
    fn a_direction_is_given_up_at_its_byte_limit() {
        let mut flow = Harness::new(Limits {
            // Less than the test ClientHello.
            max_inspect_bytes: 60,
            ..Limits::default()
        });
        flow.open(1_000, 5_000);
        flow.send(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
        flow.send(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
        assert!(flow.table.active.is_empty());
        assert_eq!(flow.table.buffered(), 0);
        assert_eq!(flow.table.stats().incomplete, 1);
    }

    #[test]
    fn live_frames_preserve_process_direction_and_stop_on_truncation() {
        let mut table = FlowTable::new(Limits::default());
        let mut out = Vec::new();
        let proc = StreamProcess {
            pid: 9012,
            start_time: 0,
            uid: None,
        };
        let tx_hello = segment(CLIENT, SERVER, 1_001, TCP_FLAG_ACK, &client_stream());
        let rx_answer = segment(SERVER, CLIENT, 5_001, TCP_FLAG_ACK, &server_stream());
        table.push_live_frame(
            &PacketFrame {
                time_ns: 10,
                link_type: DLT_RAW,
                wire_len: tx_hello.len(),
                payload: tx_hello,
                process: Some(proc),
                outbound: Some(true),
            },
            &mut out,
        );
        table.push_live_frame(
            &PacketFrame {
                time_ns: 20,
                link_type: DLT_RAW,
                wire_len: rx_answer.len(),
                payload: rx_answer,
                process: None,
                outbound: Some(false),
            },
            &mut out,
        );
        assert_eq!(out.len(), 1);
        let local = out[0].local.expect("local end");
        assert!(local.initiated);
        assert_eq!(local.process.map(|p| p.pid), Some(9012));
        assert_eq!(tls(&out[0]).group(), Some(0x11ec));

        // A truncated packet must stop reading its direction rather than stall.
        let full = segment(CLIENT, SERVER, 2_001, TCP_FLAG_ACK, &client_stream());
        let cut = full[..full.len() - 10].to_vec();
        let mut out2 = Vec::new();
        let mut table2 = FlowTable::new(Limits::default());
        table2.push_live_frame(
            &PacketFrame {
                time_ns: 30,
                link_type: DLT_RAW,
                wire_len: full.len(),
                payload: cut,
                process: None,
                outbound: Some(true),
            },
            &mut out2,
        );
        assert_eq!(table2.stats().cut_packets, 1);
        table2.finish(&mut out2);
        assert_eq!(table2.stats().incomplete, 1);
    }

    #[test]
    fn udp_datagram_chunk_decodes_quic_initial_with_process_attribution() {
        let mut table = FlowTable::new(Limits::default());
        let mut out = Vec::new();
        let proc = StreamProcess {
            pid: 4242,
            start_time: 77,
            uid: Some(1000),
        };
        let payload = crate::netinspect::quic::tests::test_quic_v1_initial_packet();
        table.push_chunk(
            &StreamChunk {
                socket: SocketId {
                    address: 0xffff_8880_0000_2000,
                    generation: 1,
                },
                time_ns: 99,
                local: CLIENT,
                remote: SERVER,
                process: proc,
                action: StreamAction::UdpDatagram,
                payload,
            },
            &mut out,
        );
        assert_eq!(out.len(), 1);
        let local = out[0].local.expect("local end");
        assert!(local.initiated);
        assert_eq!(local.process, Some(proc));
        let handshake = tls(&out[0]);
        assert!(handshake.is_quic);
        let client = handshake.client.as_ref().expect("client hello");
        assert_eq!(
            client.server_name.as_deref(),
            Some(&b"quic.example.test"[..])
        );
        assert_eq!(client.alpn, vec![b"h3".to_vec()]);
        assert!(client.groups.contains(&0x11ec));
        assert!(
            super::super::tls::fingerprint::ja4_with_transport(client, handshake.is_quic)
                .starts_with("q13d0204h3_")
        );
    }
}
