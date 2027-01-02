//! Bounded table of active and bypassed network conversations.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use super::super::ssh;
use super::super::wire::Progress;
use super::stream::{Active, Flow, FlowKey, Observed, LOCAL};
use super::{
    dns_conversation, quic_conversation, Conversation, Endpoint, Limits, LocalEnd, Protocol, Stats,
};
use crate::sensor::packet::{
    self, Transport, TCP_FLAG_ACK, TCP_FLAG_FIN, TCP_FLAG_RST, TCP_FLAG_SYN,
};
use crate::sensor::stream::{PacketFrame, StreamAction, StreamChunk};

/// Follows conversations and returns what their start showed.
pub struct FlowTable {
    limits: Limits,
    pub(super) flows: HashMap<FlowKey, Flow>,
    /// Connections by last activity, oldest first.
    pub(super) active: BTreeMap<u64, FlowKey>,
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
