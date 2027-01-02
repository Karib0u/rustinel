//! Per-direction TCP reassembly, protocol auto-detection, and active connection
//! state tracked by [`super::FlowTable`].

use std::collections::BTreeMap;

use super::super::http::{RequestReader, ResponseReader, Transaction};
use super::super::ssh::{self, SshReader};
use super::super::tls::{self, HelloReader};
use super::super::wire::Progress;
use super::Endpoint;
use crate::sensor::stream::{SocketId, StreamProcess};

/// Out-of-order segments kept per direction.
const MAX_PENDING_SEGMENTS: usize = 32;

/// The local end is the first of a socket's two sides.
pub(super) const LOCAL: usize = 0;

/// What was read of a connection so far.
#[derive(Default)]
pub(super) struct Observed {
    pub(super) tls: tls::Handshake,
    /// By side of [`Active::ends`]: the role is not always known yet.
    pub(super) ssh: [ssh::Side; 2],
    pub(super) http: Transaction,
}

impl Observed {
    pub(super) fn is_empty(&self) -> bool {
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
pub(super) enum FlowKey {
    /// Both directions of packets share one key: the lower endpoint first.
    Packets([Endpoint; 2]),
    /// Two sockets of this host can be the two ends of one connection, and
    /// each belongs to its own process.
    Socket(SocketId),
}

#[derive(Default)]
pub(super) struct Stream {
    /// Sequence number of the first payload byte.
    pub(super) base: Option<u32>,
    /// In-order bytes handed to the reader.
    delivered: usize,
    pub(super) pending: BTreeMap<usize, Vec<u8>>,
    pub(super) pending_bytes: usize,
    reader: Reader,
    pub(super) progress: Option<Progress>,
    /// Given up at the byte limit.
    pub(super) over_limit: bool,
    pub(super) finished: bool,
}

impl Stream {
    pub(super) fn buffered(&self) -> usize {
        self.pending_bytes + self.reader.buffered()
    }

    /// Whether a known protocol was started and its first message was lost.
    pub(super) fn is_incomplete(&self, ssh: &ssh::Side) -> bool {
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

    pub(super) fn is_open(&self) -> bool {
        matches!(self.progress, None | Some(Progress::NeedMore))
    }

    /// Add one segment. The first copy of a byte wins.
    pub(super) fn push(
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
pub(super) struct Active {
    pub(super) ends: [Endpoint; 2],
    /// The first process seen on the connection, for a live sensor.
    pub(super) process: Option<StreamProcess>,
    /// Which side of [`Active::ends`] belongs to this host, when known.
    pub(super) local_side: Option<usize>,
    pub(super) seen_ns: u64,
    pub(super) streams: [Stream; 2],
    pub(super) observed: Observed,
    /// When the first message was complete.
    pub(super) time_ns: Option<u64>,
    /// The side that opened the connection, or spoke as a client.
    pub(super) client: Option<usize>,
    /// Position in [`super::FlowTable::active`].
    pub(super) tick: u64,
}

impl Active {
    pub(super) fn new(ends: [Endpoint; 2], tick: u64) -> Self {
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

    pub(super) fn buffered(&self) -> usize {
        self.streams.iter().map(Stream::buffered).sum()
    }

    /// Whether nothing more is worth waiting for.
    pub(super) fn is_settled(&self) -> bool {
        let unrecognized = |stream: &Stream| stream.progress == Some(Progress::Unrecognized);
        self.streams.iter().any(unrecognized) || self.streams.iter().all(|stream| !stream.is_open())
    }

    /// The client's side of [`Active::ends`].
    pub(super) fn client_side(&self) -> usize {
        let claimed = |side: usize| self.observed.ssh[side].claims_client();
        self.client
            .or_else(|| claimed(0).map(|client| usize::from(!client)))
            .or_else(|| claimed(1).map(usize::from))
            // A capture that starts late can miss every sign of a role.
            // Servers listen on the lower port.
            .unwrap_or_else(|| usize::from(self.ends[0].1 < self.ends[1].1))
    }
}

pub(super) enum Flow {
    Active(Box<Active>),
    /// Read or given up. The tick is its position in [`super::FlowTable::bypassed`].
    Bypassed(u64),
}
