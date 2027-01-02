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

mod stream;
mod table;

#[cfg(test)]
mod tests;

use std::net::IpAddr;

use super::http::Transaction;
use super::quic;
use super::ssh;
use super::tls;
use crate::sensor::dns;
use crate::sensor::stream::StreamProcess;

pub use self::table::FlowTable;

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
