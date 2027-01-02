//! Normalized events for what a capture showed.

use std::net::IpAddr;
use std::time::{Duration, UNIX_EPOCH};

use chrono::{DateTime, SecondsFormat, Utc};

use super::flow::{Conversation, DnsMessage, Protocol};
use super::http::Transaction;
use super::ssh;
use super::tls::certificate::Certificate;
use super::tls::fingerprint::{ja3, ja3s, ja4_with_transport};
use super::tls::{self, is_grease, names, KeyExchange};
use super::wire::printable;
use crate::field_availability::CAPTURE_FILE_PROVIDER;
use crate::models::{
    DnsQueryFields, EventCategory, EventFields, HttpTransactionFields, NetworkConnectionFields,
    NormalizedEvent, SshHandshakeFields, TlsCertificateFields, TlsHandshakeFields,
};
use crate::sensor::{RawEvent, RawPayload, SensorNormalization};
use crate::vocab::{Platform, ProcessStartKey, SensorAction};

/// Event IDs the live sensors give the same categories.
const EVENT_ID_NETWORK_CONNECT: u16 = 3;
const EVENT_ID_DNS_QUERY: u16 = 22;

/// Render nanoseconds since the Unix epoch as an event timestamp.
pub fn timestamp(time_ns: u64) -> String {
    date(
        (time_ns / 1_000_000_000) as i64,
        (time_ns % 1_000_000_000) as u32,
        SecondsFormat::Millis,
    )
}

fn date(seconds: i64, nanos: u32, format: SecondsFormat) -> String {
    DateTime::<Utc>::from_timestamp(seconds, nanos)
        .unwrap_or_default()
        .to_rfc3339_opts(format, true)
}

fn group_names(groups: &[u16]) -> Vec<String> {
    groups
        .iter()
        .filter(|group| !is_grease(**group))
        .map(|group| names::group(*group).into_owned())
        .collect()
}

fn tls_fields(conversation: &Conversation, handshake: &tls::Handshake) -> TlsHandshakeFields {
    let [source_ip, source_port, destination_ip, destination_port] = endpoints(conversation);
    let mut fields = TlsHandshakeFields {
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        initiated: conversation.local.map(|local| local.initiated),
        process_id: process_id(conversation),
        user: user(conversation),
        certificate: handshake
            .certificate
            .as_ref()
            .map(|certificate| Box::new(certificate_fields(certificate, conversation.time_ns))),
        ..TlsHandshakeFields::default()
    };
    if let Some(client) = &handshake.client {
        fields.server_name = client
            .server_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .map(printable);
        fields.client_version = Some(names::version(client.version()).into_owned());
        fields.offered_groups = group_names(&client.groups);
        fields.key_share_groups = group_names(&client.key_share_groups);
        fields.alpn = client
            .alpn
            .iter()
            // GREASE reserves protocol names too.
            .filter(|name| !matches!(name[..], [a, b] if is_grease(u16::from_be_bytes([a, b]))))
            .map(|name| printable(name))
            .collect();
        fields.ja3 = Some(ja3(client));
        fields.ja4 = Some(ja4_with_transport(client, handshake.is_quic));
    }
    if let Some(server) = &handshake.server {
        let group = handshake.group();
        fields.version = Some(names::version(server.version()).into_owned());
        fields.cipher = Some(names::cipher_suite(server.cipher_suite).into_owned());
        fields.group = group.map(|group| names::group(group).into_owned());
        fields.post_quantum = Some(group.is_some_and(names::is_post_quantum));
        fields.ja3s = Some(ja3s(server));
        if let Some(KeyExchange::FiniteField { bits }) = handshake.key_exchange {
            fields.dh_bits = Some(bits as u64);
        }
    }
    fields
}

/// Source address and port, then destination address and port.
fn endpoints(conversation: &Conversation) -> [Option<String>; 4] {
    let Conversation { client, server, .. } = conversation;
    [
        Some(client.0.to_string()),
        Some(client.1.to_string()),
        Some(server.0.to_string()),
        Some(server.1.to_string()),
    ]
}

fn process_id(conversation: &Conversation) -> Option<String> {
    conversation
        .local
        .and_then(|local| local.process)
        .map(|process| process.pid.to_string())
}

/// The effective UID. The normalizer turns it into an account name.
fn user(conversation: &Conversation) -> Option<String> {
    conversation
        .local
        .and_then(|local| local.process)
        .and_then(|process| process.uid)
        .map(|uid| uid.to_string())
}

fn certificate_fields(certificate: &Certificate, time_ns: u64) -> TlsCertificateFields {
    let presented = (time_ns / 1_000_000_000) as i64;
    TlsCertificateFields {
        subject: certificate.subject.clone(),
        issuer: certificate.issuer.clone(),
        serial: certificate.serial.clone(),
        sha256: certificate.sha256.clone(),
        key_algorithm: certificate.key_algorithm.clone(),
        signature_algorithm: certificate.signature_algorithm.clone(),
        not_before: date(certificate.not_before, 0, SecondsFormat::Secs),
        not_after: date(certificate.not_after, 0, SecondsFormat::Secs),
        key_curve: certificate.key_curve.clone(),
        key_bits: certificate.key_bits.map(|bits| bits as u64),
        expired: certificate.not_after < presented,
        self_signed: certificate.self_signed,
        raw_der: certificate.raw_der.clone(),
    }
}

fn ssh_fields(conversation: &Conversation, handshake: &ssh::Handshake) -> SshHandshakeFields {
    let [source_ip, source_port, destination_ip, destination_port] = endpoints(conversation);
    let ssh::Handshake { client, server } = handshake;
    let list = |side: &ssh::Side, pick: fn(&ssh::KexInit) -> &String| -> Vec<String> {
        side.kexinit
            .iter()
            .flat_map(|init| pick(init).split(','))
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect()
    };
    SshHandshakeFields {
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        initiated: conversation.local.map(|local| local.initiated),
        process_id: process_id(conversation),
        user: user(conversation),
        image: None,
        client_software: client.software.clone(),
        server_software: server.software.clone(),
        client_protocol: client.protocol.clone(),
        server_protocol: server.protocol.clone(),
        kex: handshake.kex(),
        host_key: handshake.host_key(),
        cipher: handshake.cipher(),
        mac: handshake.mac(),
        hassh: client.hassh(),
        hassh_server: server.hassh_server(),
        dh_bits: handshake.dh_bits().map(|bits| bits as u64),
        post_quantum: handshake.is_post_quantum(),
        client_kex_algorithms: list(client, |init| &init.kex),
        server_kex_algorithms: list(server, |init| &init.kex),
        server_host_key_algorithms: list(server, |init| &init.host_key),
        server_ciphers: list(server, |init| &init.ciphers[1]),
        server_macs: list(server, |init| &init.macs[1]),
    }
}

fn http_fields(conversation: &Conversation, tx: &Transaction) -> NetworkConnectionFields {
    let [source_ip, source_port, destination_ip, destination_port] = endpoints(conversation);
    let destination_hostname = tx
        .request
        .as_ref()
        .and_then(|req| req.host.as_deref())
        .map(printable)
        .filter(|host| host.parse::<IpAddr>().is_err());

    let mut http = HttpTransactionFields::default();
    if let Some(req) = &tx.request {
        if !req.method.is_empty() {
            http.method = Some(printable(&req.method));
        }
        if !req.uri.is_empty() {
            http.uri = Some(printable(&req.uri));
        }
        if !req.version.is_empty() {
            http.version = Some(printable(&req.version));
        }
        if !req.request_line.is_empty() {
            http.request_line = Some(printable(&req.request_line));
        }
        http.host = req
            .raw_host
            .as_deref()
            .or(req.host.as_deref())
            .map(printable);
        http.user_agent = req.user_agent.as_deref().map(printable);
        http.content_type = req.content_type.as_deref().map(printable);
        http.cookie = req.cookie.as_deref().map(printable);
        http.referer = req.referer.as_deref().map(printable);
        if !req.headers.is_empty() {
            http.headers = Some(String::from_utf8_lossy(&req.headers).into_owned());
        }
        if !req.header_names.is_empty() {
            http.header_names = Some(String::from_utf8_lossy(&req.header_names).into_owned());
        }
    }
    if let Some(resp) = &tx.response {
        http.status_code = Some(resp.status_code);
        if !resp.status_msg.is_empty() {
            http.status_msg = Some(printable(&resp.status_msg));
        }
        if http.version.is_none() && !resp.version.is_empty() {
            http.version = Some(printable(&resp.version));
        }
        if !resp.headers.is_empty() {
            http.response_headers = Some(String::from_utf8_lossy(&resp.headers).into_owned());
        }
        if !resp.response_line.is_empty() {
            http.response_line = Some(printable(&resp.response_line));
        }
    }

    NetworkConnectionFields {
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        initiated: conversation.local.map(|local| local.initiated),
        process_id: process_id(conversation),
        user: user(conversation),
        // An address is not a name, and the event already has the real one.
        destination_hostname,
        protocol: Some("tcp".to_string()),
        http: Some(Box::new(http)),
        ..NetworkConnectionFields::default()
    }
}

fn dns_fields(message: &DnsMessage) -> DnsQueryFields {
    let (query_results, query_status) = match &message.response {
        Some((results, code)) => (results.clone(), Some(code.to_string())),
        None => (None, None),
    };
    DnsQueryFields {
        user: None,
        query_name: Some(message.name.clone()),
        query_results,
        record_type: Some(message.record_type.to_string()),
        query_status,
        query_truncated: None,
        process_id: None,
        image: None,
    }
}

/// The event for one handshake read from a live connection.
///
/// `None` for other protocols: live sensors have their own network and DNS
/// events, and a second one would only repeat them.
pub fn live_event(
    conversation: &Conversation,
    platform: Platform,
    provider: &'static str,
) -> Option<RawEvent> {
    let payload = match &conversation.protocol {
        Protocol::Tls(handshake) => RawPayload::TlsHandshake(tls_fields(conversation, handshake)),
        Protocol::Ssh(handshake) => RawPayload::SshHandshake(ssh_fields(conversation, handshake)),
        Protocol::Http(tx) => RawPayload::Network(http_fields(conversation, tx)),
        Protocol::Dns(_) => return None,
    };
    let process = conversation.local.and_then(|local| local.process);
    Some(RawEvent {
        platform,
        provider,
        action: SensorAction::Access,
        normalization: SensorNormalization {
            event_id: 0,
            action_code: 0,
        },
        pid: process.map(|p| p.pid),
        timestamp: UNIX_EPOCH + Duration::from_nanos(conversation.time_ns),
        source_seq: None,
        process_start_key: process.and_then(|p| {
            (p.start_time != 0).then_some(ProcessStartKey {
                pid: p.pid,
                start_time: p.start_time,
            })
        }),
        parent_process_start_key: None,
        process_name: None,
        provenance: Default::default(),
        payload,
    })
}

/// The event for one conversation read from a capture file.
pub fn capture_file_event(
    conversation: &Conversation,
    platform: Platform,
    ingest_seq: u64,
) -> NormalizedEvent {
    let (category, event_id, fields) = match &conversation.protocol {
        Protocol::Tls(handshake) => (
            EventCategory::TlsHandshake,
            0,
            EventFields::TlsHandshake(tls_fields(conversation, handshake)),
        ),
        Protocol::Ssh(handshake) => (
            EventCategory::SshHandshake,
            0,
            EventFields::SshHandshake(ssh_fields(conversation, handshake)),
        ),
        Protocol::Http(tx) => (
            EventCategory::Network,
            EVENT_ID_NETWORK_CONNECT,
            EventFields::NetworkConnection(http_fields(conversation, tx)),
        ),
        Protocol::Dns(message) => (
            EventCategory::Dns,
            EVENT_ID_DNS_QUERY,
            EventFields::DnsQuery(dns_fields(message)),
        ),
    };
    NormalizedEvent {
        timestamp: timestamp(conversation.time_ns),
        source_seq: None,
        ingest_seq,
        platform,
        provider: CAPTURE_FILE_PROVIDER.to_string(),
        category,
        event_id,
        event_id_string: event_id.to_string(),
        opcode: 0,
        fields,
        process_name: None,
        provenance: Default::default(),
        process_context: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_cover_the_whole_range() {
        assert_eq!(timestamp(1_500_000_000), "1970-01-01T00:00:01.500Z");
        assert!(timestamp(u64::MAX).starts_with("2554-"));
    }
}
