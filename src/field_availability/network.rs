//! Shared field availability contracts for network inspection and capture replay.

use super::{
    always, conditional, never, FieldContract, SINCE_CAPTURE_FILE, SINCE_NETWORK_INSPECTION,
};

pub(super) const TLS_CERTIFICATE: &str =
    "the server sent a certificate under TLS 1.2 or older; TLS 1.3 encrypts it";
pub(super) const TLS_CLIENT: &str = "the whole ClientHello was seen";
pub(super) const TLS_SERVER: &str = "the whole ServerHello was seen";
const NO_PROCESS_IN_PACKETS: &str = "a capture file holds packets, which name no process";
pub(super) const TLS_HANDSHAKE: &[FieldContract] = &[
    never(
        "Channel",
        SINCE_CAPTURE_FILE,
        "a capture file is not an event log channel",
    ),
    always("SourceIp", SINCE_CAPTURE_FILE),
    always("SourcePort", SINCE_CAPTURE_FILE),
    always("DestinationIp", SINCE_CAPTURE_FILE),
    always("DestinationPort", SINCE_CAPTURE_FILE),
    conditional(
        "ServerName",
        SINCE_CAPTURE_FILE,
        "the client sent the server name extension",
    ),
    conditional("TlsClientVersion", SINCE_CAPTURE_FILE, TLS_CLIENT),
    conditional(
        "TlsOfferedGroups",
        SINCE_CAPTURE_FILE,
        "the client sent the supported groups extension",
    ),
    conditional(
        "TlsKeyShareGroups",
        SINCE_CAPTURE_FILE,
        "the client sent a TLS 1.3 key share",
    ),
    conditional(
        "TlsAlpn",
        SINCE_CAPTURE_FILE,
        "the client offered application protocols",
    ),
    conditional("Ja3", SINCE_CAPTURE_FILE, TLS_CLIENT),
    conditional("Ja4", SINCE_CAPTURE_FILE, TLS_CLIENT),
    conditional("TlsVersion", SINCE_CAPTURE_FILE, TLS_SERVER),
    conditional("TlsCipher", SINCE_CAPTURE_FILE, TLS_SERVER),
    conditional("TlsPostQuantum", SINCE_CAPTURE_FILE, TLS_SERVER),
    conditional("Ja3s", SINCE_CAPTURE_FILE, TLS_SERVER),
    conditional(
        "TlsGroup",
        SINCE_CAPTURE_FILE,
        "the server chose a named group; static RSA has none, and TLS 1.2 finite-field Diffie-Hellman sets `TlsDhBits` instead",
    ),
    conditional(
        "TlsDhBits",
        SINCE_CAPTURE_FILE,
        "TLS 1.2 or older negotiated finite-field Diffie-Hellman",
    ),
    conditional("TlsCertExpired", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertIssuer", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertKeyAlgorithm", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertKeyBits", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertNotAfter", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertNotBefore", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertSelfSigned", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertSerial", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertSha256", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertSignatureAlgorithm", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertSubject", SINCE_CAPTURE_FILE, TLS_CERTIFICATE),
    conditional("TlsCertKeyCurve", SINCE_CAPTURE_FILE, "the server certificate has an elliptic curve key, and TLS 1.2 or older was negotiated"),
    never(
        "Initiated",
        SINCE_CAPTURE_FILE,
        "a capture file does not say which end was the captured host",
    ),
    never("ProcessId", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("Image", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("User", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
];

pub(super) const SSH_CLIENT: &str = "the client's algorithms were seen";
pub(super) const SSH_SERVER: &str = "the server's algorithms were seen";
pub(super) const SSH_BOTH: &str =
    "the algorithms of both sides were seen, and they have one in common";
pub(super) const SSH_HANDSHAKE: &[FieldContract] = &[
    never(
        "Channel",
        SINCE_CAPTURE_FILE,
        "a capture file is not an event log channel",
    ),
    always("SourceIp", SINCE_CAPTURE_FILE),
    always("SourcePort", SINCE_CAPTURE_FILE),
    always("DestinationIp", SINCE_CAPTURE_FILE),
    always("DestinationPort", SINCE_CAPTURE_FILE),
    conditional(
        "SshClientSoftware",
        SINCE_CAPTURE_FILE,
        "the client's version line was seen",
    ),
    conditional(
        "SshClientProtocol",
        SINCE_CAPTURE_FILE,
        "the client's version line was seen",
    ),
    conditional(
        "SshServerSoftware",
        SINCE_CAPTURE_FILE,
        "the server's version line was seen",
    ),
    conditional(
        "SshServerProtocol",
        SINCE_CAPTURE_FILE,
        "the server's version line was seen",
    ),
    conditional("SshKex", SINCE_CAPTURE_FILE, SSH_BOTH),
    conditional("SshHostKey", SINCE_CAPTURE_FILE, SSH_BOTH),
    conditional("SshCipher", SINCE_CAPTURE_FILE, SSH_BOTH),
    conditional("SshPostQuantum", SINCE_CAPTURE_FILE, SSH_BOTH),
    conditional(
        "SshMac",
        SINCE_CAPTURE_FILE,
        "the negotiated cipher does not authenticate by itself",
    ),
    conditional(
        "SshDhBits",
        SINCE_CAPTURE_FILE,
        "a finite-field key exchange was negotiated, and a group exchange also showed its prime",
    ),
    conditional("Hassh", SINCE_CAPTURE_FILE, SSH_CLIENT),
    conditional("SshClientKexAlgorithms", SINCE_CAPTURE_FILE, SSH_CLIENT),
    conditional("HasshServer", SINCE_CAPTURE_FILE, SSH_SERVER),
    conditional("SshServerKexAlgorithms", SINCE_CAPTURE_FILE, SSH_SERVER),
    conditional("SshServerHostKeyAlgorithms", SINCE_CAPTURE_FILE, SSH_SERVER),
    conditional("SshServerCiphers", SINCE_CAPTURE_FILE, SSH_SERVER),
    conditional("SshServerMacs", SINCE_CAPTURE_FILE, SSH_SERVER),
    never(
        "Initiated",
        SINCE_CAPTURE_FILE,
        "a capture file does not say which end was the captured host",
    ),
    never("ProcessId", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("Image", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("User", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
];

pub(super) const PACKET_LIVE_TLS: &[FieldContract] = &[
    never(
        "Channel",
        SINCE_NETWORK_INSPECTION,
        "live network packets are not an event log channel",
    ),
    always("SourceIp", SINCE_NETWORK_INSPECTION),
    always("SourcePort", SINCE_NETWORK_INSPECTION),
    always("DestinationIp", SINCE_NETWORK_INSPECTION),
    always("DestinationPort", SINCE_NETWORK_INSPECTION),
    conditional(
        "ServerName",
        SINCE_NETWORK_INSPECTION,
        "the client sent the server name extension",
    ),
    conditional("TlsClientVersion", SINCE_NETWORK_INSPECTION, TLS_CLIENT),
    conditional(
        "TlsOfferedGroups",
        SINCE_NETWORK_INSPECTION,
        "the client sent the supported groups extension",
    ),
    conditional(
        "TlsKeyShareGroups",
        SINCE_NETWORK_INSPECTION,
        "the client sent a TLS 1.3 key share",
    ),
    conditional(
        "TlsAlpn",
        SINCE_NETWORK_INSPECTION,
        "the client offered application protocols",
    ),
    conditional("Ja3", SINCE_NETWORK_INSPECTION, TLS_CLIENT),
    conditional("Ja4", SINCE_NETWORK_INSPECTION, TLS_CLIENT),
    conditional("TlsVersion", SINCE_NETWORK_INSPECTION, TLS_SERVER),
    conditional("TlsCipher", SINCE_NETWORK_INSPECTION, TLS_SERVER),
    conditional("TlsPostQuantum", SINCE_NETWORK_INSPECTION, TLS_SERVER),
    conditional("Ja3s", SINCE_NETWORK_INSPECTION, TLS_SERVER),
    conditional(
        "TlsGroup",
        SINCE_NETWORK_INSPECTION,
        "the server chose a named group; static RSA has none, and TLS 1.2 finite-field Diffie-Hellman sets `TlsDhBits` instead",
    ),
    conditional(
        "TlsDhBits",
        SINCE_NETWORK_INSPECTION,
        "TLS 1.2 or older negotiated finite-field Diffie-Hellman",
    ),
    conditional("TlsCertExpired", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertIssuer", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertKeyAlgorithm", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertKeyBits", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertNotAfter", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertNotBefore", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertSelfSigned", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertSerial", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertSha256", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertSignatureAlgorithm", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional(
        "TlsCertSubject",
        SINCE_NETWORK_INSPECTION,
        TLS_CERTIFICATE,
    ),
    conditional(
        "TlsCertKeyCurve",
        SINCE_NETWORK_INSPECTION,
        "the server certificate has an elliptic curve key, and TLS 1.2 or older was negotiated",
    ),
    conditional(
        "Initiated",
        SINCE_NETWORK_INSPECTION,
        "packet direction was attributed to this host",
    ),
    conditional(
        "ProcessId",
        SINCE_NETWORK_INSPECTION,
        "best-effort process attribution from outbound packet context or socket inventory",
    ),
    conditional(
        "Image",
        SINCE_NETWORK_INSPECTION,
        "derived from the process cache when ProcessId is attributed",
    ),
    conditional(
        "User",
        SINCE_NETWORK_INSPECTION,
        "derived from the process cache when ProcessId is attributed",
    ),
];
pub(super) const PACKET_LIVE_SSH: &[FieldContract] = &[
    never(
        "Channel",
        SINCE_NETWORK_INSPECTION,
        "live network packets are not an event log channel",
    ),
    always("SourceIp", SINCE_NETWORK_INSPECTION),
    always("SourcePort", SINCE_NETWORK_INSPECTION),
    always("DestinationIp", SINCE_NETWORK_INSPECTION),
    always("DestinationPort", SINCE_NETWORK_INSPECTION),
    conditional(
        "SshClientSoftware",
        SINCE_NETWORK_INSPECTION,
        "the client's version line was seen",
    ),
    conditional(
        "SshClientProtocol",
        SINCE_NETWORK_INSPECTION,
        "the client's version line was seen",
    ),
    conditional(
        "SshServerSoftware",
        SINCE_NETWORK_INSPECTION,
        "the server's version line was seen",
    ),
    conditional(
        "SshServerProtocol",
        SINCE_NETWORK_INSPECTION,
        "the server's version line was seen",
    ),
    conditional("SshKex", SINCE_NETWORK_INSPECTION, SSH_BOTH),
    conditional("SshHostKey", SINCE_NETWORK_INSPECTION, SSH_BOTH),
    conditional("SshCipher", SINCE_NETWORK_INSPECTION, SSH_BOTH),
    conditional("SshPostQuantum", SINCE_NETWORK_INSPECTION, SSH_BOTH),
    conditional(
        "SshMac",
        SINCE_NETWORK_INSPECTION,
        "the negotiated cipher does not authenticate by itself",
    ),
    conditional(
        "SshDhBits",
        SINCE_NETWORK_INSPECTION,
        "a finite-field key exchange was negotiated, and a group exchange also showed its prime",
    ),
    conditional("Hassh", SINCE_NETWORK_INSPECTION, SSH_CLIENT),
    conditional(
        "SshClientKexAlgorithms",
        SINCE_NETWORK_INSPECTION,
        SSH_CLIENT,
    ),
    conditional("HasshServer", SINCE_NETWORK_INSPECTION, SSH_SERVER),
    conditional(
        "SshServerKexAlgorithms",
        SINCE_NETWORK_INSPECTION,
        SSH_SERVER,
    ),
    conditional(
        "SshServerHostKeyAlgorithms",
        SINCE_NETWORK_INSPECTION,
        SSH_SERVER,
    ),
    conditional("SshServerCiphers", SINCE_NETWORK_INSPECTION, SSH_SERVER),
    conditional("SshServerMacs", SINCE_NETWORK_INSPECTION, SSH_SERVER),
    conditional(
        "Initiated",
        SINCE_NETWORK_INSPECTION,
        "packet direction was attributed to this host",
    ),
    conditional(
        "ProcessId",
        SINCE_NETWORK_INSPECTION,
        "best-effort process attribution from outbound packet context or socket inventory",
    ),
    conditional(
        "Image",
        SINCE_NETWORK_INSPECTION,
        "derived from the process cache when ProcessId is attributed",
    ),
    conditional(
        "User",
        SINCE_NETWORK_INSPECTION,
        "derived from the process cache when ProcessId is attributed",
    ),
];
pub(super) const CAPTURE_HTTP: &[FieldContract] = &[
    never(
        "Channel",
        SINCE_CAPTURE_FILE,
        "a capture file is not an event log channel",
    ),
    always("SourceIp", SINCE_CAPTURE_FILE),
    always("SourcePort", SINCE_CAPTURE_FILE),
    always("DestinationIp", SINCE_CAPTURE_FILE),
    always("DestinationPort", SINCE_CAPTURE_FILE),
    always("Protocol", SINCE_CAPTURE_FILE),
    conditional(
        "DestinationHostname",
        SINCE_CAPTURE_FILE,
        "the HTTP request names a host that is not an IP address",
    ),
    never(
        "Initiated",
        SINCE_CAPTURE_FILE,
        "a capture file does not say which end was the captured host",
    ),
    never("ProcessId", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("Image", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("User", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
];
pub(super) const CAPTURE_DNS: &[FieldContract] = &[
    never("Channel", SINCE_CAPTURE_FILE, "a capture file is not an event log channel"),
    always("QueryName", SINCE_CAPTURE_FILE),
    always("RecordType", SINCE_CAPTURE_FILE),
    conditional("QueryResults", SINCE_CAPTURE_FILE, "the message is a response with an A, AAAA, or CNAME answer"),
    conditional("QueryStatus", SINCE_CAPTURE_FILE, "the message is a response"),
    conditional("QueryRegisteredDomain", SINCE_CAPTURE_FILE, "derived read-only from QueryName: the public-suffix registered domain of QueryName; absent for a bare suffix or an unlisted suffix"),
    conditional("QueryLabelCount", SINCE_CAPTURE_FILE, "derived read-only from QueryName: the label count of QueryName"),
    conditional("QueryLongestLabel", SINCE_CAPTURE_FILE, "derived read-only from QueryName: the longest label length of QueryName in bytes"),
    conditional("QueryNameLength", SINCE_CAPTURE_FILE, "derived read-only from QueryName: the length of QueryName in bytes"),
    never("QueryTruncated", SINCE_CAPTURE_FILE, "a message whose question was cut is not read"),
    never("ProcessId", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("Image", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
    never("User", SINCE_CAPTURE_FILE, NO_PROCESS_IN_PACKETS),
];
