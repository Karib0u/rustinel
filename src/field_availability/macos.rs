//! macOS Endpoint Security and BPF field availability contracts.

use super::network::{
    CAPTURE_DNS, CAPTURE_HTTP, PACKET_LIVE_SSH, PACKET_LIVE_TLS, SSH_HANDSHAKE, TLS_HANDSHAKE,
};
use super::{
    always, always_value, conditional, never, EventFieldContract, FieldContract, ANCESTOR_IMAGES,
    GRANDPARENT_COMMAND_LINE, GRANDPARENT_IMAGE, SINCE_1_1_0, SINCE_1_4_1, SINCE_1_6_0,
    SINCE_1_7_0, SINCE_DNS_DERIVED, SINCE_DNS_TRUNCATION, SINCE_MACOS_UDP_FLOW,
};

const MACOS_PROCESS: &[FieldContract] = &[
    GRANDPARENT_IMAGE,
    GRANDPARENT_COMMAND_LINE,
    ANCESTOR_IMAGES,
    always("Image", SINCE_1_1_0),
    always("ProcessId", SINCE_1_1_0),
    always("ProcessStartTime", SINCE_1_1_0),
    always("User", SINCE_1_1_0),
    conditional(
        "CommandLine",
        SINCE_1_1_0,
        "ESF supplies at least one exec argument",
    ),
    conditional("ParentProcessId", SINCE_1_1_0, "the parent PID is non-zero"),
    conditional(
        "ParentImage",
        SINCE_1_1_0,
        "derived from the process cache by an observed stable parent identity",
    ),
    conditional(
        "ParentCommandLine",
        SINCE_1_6_0,
        "the stable parent identity resolves to a cached command line",
    ),
    always("RealUserId", SINCE_1_6_0),
    always("Signed", SINCE_1_6_0),
    always("SignatureStatus", SINCE_1_6_0),
    always("CodeSigningFlags", SINCE_1_6_0),
    always("IsPlatformBinary", SINCE_1_6_0),
    conditional(
        "PreExecImage",
        SINCE_1_6_0,
        "ESF supplies a non-empty acting process executable path",
    ),
    conditional(
        "Script",
        SINCE_1_6_0,
        "message version 2+ supplies a script for direct shebang execution",
    ),
    conditional(
        "SigningId",
        SINCE_1_6_0,
        "ESF supplies a non-empty signing identifier",
    ),
    conditional(
        "TeamId",
        SINCE_1_6_0,
        "ESF supplies a non-empty signing team identifier",
    ),
    conditional(
        "CdHash",
        SINCE_1_6_0,
        "the executable has the CS_SIGNED flag",
    ),
    conditional(
        "CurrentDirectory",
        SINCE_1_1_0,
        "ESF supplies an exec working directory",
    ),
    never(
        "CgroupId",
        SINCE_1_1_0,
        "macOS process events do not have a Linux kernel cgroup identifier",
    ),
    never(
        "ImageSource",
        SINCE_1_6_0,
        "ESF supplies the executable path directly",
    ),
    never(
        "ImageTruncated",
        SINCE_1_6_0,
        "ESF does not use the Linux raw-image buffer",
    ),
    never(
        "IntegrityLevel",
        SINCE_1_4_1,
        "Windows integrity levels do not exist on macOS",
    ),
    never(
        "LogonId",
        Some("1.11.0"),
        "Endpoint Security exec events do not carry a logon session",
    ),
    never(
        "TargetImage",
        SINCE_1_1_0,
        "a process-creation event has no target process",
    ),
    never(
        "OriginalFileName",
        SINCE_1_1_0,
        "PE version resources are Windows-only",
    ),
    never(
        "Product",
        SINCE_1_1_0,
        "PE version resources are Windows-only",
    ),
    never(
        "Description",
        SINCE_1_1_0,
        "PE version resources are Windows-only",
    ),
    never(
        "Company",
        SINCE_1_4_1,
        "PE version resources are Windows-only",
    ),
    never(
        "FileVersion",
        SINCE_1_4_1,
        "PE version resources are Windows-only",
    ),
];

const MACOS_FILE: &[FieldContract] = &[
    always("TargetFilename", SINCE_1_1_0),
    always("ProcessId", SINCE_1_1_0),
    always("User", SINCE_1_1_0),
    conditional("SourceFilename", SINCE_1_1_0, "the ESF action is a rename"),
    conditional(
        "Image",
        SINCE_1_1_0,
        "ESF supplies the acting process executable path",
    ),
    never(
        "CreationUtcTime",
        SINCE_1_1_0,
        "ESF file notifications do not carry file timestamps",
    ),
    never(
        "PreviousCreationUtcTime",
        SINCE_1_1_0,
        "ESF file notifications do not carry file timestamps",
    ),
    never(
        "PathTruncated",
        SINCE_1_1_0,
        "ESF paths are not copied through a fixed Rustinel buffer",
    ),
];

const MACOS_NETWORK: &[FieldContract] = &[
    always("DestinationIp", SINCE_1_1_0),
    always("SourceIp", SINCE_1_1_0),
    always("DestinationPort", SINCE_1_1_0),
    always("SourcePort", SINCE_1_1_0),
    always("Protocol", SINCE_1_1_0),
    conditional(
        "ProcessId",
        SINCE_1_1_0,
        "bounded socket-inventory attribution finds the owner",
    ),
    conditional(
        "Image",
        SINCE_1_1_0,
        "bounded socket-inventory attribution finds the owner",
    ),
    conditional(
        "DestinationHostname",
        SINCE_1_1_0,
        "a preceding observed DNS answer resolves the destination",
    ),
    never(
        "User",
        SINCE_1_1_0,
        "BPF packets do not carry process user identity",
    ),
    never(
        "Initiated",
        SINCE_1_4_1,
        "a wire capture cannot determine whether the local host initiated the flow",
    ),
];

macro_rules! macos_udp_flow_fields {
    ($action:literal) => {
        &[
            always_value("Action", SINCE_MACOS_UDP_FLOW, $action),
            always("DestinationIp", SINCE_MACOS_UDP_FLOW),
            always("SourceIp", SINCE_MACOS_UDP_FLOW),
            always("DestinationPort", SINCE_MACOS_UDP_FLOW),
            always("SourcePort", SINCE_MACOS_UDP_FLOW),
            always_value("Protocol", SINCE_MACOS_UDP_FLOW, "udp"),
            conditional(
                "ProcessId",
                SINCE_MACOS_UDP_FLOW,
                "bounded socket-inventory attribution finds the owner",
            ),
            conditional(
                "Image",
                SINCE_MACOS_UDP_FLOW,
                "bounded socket-inventory attribution finds the owner",
            ),
            conditional(
                "DestinationHostname",
                SINCE_MACOS_UDP_FLOW,
                "a preceding observed DNS answer resolves the destination",
            ),
            never(
                "User",
                SINCE_MACOS_UDP_FLOW,
                "BPF packets do not carry process user identity",
            ),
            never(
                "Initiated",
                SINCE_MACOS_UDP_FLOW,
                "UDP datagrams do not establish a TCP-style connection; use Action to distinguish send and receive",
            ),
        ]
    };
}

const MACOS_UDP_SEND: &[FieldContract] = macos_udp_flow_fields!("network-udp-send");
const MACOS_UDP_RECEIVE: &[FieldContract] = macos_udp_flow_fields!("network-udp-receive");

const MACOS_DNS: &[FieldContract] = &[
    never(
        "QueryTruncated",
        SINCE_DNS_TRUNCATION,
        "the BPF DNS path parses one packet and drops a question it cannot finish",
    ),
    always("QueryName", SINCE_1_1_0),
    conditional(
        "RecordType",
        SINCE_1_1_0,
        "the DNS qtype has a known Sysmon-compatible name",
    ),
    conditional(
        "QueryRegisteredDomain",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the public-suffix registered domain of QueryName; absent for a bare suffix or an unlisted suffix",
    ),
    conditional(
        "QueryLabelCount",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the label count of QueryName",
    ),
    conditional(
        "QueryLongestLabel",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the longest label length of QueryName in bytes",
    ),
    conditional(
        "QueryNameLength",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the length of QueryName in bytes",
    ),
    never(
        "QueryResults",
        SINCE_1_1_0,
        "the BPF DNS path emits queries, not responses",
    ),
    never(
        "QueryStatus",
        SINCE_1_1_0,
        "the BPF DNS path emits queries, not responses",
    ),
    conditional(
        "ProcessId",
        SINCE_1_7_0,
        "bounded socket-inventory attribution finds the owner",
    ),
    conditional(
        "Image",
        SINCE_1_7_0,
        "bounded socket-inventory attribution finds the owner and executable path",
    ),
];

pub(super) const CONTRACTS: &[EventFieldContract] = &[
    contract!(
        MacOS,
        "process_creation",
        Some(1),
        Start,
        "esf",
        "Endpoint Security exec",
        MACOS_PROCESS
    ),
    contract!(
        MacOS,
        "network_connection",
        Some(3),
        Connect,
        "bpf",
        "/dev/bpf",
        MACOS_NETWORK
    ),
    contract!(
        MacOS,
        "network_connection",
        Some(3),
        UdpSend,
        "bpf",
        "/dev/bpf",
        MACOS_UDP_SEND
    ),
    contract!(
        MacOS,
        "network_connection",
        Some(3),
        UdpReceive,
        "bpf",
        "/dev/bpf",
        MACOS_UDP_RECEIVE
    ),
    contract!(
        MacOS,
        "file_event",
        None,
        Create,
        "esf",
        "Endpoint Security file notifications",
        MACOS_FILE
    ),
    contract!(
        MacOS,
        "file_event",
        None,
        Modify,
        "esf",
        "Endpoint Security file notifications",
        MACOS_FILE
    ),
    contract!(
        MacOS,
        "file_event",
        None,
        Delete,
        "esf",
        "Endpoint Security file notifications",
        MACOS_FILE
    ),
    contract!(
        MacOS,
        "file_event",
        None,
        Rename,
        "esf",
        "Endpoint Security file notifications",
        MACOS_FILE
    ),
    contract!(
        MacOS,
        "dns_query",
        Some(22),
        Query,
        "bpf",
        "/dev/bpf",
        MACOS_DNS
    ),
    contract!(
        MacOS,
        "tls_handshake",
        None,
        Access,
        "bpf",
        "/dev/bpf",
        PACKET_LIVE_TLS
    ),
    contract!(
        MacOS,
        "ssh_handshake",
        None,
        Access,
        "bpf",
        "/dev/bpf",
        PACKET_LIVE_SSH
    ),
    capture_contract!(MacOS, "tls_handshake", None, Access, TLS_HANDSHAKE),
    capture_contract!(MacOS, "ssh_handshake", None, Access, SSH_HANDSHAKE),
    capture_contract!(MacOS, "network_connection", Some(3), Connect, CAPTURE_HTTP),
    capture_contract!(MacOS, "dns_query", Some(22), Query, CAPTURE_DNS),
];
