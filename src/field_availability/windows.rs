//! Windows ETW and Event Log field availability contracts.

use crate::models::FieldViewName;
use crate::vocab::Platform;

use super::network::{
    CAPTURE_DNS, CAPTURE_HTTP, PACKET_LIVE_SSH, PACKET_LIVE_TLS, SSH_HANDSHAKE, TLS_HANDSHAKE,
};
use super::{
    always, always_value, conditional, never, EventFieldContract, FieldContract, ANCESTOR_IMAGES,
    GRANDPARENT_COMMAND_LINE, GRANDPARENT_IMAGE, POWERSHELL_CORE_ETW_PROVIDER, SINCE_1_4_0,
    SINCE_1_4_1, SINCE_APPLICATION, SINCE_ARTIFACT_HASHES, SINCE_AUTHENTICODE, SINCE_BASELINE,
    SINCE_DEFENDER, SINCE_DNS_DERIVED, SINCE_DNS_TRUNCATION, SINCE_POWERSHELL_CLASSIC_START,
    SINCE_POWERSHELL_CORE, SINCE_PROCESS_ACCESS, SINCE_PROCESS_USER, SINCE_REMOTE_THREAD,
    SINCE_SECURITY_DOMAIN_CONTROLLER, SINCE_SECURITY_FAMILIES, SINCE_SECURITY_LONG_TAIL,
    SINCE_WINDOWS_CHANNEL, SINCE_WINDOWS_UDP_FLOW, SINCE_WMI_OPERATIONAL,
};

const WINDOWS_PROCESS_ACCESS: &[FieldContract] = &[
    never("Channel", SINCE_PROCESS_ACCESS, "the real-time audit trace is routed by provider and event ID"),
    always("DesiredAccess", SINCE_PROCESS_ACCESS),
    always("ReturnCode", SINCE_PROCESS_ACCESS),
    always("AccessOutcome", SINCE_PROCESS_ACCESS),
    conditional("SourceProcessId", SINCE_PROCESS_ACCESS, "the ETW header contains a valid caller PID"),
    conditional("TargetProcessId", SINCE_PROCESS_ACCESS, "the target PID carried by the payload is not the invalid target sentinel"),
    conditional("SourceImage", SINCE_PROCESS_ACCESS, "the source lifetime resolves to an image in process state"),
    conditional("TargetImage", SINCE_PROCESS_ACCESS, "the target lifetime resolves to an image in process state"),
    conditional("SourceUser", SINCE_PROCESS_ACCESS, "process state has a user for the source lifetime"),
    conditional("TargetUser", SINCE_PROCESS_ACCESS, "process state has a user for the target lifetime"),
    never("GrantedAccess", SINCE_PROCESS_ACCESS, "Audit-API event 5 records the requested DesiredAccess and ReturnCode. Actual granted rights are unknown even when the call succeeds."),
    never("CallTrace", SINCE_PROCESS_ACCESS, "Audit-API event 5 does not collect a call stack"),
];

const WINDOWS_PROCESS: &[FieldContract] = &[
    GRANDPARENT_IMAGE,
    GRANDPARENT_COMMAND_LINE,
    ANCESTOR_IMAGES,
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-Kernel-Process/Analytic",
    ),
    always("ProcessId", SINCE_BASELINE),
    conditional(
        "Image",
        SINCE_BASELINE,
        "the provider may omit the image path",
    ),
    conditional(
        "CommandLine",
        SINCE_BASELINE,
        "queried from the live process and lost if it exits first",
    ),
    conditional(
        "ProcessStartTime",
        SINCE_BASELINE,
        "the event template may omit the native creation time",
    ),
    conditional(
        "ParentProcessId",
        SINCE_BASELINE,
        "the event template may omit parent identity",
    ),
    conditional(
        "ParentImage",
        SINCE_BASELINE,
        "present in the event or derived from the process cache",
    ),
    conditional(
        "ParentCommandLine",
        SINCE_BASELINE,
        "derived from the process cache when the parent is still known",
    ),
    conditional(
        "ParentUser",
        SINCE_PROCESS_USER,
        "derived from the process cache when the stable parent identity is known",
    ),
    conditional(
        "IntegrityLevel",
        SINCE_1_4_1,
        "available only on process-start templates with a MandatoryLabel SID",
    ),
    conditional(
        "LogonId",
        Some("1.11.0"),
        "derived from the live process token when the process still exists and its start time matches; counted in windows_process_correlation",
    ),
    conditional(
        "OriginalFileName",
        SINCE_BASELINE,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Product",
        SINCE_BASELINE,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Description",
        SINCE_BASELINE,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Company",
        SINCE_1_4_1,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "FileVersion",
        SINCE_1_4_1,
        "PE version-resource enrichment succeeds",
    ),
    never(
        "CgroupId",
        SINCE_BASELINE,
        "Windows process events do not have a Linux kernel cgroup identifier",
    ),
    conditional(
        "User",
        SINCE_PROCESS_USER,
        "the classic process record is correlated; the measured SID is retained or resolves to an account name",
    ),
    conditional(
        "CurrentDirectory",
        Some("1.11.0"),
        "Microsoft-Windows-Kernel-Process does not expose the working directory, so it is read from the live process parameters when the process is still alive, its start time matches, and its memory is readable",
    ),
    never(
        "TargetImage",
        SINCE_BASELINE,
        "a process-creation event has no target process",
    ),
    conditional(
        "Hashes",
        SINCE_ARTIFACT_HASHES,
        "computed from the image file after admission when a loaded rule selects on it, and seen only by those rules",
    ),
    conditional(
        "Imphash",
        SINCE_ARTIFACT_HASHES,
        "computed from the image file's import table after admission when a loaded rule selects on it, and seen only by those rules",
    ),
];

const WINDOWS_IMAGE_LOAD: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-Kernel-Process/Analytic",
    ),
    conditional(
        "ImageLoaded",
        SINCE_BASELINE,
        "the provider may omit the loaded image path",
    ),
    conditional(
        "ProcessId",
        SINCE_BASELINE,
        "the provider may omit process identity",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "the provider may omit the loading process image",
    ),
    conditional(
        "OriginalFileName",
        SINCE_BASELINE,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Product",
        SINCE_BASELINE,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Description",
        SINCE_BASELINE,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Company",
        SINCE_1_4_1,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "FileVersion",
        SINCE_1_4_1,
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Signed",
        SINCE_AUTHENTICODE,
        "verified from the loaded file after admission when a loaded rule selects on it, and seen only by those rules; absent when verification did not complete",
    ),
    conditional(
        "Signature",
        SINCE_AUTHENTICODE,
        "the signer's display name, set with Signed when the file carries a signature that verification could read",
    ),
    conditional(
        "SignatureStatus",
        SINCE_AUTHENTICODE,
        "set with Signed: Valid, Expired, Revoked, Invalid, or Unavailable for an unsigned file",
    ),
    never(
        "User",
        SINCE_BASELINE,
        "Kernel-Process image-load events contain no user identity",
    ),
    conditional(
        "Hashes",
        SINCE_ARTIFACT_HASHES,
        "computed from the loaded file after admission when a loaded rule selects on it, and seen only by those rules",
    ),
    conditional(
        "Imphash",
        SINCE_ARTIFACT_HASHES,
        "computed from the loaded file's import table after admission when a loaded rule selects on it, and seen only by those rules",
    ),
];

/// A kernel image load: the same Kernel-Process event 5, split off by the
/// System or idle actor it names (#548). Sysmon's driver_load carries the
/// image, its hashes and its signature; the provider supplies only the path.
const WINDOWS_DRIVER_LOAD: &[FieldContract] = &[
    always_value(
        "Channel",
        Some("1.11.0"),
        "Microsoft-Windows-Kernel-Process/Analytic",
    ),
    conditional(
        "ImageLoaded",
        Some("1.11.0"),
        "the provider may omit the loaded image path",
    ),
    conditional(
        "ProcessId",
        Some("1.11.0"),
        "the provider may omit process identity",
    ),
    conditional(
        "Image",
        Some("1.11.0"),
        "the provider may omit the loading process image",
    ),
    conditional(
        "OriginalFileName",
        Some("1.11.0"),
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Product",
        Some("1.11.0"),
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Description",
        Some("1.11.0"),
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Company",
        Some("1.11.0"),
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "FileVersion",
        Some("1.11.0"),
        "PE version-resource enrichment succeeds",
    ),
    conditional(
        "Signed",
        SINCE_AUTHENTICODE,
        "verified from the loaded file after admission when a loaded rule selects on it, and seen only by those rules; absent when verification did not complete",
    ),
    conditional(
        "Signature",
        SINCE_AUTHENTICODE,
        "the signer's display name, set with Signed when the file carries a signature that verification could read",
    ),
    conditional(
        "SignatureStatus",
        SINCE_AUTHENTICODE,
        "set with Signed: Valid, Expired, Revoked, Invalid, or Unavailable for an unsigned file",
    ),
    never(
        "User",
        Some("1.11.0"),
        "Kernel-Process image-load events contain no user identity",
    ),
    conditional(
        "Hashes",
        Some("1.11.0"),
        "computed from the loaded driver after admission when a loaded rule selects on it, and seen only by those rules",
    ),
    conditional(
        "Imphash",
        Some("1.11.0"),
        "computed from the loaded driver's import table after admission when a loaded rule selects on it, and seen only by those rules",
    ),
];

const WINDOWS_NETWORK: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-Kernel-Network/Analytic",
    ),
    conditional(
        "DestinationIp",
        SINCE_BASELINE,
        "the provider event template must carry the remote address",
    ),
    conditional(
        "SourceIp",
        SINCE_BASELINE,
        "the provider event template must carry the local address",
    ),
    conditional(
        "DestinationPort",
        SINCE_BASELINE,
        "the provider event template must carry the remote port",
    ),
    conditional(
        "SourcePort",
        SINCE_BASELINE,
        "the provider event template must carry the local port",
    ),
    always("ProcessId", SINCE_BASELINE),
    always("Protocol", SINCE_BASELINE),
    always("Initiated", SINCE_1_4_1),
    conditional(
        "Image",
        SINCE_BASELINE,
        "present in the event or derived from the process cache",
    ),
    conditional(
        "User",
        SINCE_BASELINE,
        "the provider event template carries user identity",
    ),
    conditional(
        "DestinationHostname",
        SINCE_BASELINE,
        "derived from a preceding observed DNS answer",
    ),
];

macro_rules! windows_udp_flow_fields {
    ($action:literal) => {
        &[
            always_value(
                "Channel",
                SINCE_WINDOWS_UDP_FLOW,
                "Microsoft-Windows-Kernel-Network/Analytic",
            ),
            always_value("Action", SINCE_WINDOWS_UDP_FLOW, $action),
            conditional(
                "DestinationIp",
                SINCE_WINDOWS_UDP_FLOW,
                "the provider event template must carry the destination address",
            ),
            conditional(
                "SourceIp",
                SINCE_WINDOWS_UDP_FLOW,
                "the provider event template must carry the source address",
            ),
            conditional(
                "DestinationPort",
                SINCE_WINDOWS_UDP_FLOW,
                "the provider event template must carry the destination port",
            ),
            conditional(
                "SourcePort",
                SINCE_WINDOWS_UDP_FLOW,
                "the provider event template must carry the source port",
            ),
            conditional(
                "ProcessId",
                SINCE_WINDOWS_UDP_FLOW,
                "present when the Kernel-Network payload carries a valid non-zero owning PID; ETW header PIDs are not used as fallback",
            ),
            always_value("Protocol", SINCE_WINDOWS_UDP_FLOW, "udp"),
            never(
                "Initiated",
                SINCE_WINDOWS_UDP_FLOW,
                "UDP datagrams do not establish a TCP-style connection; use Action to distinguish send and receive",
            ),
            conditional(
                "Image",
                SINCE_WINDOWS_UDP_FLOW,
                "derived from the process cache when the provider supplies a valid owning PID",
            ),
            conditional(
                "User",
                SINCE_WINDOWS_UDP_FLOW,
                "derived from the process cache when the provider supplies a valid owning PID",
            ),
            conditional(
                "DestinationHostname",
                SINCE_WINDOWS_UDP_FLOW,
                "derived from a preceding observed DNS answer",
            ),
        ]
    };
}

const WINDOWS_UDP_SEND: &[FieldContract] = windows_udp_flow_fields!("network-udp-send");
const WINDOWS_UDP_RECEIVE: &[FieldContract] = windows_udp_flow_fields!("network-udp-receive");

const WINDOWS_FILE: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-Kernel-File/Analytic",
    ),
    always("TargetFilename", SINCE_BASELINE),
    conditional(
        "ProcessId",
        SINCE_BASELINE,
        "the provider event template carries process identity",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "present in the event or derived from the process cache",
    ),
    conditional(
        "User",
        SINCE_BASELINE,
        "the provider event template carries user identity",
    ),
    never(
        "SourceFilename",
        SINCE_BASELINE,
        "Kernel-File does not provide the old name on emitted rename events",
    ),
    never(
        "CreationUtcTime",
        SINCE_BASELINE,
        "Kernel-File reports the information class, not the new timestamp",
    ),
    never(
        "PreviousCreationUtcTime",
        SINCE_BASELINE,
        "Kernel-File reports the information class, not the old timestamp",
    ),
    never(
        "PathTruncated",
        SINCE_BASELINE,
        "ETW delivers a complete path or no attributable event",
    ),
];

const WINDOWS_REGISTRY: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-Kernel-Registry/Analytic",
    ),
    always("TargetObject", SINCE_BASELINE),
    conditional(
        "Details",
        SINCE_1_4_0,
        "captured registry value data is available and renderable",
    ),
    conditional(
        "ProcessId",
        SINCE_BASELINE,
        "the provider event template carries process identity",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "present in the event or derived from the process cache",
    ),
    conditional(
        "EventType",
        SINCE_BASELINE,
        "the provider event template carries the event type",
    ),
    conditional(
        "User",
        SINCE_BASELINE,
        "the provider event template carries user identity",
    ),
    conditional(
        "NewName",
        SINCE_BASELINE,
        "the operation is a rename and the provider carries the new name",
    ),
];

const WINDOWS_DNS: &[FieldContract] = &[
    never(
        "QueryTruncated",
        SINCE_DNS_TRUNCATION,
        "ETW delivers whole DNS Client events",
    ),
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-DNS-Client/Operational",
    ),
    conditional(
        "QueryName",
        SINCE_BASELINE,
        "the DNS Client event template carries a query name",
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
    conditional(
        "QueryResults",
        SINCE_BASELINE,
        "the event is a response carrying decoded answers",
    ),
    conditional(
        "QueryStatus",
        SINCE_BASELINE,
        "the DNS Client event template carries a status",
    ),
    conditional(
        "ProcessId",
        SINCE_BASELINE,
        "the DNS Client event template carries process identity",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "present in the event or derived from the process cache",
    ),
    never(
        "RecordType",
        SINCE_BASELINE,
        "the subscribed DNS Client events do not expose the query record type",
    ),
];

const WINDOWS_POWERSHELL_SCRIPT: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-PowerShell/Operational",
    ),
    conditional(
        "ScriptBlockText",
        SINCE_BASELINE,
        "event 4104 contains a script block",
    ),
    conditional(
        "ScriptBlockId",
        SINCE_BASELINE,
        "event 4104 contains a script-block identifier",
    ),
    conditional(
        "MessageNumber",
        Some("1.9.1"),
        "event 4104 carries the fragment number of a split script block",
    ),
    conditional(
        "MessageTotal",
        Some("1.9.1"),
        "event 4104 carries the fragment count of a split script block",
    ),
    conditional(
        "Path",
        SINCE_BASELINE,
        "the script block is associated with a file",
    ),
    conditional(
        "ProcessId",
        SINCE_BASELINE,
        "the provider event template carries process identity",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "present in the event or derived from the process cache",
    ),
    conditional(
        "User",
        SINCE_BASELINE,
        "the provider event template carries user identity",
    ),
];

const WINDOWS_POWERSHELL_CORE_SCRIPT: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_POWERSHELL_CORE,
        "PowerShellCore/Operational",
    ),
    conditional(
        "ScriptBlockText",
        SINCE_POWERSHELL_CORE,
        "event 4104 contains script block text",
    ),
    conditional(
        "ScriptBlockId",
        SINCE_POWERSHELL_CORE,
        "event 4104 contains a script-block identifier",
    ),
    conditional(
        "MessageNumber",
        SINCE_POWERSHELL_CORE,
        "event 4104 carries the fragment number",
    ),
    conditional(
        "MessageTotal",
        SINCE_POWERSHELL_CORE,
        "event 4104 carries the fragment count",
    ),
    conditional(
        "Path",
        SINCE_POWERSHELL_CORE,
        "the script block is associated with a file",
    ),
    conditional(
        "ProcessId",
        SINCE_POWERSHELL_CORE,
        "the ETW header contains a process ID",
    ),
    conditional(
        "Image",
        SINCE_POWERSHELL_CORE,
        "derived from the process cache when the process identity is known",
    ),
    never(
        "User",
        SINCE_POWERSHELL_CORE,
        "the PowerShellCore 4104 payload does not carry a user",
    ),
];

const WINDOWS_POWERSHELL_MODULE: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-PowerShell/Operational",
    ),
    conditional(
        "ContextInfo",
        SINCE_1_4_1,
        "Module Logging is enabled and event 4103 carries context",
    ),
    conditional(
        "Payload",
        SINCE_1_4_1,
        "Module Logging is enabled and event 4103 carries a payload",
    ),
    conditional(
        "ProcessId",
        SINCE_1_4_1,
        "the provider event template carries process identity",
    ),
    conditional(
        "Image",
        SINCE_1_4_1,
        "present in the event or derived from the process cache",
    ),
    conditional(
        "User",
        SINCE_1_4_1,
        "the provider event template carries user identity",
    ),
];

const WINDOWS_POWERSHELL_CORE_MODULE: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_POWERSHELL_CORE,
        "PowerShellCore/Operational",
    ),
    conditional(
        "ContextInfo",
        SINCE_POWERSHELL_CORE,
        "Module Logging is enabled and event 4103 carries context",
    ),
    conditional(
        "Payload",
        SINCE_POWERSHELL_CORE,
        "Module Logging is enabled and event 4103 carries a payload",
    ),
    conditional(
        "ProcessId",
        SINCE_POWERSHELL_CORE,
        "the ETW header contains a process ID",
    ),
    conditional(
        "Image",
        SINCE_POWERSHELL_CORE,
        "derived from the process cache when the process identity is known",
    ),
    never(
        "User",
        SINCE_POWERSHELL_CORE,
        "the PowerShellCore 4103 payload has no standalone user field",
    ),
];

const WINDOWS_POWERSHELL_CLASSIC_START: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_POWERSHELL_CLASSIC_START,
        "Windows PowerShell",
    ),
    always("Data", SINCE_POWERSHELL_CLASSIC_START),
];

const DEFENDER_CHANNEL: &str = "Microsoft-Windows-Windows Defender/Operational";
const DEFENDER_FIELD_REASON: &str = "the Defender event template supplies this value";

macro_rules! defender_fields {
    ($($field:literal),*; aliases: $($alias:literal),*; unreleased: $($new:literal),* $(,)?) => {
        &[
            always_value("Channel", SINCE_DEFENDER, DEFENDER_CHANNEL),
            always("Provider_Name", SINCE_DEFENDER),
            $(conditional($field, SINCE_DEFENDER, DEFENDER_FIELD_REASON),)*
            $(conditional($alias, SINCE_DEFENDER, DEFENDER_FIELD_REASON),)*
            $(conditional($new, Some("1.11.0"), DEFENDER_FIELD_REASON),)*
        ]
    };
    ($($field:literal),*; aliases: $($alias:literal),* $(,)?) => {
        &[
            always_value("Channel", SINCE_DEFENDER, DEFENDER_CHANNEL),
            always("Provider_Name", SINCE_DEFENDER),
            $(conditional($field, SINCE_DEFENDER, DEFENDER_FIELD_REASON),)*
            $(conditional($alias, SINCE_DEFENDER, DEFENDER_FIELD_REASON),)*
        ]
    };
    ($($field:literal),* $(,)?) => {
        defender_fields!($($field),*; aliases:)
    };
}

const WINDOWS_DEFENDER_5001: &[FieldContract] = defender_fields!("Product Name", "Product Version");
const WINDOWS_DEFENDER_5007: &[FieldContract] = defender_fields!("Product Name", "Product Version", "Old Value", "New Value"; aliases: "OldValue", "NewValue");
const WINDOWS_DEFENDER_5013: &[FieldContract] =
    defender_fields!("Product Name", "Product Version", "Changed Type", "Value");
const WINDOWS_DEFENDER_1006: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Detection ID",
    "Detection Source Index",
    "Detection Source",
    "Process Name",
    "Domain",
    "User",
    "SID",
    "Threat Name",
    "Threat ID",
    "Severity ID",
    "Category ID",
    "FWLink",
    "Path Found",
    "Detection Origin Index",
    "Detection Origin",
    "Execution Status Index",
    "Execution Status",
    "Detection Type Index",
    "Detection Type",
    "Severity Name",
    "Category Name",
    "Security intelligence Version",
    "Engine Version"; aliases: "ProcessName", "ThreatName"
);
const WINDOWS_DEFENDER_1015: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Detection ID",
    "Detection Source Index",
    "Detection Source",
    "Process Name",
    "Domain",
    "User",
    "SID",
    "Threat Name",
    "Threat ID",
    "Severity ID",
    "Category ID",
    "FWLink",
    "Path Found",
    "Detection Origin Index",
    "Detection Origin",
    "Execution Status Index",
    "Execution Status",
    "Detection Type Index",
    "Detection Type",
    "Severity Name",
    "Category Name",
    "Security intelligence Version",
    "Engine Version",
    "Process ID",
    "Security intelligence ID",
    "FidelityValue",
    "FidelityLabel",
    "Image File Hash",
    "TargetFileName",
    "TargetFileHash"; aliases: "ProcessName", "ThreatName"
);
const WINDOWS_DEFENDER_1009: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Domain",
    "User",
    "SID",
    "Threat Name",
    "Threat ID",
    "Severity ID",
    "Category ID",
    "FWLink",
    "Path",
    "Severity Name",
    "Category Name",
    "Security intelligence Version",
    "Engine Version"; aliases: "ThreatName"
);
const WINDOWS_DEFENDER_1013: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Timestamp",
    "Domain",
    "User",
    "SID"
);
const WINDOWS_DEFENDER_1116: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Detection ID",
    "Detection Time",
    "Threat ID",
    "Threat Name",
    "Severity ID",
    "Severity Name",
    "Category ID",
    "Category Name",
    "FWLink",
    "Status Code",
    "Status Description",
    "State",
    "Source ID",
    "Source Name",
    "Process Name",
    "Detection User",
    "Path",
    "Origin ID",
    "Origin Name",
    "Execution ID",
    "Execution Name",
    "Type ID",
    "Type Name",
    "Pre Execution Status",
    "Action ID",
    "Action Name",
    "Error Code",
    "Error Description",
    "Post Clean Status",
    "Additional Actions ID",
    "Additional Actions String",
    "Remediation User",
    "Security intelligence Version",
    "Engine Version"; aliases: "ProcessName", "SourceName", "ThreatName"; unreleased: "Signature", "Filename"
);
const WINDOWS_DEFENDER_1121: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "ID",
    "Detection Time",
    "User",
    "Path",
    "Process Name",
    "Security intelligence Version",
    "Engine Version",
    "RuleType",
    "Target Commandline",
    "Parent Commandline",
    "Involved File",
    "Inhertiance Flags"; aliases: "ProcessName"
);
const WINDOWS_DEFENDER_3002: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Feature Name",
    "Reason",
    "Error Code",
    "Error Description",
    "Feature ID"; aliases: "Feature_Name"
);
const WINDOWS_DEFENDER_3007: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Feature Name",
    "Reason",
    "Feature ID"; aliases: "Feature_Name"
);
const WINDOWS_DEFENDER_5101: &[FieldContract] = defender_fields!(
    "Product Name",
    "Product Version",
    "Error Code",
    "Error Description"
);

const WINDOWS_WMI: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-WMI-Activity/Trace",
    ),
    conditional(
        "Operation",
        SINCE_BASELINE,
        "the native WMI event family carries an operation",
    ),
    conditional(
        "User",
        SINCE_BASELINE,
        "the native WMI event family carries user identity",
    ),
    conditional(
        "Query",
        SINCE_BASELINE,
        "the native WMI event family carries a query or command line",
    ),
    conditional(
        "ProcessId",
        SINCE_BASELINE,
        "the native WMI event family carries client process identity",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "present in the event or derived from the process cache",
    ),
    conditional(
        "EventNamespace",
        SINCE_BASELINE,
        "the native WMI event family carries a namespace",
    ),
    conditional(
        "EventType",
        SINCE_BASELINE,
        "the native WMI event family carries an event type",
    ),
    conditional(
        "DestinationHostname",
        SINCE_BASELINE,
        "the native WMI event family carries a client machine",
    ),
];

const WINDOWS_WMI_5857: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WMI_OPERATIONAL,
        "Microsoft-Windows-WMI-Activity/Operational",
    ),
    conditional(
        "ProviderName",
        SINCE_WMI_OPERATIONAL,
        "the provider start record names its provider",
    ),
    conditional(
        "Provider_Name",
        SINCE_WMI_OPERATIONAL,
        "alias of the reported provider name",
    ),
    conditional(
        "ProviderPath",
        SINCE_WMI_OPERATIONAL,
        "the provider start record names its module",
    ),
    conditional(
        "HostProcess",
        SINCE_WMI_OPERATIONAL,
        "the provider start record names its host",
    ),
    conditional(
        "ProcessId",
        SINCE_WMI_OPERATIONAL,
        "the provider start record carries a process ID",
    ),
    conditional(
        "ResultCode",
        SINCE_WMI_OPERATIONAL,
        "the provider start record carries a result code",
    ),
    conditional(
        "Code",
        SINCE_WMI_OPERATIONAL,
        "alias of the provider start result code",
    ),
];
const WINDOWS_WMI_5858: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WMI_OPERATIONAL,
        "Microsoft-Windows-WMI-Activity/Operational",
    ),
    conditional(
        "Operation",
        SINCE_WMI_OPERATIONAL,
        "the failed operation is reported",
    ),
    conditional("User", SINCE_WMI_OPERATIONAL, "the client user is reported"),
    conditional(
        "ProcessId",
        SINCE_WMI_OPERATIONAL,
        "the client process is reported",
    ),
    conditional(
        "DestinationHostname",
        SINCE_WMI_OPERATIONAL,
        "the client machine is reported",
    ),
    conditional(
        "Component",
        SINCE_WMI_OPERATIONAL,
        "the failing component is reported",
    ),
    conditional(
        "ResultCode",
        SINCE_WMI_OPERATIONAL,
        "the failed operation has a result code",
    ),
    conditional(
        "PossibleCause",
        SINCE_WMI_OPERATIONAL,
        "the provider reports a possible cause",
    ),
];
const WINDOWS_WMI_5859_5860: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WMI_OPERATIONAL,
        "Microsoft-Windows-WMI-Activity/Operational",
    ),
    conditional(
        "EventNamespace",
        SINCE_WMI_OPERATIONAL,
        "the subscription namespace is reported",
    ),
    conditional(
        "Query",
        SINCE_WMI_OPERATIONAL,
        "the subscription query is reported",
    ),
    conditional(
        "User",
        SINCE_WMI_OPERATIONAL,
        "the subscriber user is reported",
    ),
    conditional(
        "ProcessId",
        SINCE_WMI_OPERATIONAL,
        "the subscriber process is reported",
    ),
    conditional(
        "ProviderName",
        SINCE_WMI_OPERATIONAL,
        "event 5859 names its provider",
    ),
    conditional(
        "DestinationHostname",
        SINCE_WMI_OPERATIONAL,
        "event 5860 names its machine",
    ),
    conditional(
        "PossibleCause",
        SINCE_WMI_OPERATIONAL,
        "the provider reports a possible cause",
    ),
];
const WINDOWS_WMI_5861: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WMI_OPERATIONAL,
        "Microsoft-Windows-WMI-Activity/Operational",
    ),
    conditional(
        "EventNamespace",
        SINCE_WMI_OPERATIONAL,
        "the binding namespace is reported",
    ),
    conditional(
        "FilterName",
        SINCE_WMI_OPERATIONAL,
        "the event filter name is reported",
    ),
    conditional(
        "ConsumerClass",
        SINCE_WMI_OPERATIONAL,
        "the consumer identity is reported",
    ),
    conditional(
        "ConsumerName",
        SINCE_WMI_OPERATIONAL,
        "the consumer identity is reported",
    ),
    conditional(
        "ConsumerText",
        SINCE_WMI_OPERATIONAL,
        "the provider includes the consumer definition",
    ),
    conditional(
        "Destination",
        SINCE_WMI_OPERATIONAL,
        "the consumer definition carries the command or script",
    ),
    conditional(
        "PossibleCause",
        SINCE_WMI_OPERATIONAL,
        "the binding details are reported",
    ),
];

const WINDOWS_TASK: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_WINDOWS_CHANNEL,
        "Microsoft-Windows-TaskScheduler/Operational",
    ),
    conditional(
        "TaskName",
        SINCE_BASELINE,
        "TaskScheduler event 106 carries a task name",
    ),
    conditional(
        "UserName",
        SINCE_BASELINE,
        "TaskScheduler event 106 carries user context",
    ),
    never(
        "TaskContent",
        SINCE_BASELINE,
        "TaskScheduler event 106 does not carry the task XML definition",
    ),
    never(
        "User",
        SINCE_BASELINE,
        "TaskScheduler event 106 has UserContext, not a Sysmon User field",
    ),
    never(
        "ProcessId",
        SINCE_BASELINE,
        "TaskScheduler event 106 does not carry process identity",
    ),
    never(
        "Image",
        SINCE_BASELINE,
        "TaskScheduler event 106 does not carry a process image",
    ),
];

const WINDOWS_SERVICE: &[FieldContract] = &[
    always_value("Channel", SINCE_WINDOWS_CHANNEL, "System"),
    always("Provider_Name", SINCE_1_4_1),
    always("ServiceName", SINCE_1_4_0),
    always("ServiceFileName", SINCE_1_4_0),
    always("ImagePath", SINCE_1_4_1),
    conditional(
        "ServiceType",
        SINCE_1_4_0,
        "System event 7045 carries a service type",
    ),
    conditional(
        "StartType",
        SINCE_1_4_0,
        "System event 7045 carries a start type",
    ),
    conditional(
        "AccountName",
        SINCE_1_4_0,
        "System event 7045 carries an account name",
    ),
    conditional(
        "User",
        SINCE_1_4_0,
        "the Event Log system header carries a security user ID",
    ),
    never(
        "ProcessId",
        SINCE_1_4_0,
        "System event 7045 does not carry process identity",
    ),
    never(
        "Image",
        SINCE_1_4_0,
        "System event 7045 does not carry a creating process image",
    ),
];

const SECURITY_FIELD_REASON: &str =
    "the audited event template and host audit policy supply this field";

macro_rules! security_fields {
    ($($field:literal => $since:expr),+ $(,)?) => {
        &[
            always_value("Channel", SINCE_WINDOWS_CHANNEL, "Security"),
            conditional("SubjectUserSid", SINCE_1_4_1, SECURITY_FIELD_REASON),
            conditional("SubjectUserName", SINCE_1_4_1, SECURITY_FIELD_REASON),
            conditional("SubjectDomainName", SINCE_1_4_1, SECURITY_FIELD_REASON),
            conditional("SubjectLogonId", SINCE_1_4_1, SECURITY_FIELD_REASON),
            $(conditional($field, $since, SECURITY_FIELD_REASON)),+
        ]
    };
}

/// A Security event family added by #479. The field names are the event
/// template's own, read from the provider manifest on Windows 11 (all template
/// versions merged), not from documentation.
macro_rules! security_family {
    // The same, for a family added after #479.
    (long_tail: $($field:literal),+ $(,)?) => {
        &[
            always_value("Channel", SINCE_WINDOWS_CHANNEL, "Security"),
            conditional("SubjectUserSid", SINCE_SECURITY_LONG_TAIL, SECURITY_FIELD_REASON),
            conditional("SubjectUserName", SINCE_SECURITY_LONG_TAIL, SECURITY_FIELD_REASON),
            conditional("SubjectDomainName", SINCE_SECURITY_LONG_TAIL, SECURITY_FIELD_REASON),
            conditional("SubjectLogonId", SINCE_SECURITY_LONG_TAIL, SECURITY_FIELD_REASON),
            $(conditional($field, SINCE_SECURITY_LONG_TAIL, SECURITY_FIELD_REASON)),+
        ]
    };
    // The same, for the domain-controller families, whose templates open with
    // the `Subject*` block.
    (domain_controller_subject: $($field:literal),+ $(,)?) => {
        &[
            always_value("Channel", SINCE_WINDOWS_CHANNEL, "Security"),
            conditional("SubjectUserSid", SINCE_SECURITY_DOMAIN_CONTROLLER, SECURITY_FIELD_REASON),
            conditional("SubjectUserName", SINCE_SECURITY_DOMAIN_CONTROLLER, SECURITY_FIELD_REASON),
            conditional("SubjectDomainName", SINCE_SECURITY_DOMAIN_CONTROLLER, SECURITY_FIELD_REASON),
            conditional("SubjectLogonId", SINCE_SECURITY_DOMAIN_CONTROLLER, SECURITY_FIELD_REASON),
            $(conditional($field, SINCE_SECURITY_DOMAIN_CONTROLLER, SECURITY_FIELD_REASON)),+
        ]
    };
    // The Kerberos templates name no subject.
    (domain_controller: $($field:literal),+ $(,)?) => {
        &[
            always_value("Channel", SINCE_WINDOWS_CHANNEL, "Security"),
            $(conditional($field, SINCE_SECURITY_DOMAIN_CONTROLLER, SECURITY_FIELD_REASON)),+
        ]
    };
    // The template opens with the `Subject*` identity block.
    (subject: $($field:literal),+ $(,)?) => {
        &[
            always_value("Channel", SINCE_WINDOWS_CHANNEL, "Security"),
            conditional("SubjectUserSid", SINCE_SECURITY_FAMILIES, SECURITY_FIELD_REASON),
            conditional("SubjectUserName", SINCE_SECURITY_FAMILIES, SECURITY_FIELD_REASON),
            conditional("SubjectDomainName", SINCE_SECURITY_FAMILIES, SECURITY_FIELD_REASON),
            conditional("SubjectLogonId", SINCE_SECURITY_FAMILIES, SECURITY_FIELD_REASON),
            $(conditional($field, SINCE_SECURITY_FAMILIES, SECURITY_FIELD_REASON)),+
        ]
    };
    // Credential validation and Windows Filtering Platform templates name no
    // subject.
    (no_subject: $($field:literal),+ $(,)?) => {
        &[
            always_value("Channel", SINCE_WINDOWS_CHANNEL, "Security"),
            $(conditional($field, SINCE_SECURITY_FAMILIES, SECURITY_FIELD_REASON)),+
        ]
    };
}

const WINDOWS_SECURITY_4624: &[FieldContract] = security_fields!(
    "TargetUserSid" => SINCE_1_4_1,
    "TargetUserName" => SINCE_1_4_1,
    "TargetDomainName" => SINCE_1_4_1,
    "TargetLogonId" => SINCE_1_4_1,
    "LogonType" => SINCE_1_4_1,
    "LogonProcessName" => SINCE_1_4_1,
    "AuthenticationPackageName" => SINCE_1_4_1,
    "WorkstationName" => SINCE_1_4_1,
    "LogonGuid" => SINCE_1_4_1,
    "LmPackageName" => SINCE_1_4_1,
    "KeyLength" => SINCE_1_4_1,
    "ProcessId" => SINCE_1_4_1,
    "ProcessName" => SINCE_1_4_1,
    "IpAddress" => SINCE_1_4_1,
    "IpPort" => SINCE_1_4_1,
    "ImpersonationLevel" => SINCE_1_4_1,
    "RestrictedAdminMode" => SINCE_1_4_1,
    "TargetOutboundUserName" => SINCE_1_4_1,
    "TargetOutboundDomainName" => SINCE_1_4_1,
    "VirtualAccount" => SINCE_1_4_1,
    "TargetLinkedLogonId" => SINCE_1_4_1,
    "ElevatedToken" => SINCE_1_4_1,
);
const WINDOWS_SECURITY_4656: &[FieldContract] = security_fields!(
    "ObjectServer" => SINCE_1_4_1,
    "ObjectType" => SINCE_1_4_1,
    "ObjectName" => SINCE_1_4_1,
    "HandleId" => SINCE_1_4_1,
    "AccessList" => SINCE_1_4_1,
    "AccessMask" => SINCE_1_4_1,
    "AccessReason" => SINCE_1_4_1,
    "PrivilegeList" => SINCE_1_4_1,
    "ProcessId" => SINCE_1_4_1,
    "ProcessName" => SINCE_1_4_1,
);
const WINDOWS_SECURITY_4663: &[FieldContract] = security_fields!(
    "ObjectServer" => SINCE_1_4_1,
    "ObjectType" => SINCE_1_4_1,
    "ObjectName" => SINCE_1_4_1,
    "HandleId" => SINCE_1_4_1,
    "AccessList" => SINCE_1_4_1,
    "AccessMask" => SINCE_1_4_1,
    "ProcessId" => SINCE_1_4_1,
    "ProcessName" => SINCE_1_4_1,
);
const WINDOWS_SECURITY_4697: &[FieldContract] = security_fields!(
    "ServiceName" => SINCE_1_4_1,
    "ServiceFileName" => SINCE_1_4_1,
    "ServiceType" => SINCE_1_4_1,
    "ServiceStartType" => SINCE_1_4_1,
    "ServiceAccount" => SINCE_1_4_1,
);
const WINDOWS_SECURITY_5136: &[FieldContract] = security_fields!(
    "DSName" => SINCE_1_4_1,
    "DSType" => SINCE_1_4_1,
    "ObjectDN" => SINCE_1_4_1,
    "ObjectGUID" => SINCE_1_4_1,
    "ObjectClass" => SINCE_1_4_1,
    "AttributeLDAPDisplayName" => SINCE_1_4_1,
    "AttributeSyntaxOID" => SINCE_1_4_1,
    "AttributeValue" => SINCE_1_4_1,
    "OperationType" => SINCE_1_4_1,
);
const WINDOWS_SECURITY_5145: &[FieldContract] = security_fields!(
    "ObjectType" => SINCE_1_4_1,
    "IpAddress" => SINCE_1_4_1,
    "IpPort" => SINCE_1_4_1,
    "ShareName" => SINCE_1_4_1,
    "ShareLocalPath" => SINCE_1_4_1,
    "RelativeTargetName" => SINCE_1_4_1,
    "AccessMask" => SINCE_1_4_1,
    "AccessList" => SINCE_1_4_1,
    "AccessReason" => SINCE_1_4_1,
);

// Logon failure and explicit credentials.
const WINDOWS_SECURITY_4625: &[FieldContract] = security_family!(subject:
    "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason",
    "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName",
    "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId",
    "ProcessName", "IpAddress", "IpPort",
);
const WINDOWS_SECURITY_4648: &[FieldContract] = security_family!(subject:
    "LogonGuid", "TargetUserName", "TargetDomainName", "TargetLogonGuid", "TargetServerName",
    "TargetInfo", "ProcessId", "ProcessName", "IpAddress", "IpPort",
);
const WINDOWS_SECURITY_4771: &[FieldContract] = security_family!(no_subject:
    "TargetUserName", "TargetSid", "ServiceName", "TicketOptions", "Status", "PreAuthType",
    "IpAddress", "IpPort", "CertIssuerName", "CertSerialNumber", "CertThumbprint",
);
const WINDOWS_SECURITY_4776: &[FieldContract] = security_family!(no_subject:
    "PackageName", "TargetUserName", "Workstation", "Status",
);

// Registry value modification.
const WINDOWS_SECURITY_4657: &[FieldContract] = security_family!(subject:
    "ObjectName", "ObjectValueName", "HandleId", "OperationType", "OldValueType", "OldValue",
    "NewValueType", "NewValue", "ProcessId", "ProcessName",
);

// Scheduled tasks. 4702 carries the new definition as `TaskContentNew`.
const WINDOWS_SECURITY_TASK: &[FieldContract] = security_family!(subject:
    "TaskName", "TaskContent", "ClientProcessStartKey", "ClientProcessId", "ParentProcessId",
    "RpcCallClientLocality", "FQDN",
);
const WINDOWS_SECURITY_4702: &[FieldContract] = security_family!(subject:
    "TaskName", "TaskContentNew", "ClientProcessStartKey", "ClientProcessId", "ParentProcessId",
    "RpcCallClientLocality", "FQDN",
);

// Audit and log tampering. 1102 is written to the Security channel by the
// Event Log service itself, under its own provider.
const WINDOWS_SECURITY_1102: &[FieldContract] = &[
    always_value("Channel", SINCE_WINDOWS_CHANNEL, "Security"),
    always("Provider_Name", SINCE_SECURITY_FAMILIES),
    conditional(
        "SubjectUserSid",
        SINCE_SECURITY_FAMILIES,
        SECURITY_FIELD_REASON,
    ),
    conditional(
        "SubjectUserName",
        SINCE_SECURITY_FAMILIES,
        SECURITY_FIELD_REASON,
    ),
    conditional(
        "SubjectDomainName",
        SINCE_SECURITY_FAMILIES,
        SECURITY_FIELD_REASON,
    ),
    conditional(
        "SubjectLogonId",
        SINCE_SECURITY_FAMILIES,
        SECURITY_FIELD_REASON,
    ),
    conditional(
        "ClientProcessId",
        SINCE_SECURITY_FAMILIES,
        SECURITY_FIELD_REASON,
    ),
    conditional(
        "ClientProcessStartKey",
        SINCE_SECURITY_FAMILIES,
        SECURITY_FIELD_REASON,
    ),
];
const WINDOWS_SECURITY_4719: &[FieldContract] = security_family!(subject:
    "CategoryId", "SubcategoryId", "SubcategoryGuid", "AuditPolicyChanges", "ClientProcessId",
    "ClientProcessStartKey",
);
const WINDOWS_SECURITY_4817: &[FieldContract] = security_family!(subject:
    "ObjectServer", "ObjectType", "ObjectName", "OldSd", "NewSd",
);

// Account management.
const WINDOWS_SECURITY_USER_ACCOUNT: &[FieldContract] = security_family!(subject:
    "TargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList", "SamAccountName",
    "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath", "ScriptPath",
    "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId",
    "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl",
    "UserParameters", "SidHistory", "LogonHours",
);
const WINDOWS_SECURITY_4741: &[FieldContract] = security_family!(subject:
    "TargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList", "SamAccountName",
    "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath", "ScriptPath",
    "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires", "PrimaryGroupId",
    "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl",
    "UserParameters", "SidHistory", "LogonHours", "DnsHostName", "ServicePrincipalNames",
);
const WINDOWS_SECURITY_ACCOUNT_TARGET: &[FieldContract] = security_family!(subject:
    "TargetUserName", "TargetDomainName", "TargetSid",
);
const WINDOWS_SECURITY_ACCOUNT_REMOVED: &[FieldContract] = security_family!(subject:
    "TargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList",
);
const WINDOWS_SECURITY_GROUP_MEMBER_ADDED: &[FieldContract] = security_family!(subject:
    "MemberName", "MemberSid", "TargetUserName", "TargetDomainName", "TargetSid",
    "PrivilegeList", "MembershipExpirationTime",
);
// Account lockout and the gated long tail (#805).
const WINDOWS_SECURITY_4740: &[FieldContract] = security_family!(long_tail:
    "TargetUserName", "TargetDomainName", "TargetSid", "CallerComputerName",
);
const WINDOWS_SECURITY_4672: &[FieldContract] = security_family!(long_tail:
    "PrivilegeList",
);
const WINDOWS_SECURITY_4799: &[FieldContract] = security_family!(long_tail:
    "TargetUserName", "TargetDomainName", "TargetSid", "CallerProcessId", "CallerProcessName",
);
const WINDOWS_SECURITY_5140: &[FieldContract] = security_family!(long_tail:
    "ObjectType", "IpAddress", "IpPort", "ShareName", "ShareLocalPath", "AccessMask",
    "AccessList",
);
// The domain-controller family (#544) and Credential Manager reads. The field
// names are the templates' own, read from the provider manifest on Windows 11.
const WINDOWS_SECURITY_4768: &[FieldContract] = security_family!(domain_controller:
    "TargetUserName", "TargetDomainName", "TargetSid", "ServiceName", "ServiceSid",
    "TicketOptions", "Status", "TicketEncryptionType", "PreAuthType", "IpAddress", "IpPort",
    "CertIssuerName", "CertSerialNumber", "CertThumbprint", "ResponseTicket",
    "AccountSupportedEncryptionTypes", "AccountAvailableKeys",
    "ServiceSupportedEncryptionTypes", "ServiceAvailableKeys", "DCSupportedEncryptionTypes",
    "DCAvailableKeys", "ClientAdvertizedEncryptionTypes", "SessionKeyEncryptionType",
    "PreAuthEncryptionType",
);
const WINDOWS_SECURITY_4769: &[FieldContract] = security_family!(domain_controller:
    "TargetUserName", "TargetDomainName", "ServiceName", "ServiceSid", "TicketOptions",
    "TicketEncryptionType", "IpAddress", "IpPort", "Status", "LogonGuid", "TransmittedServices",
    "RequestTicketHash", "ResponseTicketHash", "AccountSupportedEncryptionTypes",
    "AccountAvailableKeys", "ServiceSupportedEncryptionTypes", "ServiceAvailableKeys",
    "DCSupportedEncryptionTypes", "DCAvailableKeys", "ClientAdvertizedEncryptionTypes",
    "SessionKeyEncryptionType",
);
const WINDOWS_SECURITY_4662: &[FieldContract] = security_family!(domain_controller_subject:
    "ObjectServer", "ObjectType", "ObjectName", "OperationType", "HandleId", "AccessList",
    "AccessMask", "Properties", "AdditionalInfo", "AdditionalInfo2",
);
const WINDOWS_SECURITY_4742: &[FieldContract] = security_family!(domain_controller_subject:
    "ComputerAccountChange", "TargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList",
    "SamAccountName", "DisplayName", "UserPrincipalName", "HomeDirectory", "HomePath",
    "ScriptPath", "ProfilePath", "UserWorkstations", "PasswordLastSet", "AccountExpires",
    "PrimaryGroupId", "AllowedToDelegateTo", "OldUacValue", "NewUacValue", "UserAccountControl",
    "UserParameters", "SidHistory", "LogonHours", "DnsHostName", "ServicePrincipalNames",
);
const WINDOWS_SECURITY_4661: &[FieldContract] = security_family!(domain_controller_subject:
    "ObjectServer", "ObjectType", "ObjectName", "HandleId", "TransactionId", "AccessList",
    "AccessMask", "PrivilegeList", "Properties", "RestrictedSidCount", "ProcessId", "ProcessName",
    "AccessReason",
);
const WINDOWS_SECURITY_4673: &[FieldContract] = security_family!(domain_controller_subject:
    "ObjectServer", "Service", "PrivilegeList", "ProcessId", "ProcessName",
);
const WINDOWS_SECURITY_5137: &[FieldContract] = security_family!(domain_controller_subject:
    "OpCorrelationID", "AppCorrelationID", "DSName", "DSType", "ObjectDN", "ObjectGUID",
    "ObjectClass",
);
const WINDOWS_SECURITY_5141: &[FieldContract] = security_family!(domain_controller_subject:
    "OpCorrelationID", "AppCorrelationID", "DSName", "DSType", "ObjectDN", "ObjectGUID",
    "ObjectClass", "TreeDelete",
);
const WINDOWS_SECURITY_5379: &[FieldContract] = security_family!(domain_controller_subject:
    "TargetName", "Type", "CountOfCredentialsReturned", "ReadOperation", "ReturnCode",
    "ProcessCreationTime", "ClientProcessId",
);
const WINDOWS_SECURITY_4765: &[FieldContract] = security_family!(subject:
    "SourceUserName", "SourceSid", "TargetUserName", "TargetDomainName", "TargetSid",
    "PrivilegeList", "SidList",
);
const WINDOWS_SECURITY_4766: &[FieldContract] = security_family!(subject:
    "SourceUserName", "TargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList",
);
const WINDOWS_SECURITY_4781: &[FieldContract] = security_family!(subject:
    "OldTargetUserName", "NewTargetUserName", "TargetDomainName", "TargetSid", "PrivilegeList",
);
const WINDOWS_SECURITY_4794: &[FieldContract] = security_family!(subject:
    "Workstation", "Status",
);

// Windows Filtering Platform and Plug and Play. The connection templates
// changed the process ID's spelling between versions (`ProcessID` in v0 and
// v2, `ProcessId` in v1), so both are allowed and rules see whichever the
// host writes.
const WINDOWS_SECURITY_WFP_CONNECTION: &[FieldContract] = security_family!(no_subject:
    "ProcessID", "ProcessId", "Application", "Direction", "SourceAddress", "SourcePort",
    "DestAddress", "DestPort", "Protocol", "InterfaceIndex", "FilterName", "FilterOrigin",
    "FilterRTID", "LayerName", "LayerRTID", "SublayerInformation", "RemoteUserID",
    "RemoteMachineID", "OriginalProfile", "CurrentProfile", "IsLoopback",
    "HasRemoteDynamicKeywordAddress", "FilterAction",
);
const WINDOWS_SECURITY_5152: &[FieldContract] = security_family!(no_subject:
    "ProcessId", "Application", "Direction", "SourceAddress", "SourcePort", "DestAddress",
    "DestPort", "Protocol", "FilterName", "FilterOrigin", "FilterRTID", "LayerName",
    "LayerRTID", "SublayerInformation", "FilterAction",
);
const WINDOWS_SECURITY_5447: &[FieldContract] = security_family!(no_subject:
    "ProcessId", "UserSid", "UserName", "ProviderKey", "ProviderName", "ChangeType",
    "FilterKey", "FilterName", "FilterType", "FilterId", "LayerKey", "LayerName", "LayerId",
    "Weight", "Conditions", "Action", "CalloutKey", "CalloutName",
);
const WINDOWS_SECURITY_6416: &[FieldContract] = security_family!(subject:
    "DeviceId", "DeviceDescription", "ClassId", "ClassName", "VendorIds", "CompatibleIds",
    "LocationInformation",
);

const WINDOWS_APPLICATION: &[FieldContract] = &[
    always_value("Channel", SINCE_APPLICATION, "Application"),
    always("Provider_Name", SINCE_APPLICATION),
    always("Level", SINCE_APPLICATION),
    conditional(
        "Data",
        SINCE_APPLICATION,
        "the event has non-empty EventData values",
    ),
    never(
        "Message",
        SINCE_APPLICATION,
        "formatted, localized messages are not rendered by the XML subscription",
    ),
];

const WINDOWS_APPLICATION_ERROR: &[FieldContract] = &[
    always_value("Channel", SINCE_APPLICATION, "Application"),
    always("Provider_Name", SINCE_APPLICATION),
    always("Level", SINCE_APPLICATION),
    conditional(
        "Data",
        SINCE_APPLICATION,
        "the event has non-empty EventData values",
    ),
    conditional(
        "AppName",
        SINCE_APPLICATION,
        "Application Error event 1000 supplies the first positional value",
    ),
    conditional(
        "AppVersion",
        SINCE_APPLICATION,
        "Application Error event 1000 supplies the second positional value",
    ),
    conditional(
        "ModuleName",
        SINCE_APPLICATION,
        "Application Error event 1000 supplies the fourth positional value",
    ),
    conditional(
        "ExceptionCode",
        SINCE_APPLICATION,
        "Application Error event 1000 supplies the seventh positional value",
    ),
    never(
        "Message",
        SINCE_APPLICATION,
        "formatted, localized messages are not rendered by the XML subscription",
    ),
];

const PIPE_CREATED: &[FieldContract] = &[never(
    "*", SINCE_BASELINE,
    "named-pipe activity is not carried by Microsoft-Windows-Kernel-File and is not available from ETW",
)];

const CREATE_REMOTE_THREAD: &[FieldContract] = &[
    always_value(
        "Channel",
        SINCE_REMOTE_THREAD,
        "Microsoft-Windows-Kernel-Process/Analytic",
    ),
    always("SourceProcessId", SINCE_REMOTE_THREAD),
    always("TargetProcessId", SINCE_REMOTE_THREAD),
    conditional(
        "NewThreadId",
        SINCE_REMOTE_THREAD,
        "ThreadID is present in the thread start",
    ),
    conditional(
        "StartAddress",
        SINCE_REMOTE_THREAD,
        "Win32StartAddr is present in the thread start",
    ),
    conditional(
        "StartModule",
        SINCE_REMOTE_THREAD,
        "the start address resolves to an observed image range in the target process lifetime",
    ),
    never("StartFunction", None, "PE export resolution is unavailable"),
    conditional(
        "SourceImage",
        SINCE_REMOTE_THREAD,
        "image is known for the source process lifetime",
    ),
    conditional(
        "TargetImage",
        SINCE_REMOTE_THREAD,
        "image is known for the target process lifetime",
    ),
    conditional(
        "SourceCommandLine",
        SINCE_REMOTE_THREAD,
        "command line is known for the source process lifetime",
    ),
    conditional(
        "TargetCommandLine",
        SINCE_REMOTE_THREAD,
        "command line is known for the target process lifetime",
    ),
    conditional(
        "SourceParentProcessId",
        SINCE_REMOTE_THREAD,
        "parent PID is known for the source process lifetime",
    ),
    conditional(
        "TargetParentProcessId",
        SINCE_REMOTE_THREAD,
        "parent PID is known for the target process lifetime",
    ),
    conditional(
        "SourceParentImage",
        SINCE_REMOTE_THREAD,
        "parent image is known for the source process lifetime",
    ),
    conditional(
        "TargetParentImage",
        SINCE_REMOTE_THREAD,
        "parent image is known for the target process lifetime",
    ),
    conditional(
        "SourceParentCommandLine",
        SINCE_REMOTE_THREAD,
        "parent command line is known for the source process lifetime",
    ),
    conditional(
        "TargetParentCommandLine",
        SINCE_REMOTE_THREAD,
        "parent command line is known for the target process lifetime",
    ),
];

macro_rules! application_contract {
    ($event:literal, $source:literal, $fields:ident) => {
        contract!(
            Windows,
            "application",
            Some($event),
            Access,
            "windows_event_log",
            $source,
            $fields
        )
    };
}

/// Windows DNS Client events also present Sysmon's DNS query ID to Sigma
/// (`RsigmaEvent::event_id_value`), so category-based `dns_query` rules match.
const DNS_SYSMON_ALIAS_EVENT_IDS: &[u16] = &[22];

/// `EventID`s the WMI-Activity trace shape emits. The Operational events
/// 5857 to 5861 have their own shapes, and Sysmon's 19 to 21 are never emitted
/// (#291).
pub const WMI_TRACE_EVENT_IDS: &[u16] = &[1, 2, 11, 12, 14, 15, 16, 17, 22, 23, 24];

pub(super) const CONTRACTS: &[EventFieldContract] = &[
    contract!(
        Windows,
        "process_access",
        Some(5),
        Access,
        "etw",
        "Microsoft-Windows-Kernel-Audit-API-Calls",
        WINDOWS_PROCESS_ACCESS
    ),
    contract!(
        Windows,
        "process_creation",
        Some(1),
        Start,
        "etw",
        "Microsoft-Windows-Kernel-Process",
        WINDOWS_PROCESS
    ),
    contract!(
        Windows,
        "network_connection",
        Some(3),
        Connect,
        "etw",
        "Microsoft-Windows-Kernel-Network",
        WINDOWS_NETWORK
    ),
    contract!(
        Windows,
        "network_connection",
        Some(3),
        Accept,
        "etw",
        "Microsoft-Windows-Kernel-Network",
        WINDOWS_NETWORK
    ),
    contract!(
        Windows,
        "network_connection",
        Some(3),
        UdpSend,
        "etw",
        "Microsoft-Windows-Kernel-Network",
        WINDOWS_UDP_SEND
    ),
    contract!(
        Windows,
        "network_connection",
        Some(3),
        UdpReceive,
        "etw",
        "Microsoft-Windows-Kernel-Network",
        WINDOWS_UDP_RECEIVE
    ),
    contract!(
        Windows,
        "file_event",
        Some(11),
        Create,
        "etw",
        "Microsoft-Windows-Kernel-File",
        WINDOWS_FILE
    ),
    contract!(
        Windows,
        "file_event",
        Some(2),
        Set,
        "etw",
        "Microsoft-Windows-Kernel-File",
        WINDOWS_FILE
    ),
    contract!(
        Windows,
        "file_event",
        Some(65),
        Modify,
        "etw",
        "Microsoft-Windows-Kernel-File",
        WINDOWS_FILE
    ),
    contract!(
        Windows,
        "file_event",
        Some(23),
        Delete,
        "etw",
        "Microsoft-Windows-Kernel-File",
        WINDOWS_FILE
    ),
    contract!(
        Windows,
        "file_event",
        Some(71),
        Rename,
        "etw",
        "Microsoft-Windows-Kernel-File",
        WINDOWS_FILE
    ),
    contract!(
        Windows,
        "registry_event",
        Some(12),
        Create,
        "etw",
        "Microsoft-Windows-Kernel-Registry",
        WINDOWS_REGISTRY
    ),
    contract!(
        Windows,
        "registry_event",
        Some(13),
        Set,
        "etw",
        "Microsoft-Windows-Kernel-Registry",
        WINDOWS_REGISTRY
    ),
    contract!(
        Windows,
        "registry_event",
        Some(12),
        Delete,
        "etw",
        "Microsoft-Windows-Kernel-Registry",
        WINDOWS_REGISTRY
    ),
    contract_with_ids!(
        Windows,
        "dns_query",
        Some(3006),
        DNS_SYSMON_ALIAS_EVENT_IDS,
        Query,
        "etw",
        "Microsoft-Windows-DNS-Client",
        WINDOWS_DNS
    ),
    contract_with_ids!(
        Windows,
        "dns_query",
        Some(3008),
        DNS_SYSMON_ALIAS_EVENT_IDS,
        Query,
        "etw",
        "Microsoft-Windows-DNS-Client",
        WINDOWS_DNS
    ),
    contract!(
        Windows,
        "image_load",
        Some(7),
        Load,
        "etw",
        "Microsoft-Windows-Kernel-Process",
        WINDOWS_IMAGE_LOAD
    ),
    contract!(
        Windows,
        "driver_load",
        Some(6),
        Load,
        "etw",
        "Microsoft-Windows-Kernel-Process",
        WINDOWS_DRIVER_LOAD
    ),
    contract!(
        Windows,
        "ps_script",
        Some(4104),
        Execute,
        "etw",
        "Microsoft-Windows-PowerShell",
        WINDOWS_POWERSHELL_SCRIPT
    ),
    contract!(
        Windows,
        "ps_script",
        Some(4104),
        Execute,
        POWERSHELL_CORE_ETW_PROVIDER,
        "PowerShellCore",
        WINDOWS_POWERSHELL_CORE_SCRIPT
    ),
    contract!(
        Windows,
        "ps_module",
        Some(4103),
        Execute,
        "etw",
        "Microsoft-Windows-PowerShell",
        WINDOWS_POWERSHELL_MODULE
    ),
    contract!(
        Windows,
        "ps_module",
        Some(4103),
        Execute,
        POWERSHELL_CORE_ETW_PROVIDER,
        "PowerShellCore",
        WINDOWS_POWERSHELL_CORE_MODULE
    ),
    contract!(
        Windows,
        "ps_classic_start",
        Some(400),
        Start,
        "windows_event_log",
        "PowerShell",
        WINDOWS_POWERSHELL_CLASSIC_START
    ),
    contract!(
        Windows,
        "wmi_event",
        Some(5857),
        Execute,
        "etw",
        "Microsoft-Windows-WMI-Activity",
        WINDOWS_WMI_5857
    ),
    contract!(
        Windows,
        "wmi_event",
        Some(5858),
        Execute,
        "etw",
        "Microsoft-Windows-WMI-Activity",
        WINDOWS_WMI_5858
    ),
    contract!(
        Windows,
        "wmi_event",
        Some(5859),
        Execute,
        "etw",
        "Microsoft-Windows-WMI-Activity",
        WINDOWS_WMI_5859_5860
    ),
    contract!(
        Windows,
        "wmi_event",
        Some(5860),
        Execute,
        "etw",
        "Microsoft-Windows-WMI-Activity",
        WINDOWS_WMI_5859_5860
    ),
    contract!(
        Windows,
        "wmi_event",
        Some(5861),
        Execute,
        "etw",
        "Microsoft-Windows-WMI-Activity",
        WINDOWS_WMI_5861
    ),
    contract_with_ids!(
        Windows,
        "wmi_event",
        None,
        WMI_TRACE_EVENT_IDS,
        Execute,
        "etw",
        "Microsoft-Windows-WMI-Activity",
        WINDOWS_WMI
    ),
    contract!(
        Windows,
        "task_creation",
        Some(106),
        Register,
        "etw",
        "Microsoft-Windows-TaskScheduler",
        WINDOWS_TASK
    ),
    contract!(
        Windows,
        "service_creation",
        Some(7045),
        Register,
        "windows_event_log",
        "Service Control Manager",
        WINDOWS_SERVICE
    ),
    contract!(
        Windows,
        "windefend",
        Some(5001),
        Set,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_5001
    ),
    contract!(
        Windows,
        "windefend",
        Some(5010),
        Set,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_5001
    ),
    contract!(
        Windows,
        "windefend",
        Some(5012),
        Set,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_5001
    ),
    contract!(
        Windows,
        "windefend",
        Some(5007),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_5007
    ),
    contract!(
        Windows,
        "windefend",
        Some(5013),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_5013
    ),
    contract!(
        Windows,
        "windefend",
        Some(1006),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1006
    ),
    contract!(
        Windows,
        "windefend",
        Some(1015),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1015
    ),
    contract!(
        Windows,
        "windefend",
        Some(1116),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1116
    ),
    contract!(
        Windows,
        "windefend",
        Some(1117),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1116
    ),
    contract!(
        Windows,
        "windefend",
        Some(1119),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1116
    ),
    contract!(
        Windows,
        "windefend",
        Some(1009),
        Delete,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1009
    ),
    contract!(
        Windows,
        "windefend",
        Some(1013),
        Delete,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1013
    ),
    contract!(
        Windows,
        "windefend",
        Some(1121),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_1121
    ),
    contract!(
        Windows,
        "windefend",
        Some(3002),
        Set,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_3002
    ),
    contract!(
        Windows,
        "windefend",
        Some(3007),
        Set,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_3007
    ),
    contract!(
        Windows,
        "windefend",
        Some(5101),
        Set,
        "windows_event_log",
        "Microsoft-Windows-Windows Defender",
        WINDOWS_DEFENDER_5101
    ),
    contract!(
        Windows,
        "security",
        Some(4624),
        Start,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4624
    ),
    contract!(
        Windows,
        "security",
        Some(4656),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4656
    ),
    contract!(
        Windows,
        "security",
        Some(4663),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4663
    ),
    contract!(
        Windows,
        "security",
        Some(4697),
        Register,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4697
    ),
    contract!(
        Windows,
        "security",
        Some(5136),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5136
    ),
    contract!(
        Windows,
        "security",
        Some(5140),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5140
    ),
    contract!(
        Windows,
        "security",
        Some(5145),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5145
    ),
    contract!(
        Windows,
        "security",
        Some(1102),
        Delete,
        "windows_event_log",
        "Microsoft-Windows-Eventlog",
        WINDOWS_SECURITY_1102
    ),
    contract!(
        Windows,
        "security",
        Some(4625),
        Start,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4625
    ),
    contract!(
        Windows,
        "security",
        Some(4648),
        Start,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4648
    ),
    contract!(
        Windows,
        "security",
        Some(4657),
        Set,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4657
    ),
    contract!(
        Windows,
        "security",
        Some(4698),
        Register,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_TASK
    ),
    contract!(
        Windows,
        "security",
        Some(4699),
        Delete,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_TASK
    ),
    contract!(
        Windows,
        "security",
        Some(4700),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_TASK
    ),
    contract!(
        Windows,
        "security",
        Some(4701),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_TASK
    ),
    contract!(
        Windows,
        "security",
        Some(4702),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4702
    ),
    contract!(
        Windows,
        "security",
        Some(4719),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4719
    ),
    contract!(
        Windows,
        "security",
        Some(4720),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_USER_ACCOUNT
    ),
    contract!(
        Windows,
        "security",
        Some(4722),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_ACCOUNT_TARGET
    ),
    contract!(
        Windows,
        "security",
        Some(4724),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_ACCOUNT_TARGET
    ),
    contract!(
        Windows,
        "security",
        Some(4726),
        Delete,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_ACCOUNT_REMOVED
    ),
    contract!(
        Windows,
        "security",
        Some(4728),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_GROUP_MEMBER_ADDED
    ),
    contract!(
        Windows,
        "security",
        Some(4732),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_GROUP_MEMBER_ADDED
    ),
    contract!(
        Windows,
        "security",
        Some(4738),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_USER_ACCOUNT
    ),
    contract!(
        Windows,
        "security",
        Some(4740),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4740
    ),
    contract!(
        Windows,
        "security",
        Some(4741),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4741
    ),
    contract!(
        Windows,
        "security",
        Some(4743),
        Delete,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_ACCOUNT_REMOVED
    ),
    contract!(
        Windows,
        "security",
        Some(4756),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_GROUP_MEMBER_ADDED
    ),
    contract!(
        Windows,
        "security",
        Some(4768),
        Start,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4768
    ),
    contract!(
        Windows,
        "security",
        Some(4769),
        Start,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4769
    ),
    contract!(
        Windows,
        "security",
        Some(4662),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4662
    ),
    contract!(
        Windows,
        "security",
        Some(4742),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4742
    ),
    contract!(
        Windows,
        "security",
        Some(4661),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4661
    ),
    contract!(
        Windows,
        "security",
        Some(4673),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4673
    ),
    contract!(
        Windows,
        "security",
        Some(5137),
        Create,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5137
    ),
    contract!(
        Windows,
        "security",
        Some(5141),
        Delete,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5141
    ),
    contract!(
        Windows,
        "security",
        Some(5379),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5379
    ),
    contract!(
        Windows,
        "security",
        Some(4672),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4672
    ),
    contract!(
        Windows,
        "security",
        Some(4799),
        Access,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4799
    ),
    contract!(
        Windows,
        "security",
        Some(4765),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4765
    ),
    contract!(
        Windows,
        "security",
        Some(4766),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4766
    ),
    contract!(
        Windows,
        "security",
        Some(4771),
        Start,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4771
    ),
    contract!(
        Windows,
        "security",
        Some(4776),
        Start,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4776
    ),
    contract!(
        Windows,
        "security",
        Some(4781),
        Rename,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4781
    ),
    contract!(
        Windows,
        "security",
        Some(4794),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4794
    ),
    contract!(
        Windows,
        "security",
        Some(4817),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_4817
    ),
    contract!(
        Windows,
        "security",
        Some(5152),
        Connect,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5152
    ),
    contract!(
        Windows,
        "security",
        Some(5156),
        Connect,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_WFP_CONNECTION
    ),
    contract!(
        Windows,
        "security",
        Some(5157),
        Connect,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_WFP_CONNECTION
    ),
    contract!(
        Windows,
        "security",
        Some(5447),
        Modify,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_5447
    ),
    contract!(
        Windows,
        "security",
        Some(6416),
        Register,
        "windows_event_log",
        "Microsoft-Windows-Security-Auditing",
        WINDOWS_SECURITY_6416
    ),
    // The Application channel shares event IDs across independent providers.
    // Each row names the producer and the fields its decoder may populate.
    application_contract!(1000, "Application Error", WINDOWS_APPLICATION_ERROR),
    application_contract!(1001, "Windows Error Reporting", WINDOWS_APPLICATION),
    application_contract!(1, "Microsoft-Windows-Audit-CVE", WINDOWS_APPLICATION),
    application_contract!(1, "Audit-CVE", WINDOWS_APPLICATION),
    application_contract!(
        865,
        "Microsoft-Windows-SoftwareRestrictionPolicies",
        WINDOWS_APPLICATION
    ),
    application_contract!(
        866,
        "Microsoft-Windows-SoftwareRestrictionPolicies",
        WINDOWS_APPLICATION
    ),
    application_contract!(
        867,
        "Microsoft-Windows-SoftwareRestrictionPolicies",
        WINDOWS_APPLICATION
    ),
    application_contract!(
        868,
        "Microsoft-Windows-SoftwareRestrictionPolicies",
        WINDOWS_APPLICATION
    ),
    application_contract!(
        882,
        "Microsoft-Windows-SoftwareRestrictionPolicies",
        WINDOWS_APPLICATION
    ),
    application_contract!(1033, "MsiInstaller", WINDOWS_APPLICATION),
    application_contract!(1034, "MsiInstaller", WINDOWS_APPLICATION),
    application_contract!(1040, "MsiInstaller", WINDOWS_APPLICATION),
    application_contract!(1042, "MsiInstaller", WINDOWS_APPLICATION),
    application_contract!(11724, "MsiInstaller", WINDOWS_APPLICATION),
    application_contract!(216, "ESENT", WINDOWS_APPLICATION),
    application_contract!(325, "ESENT", WINDOWS_APPLICATION),
    application_contract!(326, "ESENT", WINDOWS_APPLICATION),
    application_contract!(327, "ESENT", WINDOWS_APPLICATION),
    application_contract!(8128, "MSSQL*", WINDOWS_APPLICATION),
    application_contract!(15457, "MSSQL*", WINDOWS_APPLICATION),
    application_contract!(18456, "MSSQL*", WINDOWS_APPLICATION),
    application_contract!(33205, "MSSQL*", WINDOWS_APPLICATION),
    application_contract!(524, "Microsoft-Windows-Backup", WINDOWS_APPLICATION),
    application_contract!(200, "ScreenConnect", WINDOWS_APPLICATION),
    application_contract!(201, "ScreenConnect", WINDOWS_APPLICATION),
    application_contract!(
        1511,
        "Microsoft-Windows-User Profiles Service",
        WINDOWS_APPLICATION
    ),
    application_contract!(7053, "Windows Server Update Services", WINDOWS_APPLICATION),
    application_contract!(2027, "MSMQ", WINDOWS_APPLICATION),
    application_contract!(4, "MSExchange Control Panel", WINDOWS_APPLICATION),
    EventFieldContract {
        view: FieldViewName::SYSMON,
        platform: Platform::Windows,
        category: "pipe_created",
        event_id: Some(17),
        event_ids: &[],
        action: None,
        provider: "none",
        source: "Microsoft-Windows-Kernel-File",
        fields: PIPE_CREATED,
    },
    contract!(
        Windows,
        "create_remote_thread",
        Some(8),
        Start,
        "etw",
        "Microsoft-Windows-Kernel-Process",
        CREATE_REMOTE_THREAD
    ),
    contract!(
        Windows,
        "tls_handshake",
        None,
        Access,
        "pktmon",
        "Microsoft-Windows-PktMon ETW",
        PACKET_LIVE_TLS
    ),
    contract!(
        Windows,
        "ssh_handshake",
        None,
        Access,
        "pktmon",
        "Microsoft-Windows-PktMon ETW",
        PACKET_LIVE_SSH
    ),
    capture_contract!(Windows, "tls_handshake", None, Access, TLS_HANDSHAKE),
    capture_contract!(Windows, "ssh_handshake", None, Access, SSH_HANDSHAKE),
    capture_contract!(
        Windows,
        "network_connection",
        Some(3),
        Connect,
        CAPTURE_HTTP
    ),
    capture_contract!(Windows, "dns_query", Some(22), Query, CAPTURE_DNS),
];
