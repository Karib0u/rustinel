//! Linux eBPF, journald auth-log, and auditd-view field availability contracts.

use crate::models::FieldViewName;
use crate::vocab::{Platform, SensorAction};

use super::network::{
    CAPTURE_DNS, CAPTURE_HTTP, SSH_BOTH, SSH_CLIENT, SSH_HANDSHAKE, SSH_SERVER, TLS_CERTIFICATE,
    TLS_CLIENT, TLS_HANDSHAKE, TLS_SERVER,
};
use super::{
    always, always_value, always_values, conditional, conditional_values, never,
    EventFieldContract, FieldContract, ANCESTOR_IMAGES, GRANDPARENT_COMMAND_LINE,
    GRANDPARENT_IMAGE, SINCE_1_4_1, SINCE_1_6_0, SINCE_AUTH_LOG, SINCE_BASELINE,
    SINCE_CONTAINER_CONTEXT, SINCE_DNS_DERIVED, SINCE_DNS_RESPONSES, SINCE_DNS_TRUNCATION,
    SINCE_EXECUTED_FILE, SINCE_NETWORK_INSPECTION, SINCE_PROCESS_PATH_ENRICHMENT,
};

const LINUX_PROCESS: &[FieldContract] = &[
    GRANDPARENT_IMAGE,
    GRANDPARENT_COMMAND_LINE,
    ANCESTOR_IMAGES,
    always("Image", SINCE_BASELINE),
    always("ImageSource", SINCE_1_6_0),
    conditional(
        "ExecPath",
        SINCE_EXECUTED_FILE,
        "the exec tracepoint supplied the invoked path",
    ),
    conditional(
        "ExecMemfd",
        SINCE_EXECUTED_FILE,
        "runtime BTF resolves the executed file and the kernel read succeeds",
    ),
    conditional(
        "ExecUnlinked",
        SINCE_EXECUTED_FILE,
        "runtime BTF resolves the executed file and the kernel read succeeds",
    ),
    conditional(
        "ExecSuid",
        SINCE_EXECUTED_FILE,
        "runtime BTF resolves the executed file and the kernel read succeeds",
    ),
    conditional(
        "ExecSgid",
        SINCE_EXECUTED_FILE,
        "runtime BTF resolves the executed file and the kernel read succeeds",
    ),
    always("ProcessId", SINCE_BASELINE),
    always("RealUserId", SINCE_1_6_0),
    always("RealGroupId", SINCE_1_6_0),
    conditional(
        "EffectiveUserId",
        SINCE_1_6_0,
        "runtime BTF resolves this field and the kernel read succeeds",
    ),
    conditional(
        "EffectiveGroupId",
        SINCE_1_6_0,
        "runtime BTF resolves this field and the kernel read succeeds",
    ),
    conditional(
        "MountNamespace",
        SINCE_1_6_0,
        "runtime BTF resolves this field and the kernel read succeeds",
    ),
    conditional(
        "PidNamespace",
        SINCE_1_6_0,
        "runtime BTF resolves this field and the kernel read succeeds",
    ),
    conditional(
        "NetworkNamespace",
        SINCE_1_6_0,
        "runtime BTF resolves this field and the kernel read succeeds",
    ),
    conditional(
        "SessionId",
        SINCE_1_6_0,
        "runtime BTF resolves this field and the kernel read succeeds",
    ),
    conditional(
        "KernelStartBoottime",
        SINCE_1_6_0,
        "runtime BTF resolves this field and the kernel read succeeds",
    ),
    conditional(
        "ControllingTty",
        SINCE_1_6_0,
        "runtime BTF resolves terminal fields and the process has a controlling terminal",
    ),
    conditional(
        "User",
        SINCE_1_6_0,
        "runtime BTF resolves effective credentials and the kernel read succeeds",
    ),
    conditional(
        "ImageTruncated",
        SINCE_1_6_0,
        "Image fell back to the invoked path and that path exceeded the kernel capture buffer",
    ),
    conditional(
        "CommandLine",
        SINCE_BASELINE,
        "kernel argv capture or the live /proc entry is available. Observed for an IA32 exec on x86-64",
    ),
    conditional(
        "ParentProcessId",
        SINCE_BASELINE,
        "the live /proc entry is available",
    ),
    conditional(
        "ParentImage",
        SINCE_BASELINE,
        "measured at fork or available from process state",
    ),
    conditional(
        "ParentExecPath",
        SINCE_EXECUTED_FILE,
        "the parent's exec was observed, or it was forked from a process whose exec was",
    ),
    conditional(
        "ParentCommandLine",
        SINCE_BASELINE,
        "measured at fork or available from process state",
    ),
    conditional(
        "CurrentDirectory",
        SINCE_PROCESS_PATH_ENRICHMENT,
        "the live /proc entry and BTF process identity remain available during downstream enrichment",
    ),
    conditional(
        "CgroupId",
        SINCE_BASELINE,
        "the kernel reports a non-zero cgroup identifier at exec time",
    ),
    conditional(
        "CgroupPath",
        SINCE_CONTAINER_CONTEXT,
        "the host mounts cgroup2 and the cgroup still exists when the event is enriched",
    ),
    conditional(
        "ContainerId",
        SINCE_CONTAINER_CONTEXT,
        "the cgroup path names a recognized container layout",
    ),
    conditional(
        "ContainerRuntime",
        SINCE_CONTAINER_CONTEXT,
        "ContainerId is present and its cgroup layout names the runtime",
    ),
    never(
        "OriginalFileName",
        SINCE_BASELINE,
        "PE version resources are Windows-only",
    ),
    never(
        "Product",
        SINCE_BASELINE,
        "PE version resources are Windows-only",
    ),
    never(
        "Description",
        SINCE_BASELINE,
        "PE version resources are Windows-only",
    ),
    never(
        "Company",
        SINCE_BASELINE,
        "PE version resources are Windows-only",
    ),
    never(
        "FileVersion",
        SINCE_BASELINE,
        "PE version resources are Windows-only",
    ),
    never(
        "IntegrityLevel",
        SINCE_BASELINE,
        "Windows integrity levels do not exist on Linux",
    ),
    conditional(
        "LogonId",
        Some("1.11.0"),
        "the audit login UID from /proc/<pid>/loginuid, read under the same identity check as CurrentDirectory; 4294967295 means the process has no login session",
    ),
    never(
        "TargetImage",
        SINCE_BASELINE,
        "a process-creation event has no target process",
    ),
];

const LINUX_NETWORK: &[FieldContract] = &[
    always("DestinationIp", SINCE_BASELINE),
    always("DestinationPort", SINCE_BASELINE),
    always("ProcessId", SINCE_BASELINE),
    conditional(
        "User",
        SINCE_1_6_0,
        "runtime BTF resolves effective credentials and the kernel read succeeds",
    ),
    always("Initiated", SINCE_1_4_1),
    conditional(
        "Protocol",
        SINCE_BASELINE,
        "the socket fexit tier is active and sk_protocol names TCP or UDP",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "the process identity is still present in the process cache",
    ),
    conditional(
        "DestinationHostname",
        SINCE_BASELINE,
        "a preceding observed DNS answer resolves the destination",
    ),
    conditional(
        "SourceIp",
        SINCE_1_6_0,
        "the socket fexit tier measures the bound source address",
    ),
    conditional(
        "SourcePort",
        SINCE_1_6_0,
        "the socket fexit tier measures the bound source port",
    ),
];

const SINCE_LINUX_SOCKET_ACTIONS: Option<&str> = Some("1.12.0");

macro_rules! linux_socket_fields {
    ($($field:expr),+ $(,)?) => {
        &[
            always("Action", SINCE_LINUX_SOCKET_ACTIONS),
            always("ProcessId", SINCE_LINUX_SOCKET_ACTIONS),
            conditional(
                "User",
                SINCE_LINUX_SOCKET_ACTIONS,
                "runtime BTF resolves effective credentials and the kernel read succeeds",
            ),
            conditional(
                "Image",
                SINCE_LINUX_SOCKET_ACTIONS,
                "the process identity is still present in the process cache",
            ),
            $($field),+
        ]
    };
}

const NO_SOCKET_PEER: &str = "this socket operation has no remote endpoint";
const LINUX_LISTEN: &[FieldContract] = linux_socket_fields![
    always("SourceIp", SINCE_LINUX_SOCKET_ACTIONS),
    always("SourcePort", SINCE_LINUX_SOCKET_ACTIONS),
    conditional(
        "Protocol",
        SINCE_LINUX_SOCKET_ACTIONS,
        "sk_protocol names a known transport"
    ),
    never("DestinationIp", SINCE_LINUX_SOCKET_ACTIONS, NO_SOCKET_PEER),
    never(
        "DestinationPort",
        SINCE_LINUX_SOCKET_ACTIONS,
        NO_SOCKET_PEER
    ),
    never(
        "DestinationHostname",
        SINCE_LINUX_SOCKET_ACTIONS,
        NO_SOCKET_PEER
    ),
    never(
        "Initiated",
        SINCE_LINUX_SOCKET_ACTIONS,
        "listen does not establish a flow"
    ),
];
const LINUX_UDP_SEND: &[FieldContract] = linux_socket_fields![
    always("DestinationIp", SINCE_LINUX_SOCKET_ACTIONS),
    always("DestinationPort", SINCE_LINUX_SOCKET_ACTIONS),
    always("Protocol", SINCE_LINUX_SOCKET_ACTIONS),
    always("Initiated", SINCE_LINUX_SOCKET_ACTIONS),
    conditional(
        "DestinationHostname",
        SINCE_LINUX_SOCKET_ACTIONS,
        "a preceding observed DNS answer resolves the destination",
    ),
    never(
        "SourceIp",
        SINCE_LINUX_SOCKET_ACTIONS,
        "the UDP hook captures the remote tuple"
    ),
    never(
        "SourcePort",
        SINCE_LINUX_SOCKET_ACTIONS,
        "the UDP hook captures the remote tuple"
    ),
];
const LINUX_RAW_SOCKET: &[FieldContract] = linux_socket_fields![
    always("Protocol", SINCE_LINUX_SOCKET_ACTIONS),
    never(
        "SourceIp",
        SINCE_LINUX_SOCKET_ACTIONS,
        "socket creation does not bind the local endpoint"
    ),
    never(
        "SourcePort",
        SINCE_LINUX_SOCKET_ACTIONS,
        "socket creation does not bind the local endpoint"
    ),
    never("DestinationIp", SINCE_LINUX_SOCKET_ACTIONS, NO_SOCKET_PEER),
    never(
        "DestinationPort",
        SINCE_LINUX_SOCKET_ACTIONS,
        NO_SOCKET_PEER
    ),
    never(
        "DestinationHostname",
        SINCE_LINUX_SOCKET_ACTIONS,
        NO_SOCKET_PEER
    ),
    never(
        "Initiated",
        SINCE_LINUX_SOCKET_ACTIONS,
        "socket creation does not establish a flow"
    ),
];

const LINUX_FILE_SOURCE: &str =
    "native file syscall tracepoints (io_uring and IA32 activity counts depend on kernel support)";

const LINUX_FILE: &[FieldContract] = &[
    always("TargetFilename", SINCE_BASELINE),
    always("ProcessId", SINCE_BASELINE),
    conditional(
        "User",
        SINCE_1_6_0,
        "runtime BTF resolves effective credentials and the kernel read succeeds",
    ),
    conditional(
        "SourceFilename",
        SINCE_BASELINE,
        "the action is rename and the old path can be resolved",
    ),
    conditional(
        "LinkType",
        Some("1.14.0"),
        "the created file is a link (`hard` or `symbolic`), or the renamed file is a symbolic link",
    ),
    conditional(
        "LinkTarget",
        Some("1.14.0"),
        "the created file is a link whose path is complete and could be resolved, or the renamed file is a symbolic link Rustinel saw being created",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "the process identity is still present in the process cache",
    ),
    conditional(
        "PathTruncated",
        SINCE_BASELINE,
        "the kernel path buffer truncated a source or target",
    ),
    never(
        "CreationUtcTime",
        SINCE_BASELINE,
        "the eBPF file probes do not read file timestamps",
    ),
    never(
        "PreviousCreationUtcTime",
        SINCE_BASELINE,
        "the eBPF file probes do not read file timestamps",
    ),
];

const LINUX_MODULE_SOURCE: &str =
    "module/module_load, with the file from security_kernel_read_file";
const MODULE_NOT_RESOLVED: &str =
    "the module file is not opened after the load, so nothing is computed from it";
const LINUX_DRIVER_LOAD: &[FieldContract] = &[
    always("ModuleName", Some("1.14.0")),
    always("ProcessId", Some("1.14.0")),
    conditional(
        "ImageLoaded",
        Some("1.14.0"),
        "the module was loaded from a file (`finit_module`) and runtime BTF resolved its complete path in the loader's mount namespace",
    ),
    conditional(
        "ModuleSource",
        Some("1.14.0"),
        "`memory` for `init_module`, which names no file; `memfd` for a memfd, with its name in `ImageLoaded`; `file` when `ImageLoaded` is a path",
    ),
    conditional(
        "ModuleTaints",
        Some("1.14.0"),
        "the module sets a kernel taint flag; the letters are those of `/proc/modules`, such as `OE` for an out-of-tree module without a valid signature",
    ),
    conditional(
        "Image",
        Some("1.14.0"),
        "the process identity is still present in the process cache",
    ),
    conditional(
        "User",
        Some("1.14.0"),
        "runtime BTF resolves effective credentials and the kernel read succeeds",
    ),
    conditional(
        "CgroupPath",
        Some("1.14.0"),
        "the host mounts cgroup2 and the cgroup still exists when the event is enriched",
    ),
    conditional(
        "ContainerId",
        Some("1.14.0"),
        "the cgroup path names a recognized container layout",
    ),
    conditional(
        "ContainerRuntime",
        Some("1.14.0"),
        "ContainerId is present and its cgroup layout names the runtime",
    ),
    never("Hashes", Some("1.14.0"), MODULE_NOT_RESOLVED),
    never("Imphash", Some("1.14.0"), MODULE_NOT_RESOLVED),
    never("Signed", Some("1.14.0"), MODULE_NOT_RESOLVED),
    never("Signature", Some("1.14.0"), MODULE_NOT_RESOLVED),
    never("SignatureStatus", Some("1.14.0"), MODULE_NOT_RESOLVED),
];

const LINUX_ACCESS_SOURCE: &str =
    "security_ptrace_access_check in attach mode, and security_ptrace_traceme";
const ACCESS_CACHED: &str = "the process identity is still present in the process cache";
const LINUX_PROCESS_ACCESS: &[FieldContract] = &[
    always("SourceProcessId", Some("1.14.0")),
    always("TargetProcessId", Some("1.14.0")),
    always("ReturnCode", Some("1.14.0")),
    always("AccessOutcome", Some("1.14.0")),
    conditional(
        "DesiredAccess",
        Some("1.14.0"),
        "the operation has a hook of its own; a 32-bit system call on x86-64 has none",
    ),
    conditional("SourceImage", Some("1.14.0"), ACCESS_CACHED),
    conditional("TargetImage", Some("1.14.0"), ACCESS_CACHED),
    conditional(
        "SourceUser",
        Some("1.14.0"),
        "runtime BTF resolves effective credentials, or the process cache has a user",
    ),
    conditional(
        "TargetUser",
        Some("1.14.0"),
        "the process cache has a user for the target; it is the one the target started with",
    ),
    never(
        "GrantedAccess",
        Some("1.14.0"),
        "Linux has no access mask; `DesiredAccess` names the operation",
    ),
    never(
        "CallTrace",
        Some("1.14.0"),
        "the hook does not collect a call stack",
    ),
];

const AUTH_PROGRAM: &str = "journald recorded `SYSLOG_IDENTIFIER` or `_COMM`";
const AUTH_IMAGE: &str =
    "journald read `/proc/<pid>/exe` before the sender exited; it does so on receipt";
const AUTH_SOURCE_IP: &str = "the line names a literal IP address; a host name (sshd `UseDNS yes`, PAM `rhost`) is in `SourceHostname` instead";
const AUTH_SOURCE_HOSTNAME: &str =
    "the line names a host name rather than an IP address, such as with sshd `UseDNS yes`";
const AUTH_NO_SOURCE: &str = "the line names no remote address";
const AUTH_NO_OUTCOME: &str =
    "the line reports no authentication outcome: a session boundary or an unparsed line";
const AUTH_SUDO_KEYS: &str = "the sudo line is unambiguous: the working directory and command are the caller's text, so a line in which a key appears twice or the command imitates a key leaves every key field absent";

/// Fields every trusted auth log record carries.
macro_rules! auth_common {
    ($($field:expr),* $(,)?) => {
        &[
            always("Message", SINCE_AUTH_LOG),
            conditional("Program", SINCE_AUTH_LOG, AUTH_PROGRAM),
            conditional("Image", SINCE_AUTH_LOG, AUTH_IMAGE),
            always("ProcessId", SINCE_AUTH_LOG),
            $($field,)*
        ]
    };
}

const AUTH_OTHER: &[FieldContract] = auth_common!(
    never("Outcome", SINCE_AUTH_LOG, AUTH_NO_OUTCOME),
    never(
        "TargetUserName",
        SINCE_AUTH_LOG,
        "no parser claimed the line; match its text through `Message`"
    ),
);
const AUTH_SSH_ACCEPTED: &[FieldContract] = auth_common!(
    always_value("Outcome", SINCE_AUTH_LOG, "success"),
    always_value("Service", SINCE_AUTH_LOG, "sshd"),
    always("TargetUserName", SINCE_AUTH_LOG),
    always("AuthenticationMethod", SINCE_AUTH_LOG),
    conditional("SourceIp", SINCE_AUTH_LOG, AUTH_SOURCE_IP),
    conditional("SourceHostname", SINCE_AUTH_LOG, AUTH_SOURCE_HOSTNAME),
    always("SourcePort", SINCE_AUTH_LOG),
    conditional(
        "KeyType",
        SINCE_AUTH_LOG,
        "the login used a public key or certificate"
    ),
    conditional(
        "KeyFingerprint",
        SINCE_AUTH_LOG,
        "the login used a public key or certificate"
    ),
);
const AUTH_SSH_FAILED: &[FieldContract] = auth_common!(
    always_value("Outcome", SINCE_AUTH_LOG, "failure"),
    always_value("Service", SINCE_AUTH_LOG, "sshd"),
    always("TargetUserName", SINCE_AUTH_LOG),
    always("AuthenticationMethod", SINCE_AUTH_LOG),
    conditional_values(
        "InvalidUser",
        SINCE_AUTH_LOG,
        &["true"],
        "the account does not exist"
    ),
    conditional("SourceIp", SINCE_AUTH_LOG, AUTH_SOURCE_IP),
    conditional("SourceHostname", SINCE_AUTH_LOG, AUTH_SOURCE_HOSTNAME),
    always("SourcePort", SINCE_AUTH_LOG),
);
const AUTH_SSH_INVALID_USER: &[FieldContract] = auth_common!(
    always_value("Outcome", SINCE_AUTH_LOG, "failure"),
    always_value("Service", SINCE_AUTH_LOG, "sshd"),
    always("TargetUserName", SINCE_AUTH_LOG),
    always_value("InvalidUser", SINCE_AUTH_LOG, "true"),
    conditional("SourceIp", SINCE_AUTH_LOG, AUTH_SOURCE_IP),
    conditional("SourceHostname", SINCE_AUTH_LOG, AUTH_SOURCE_HOSTNAME),
    always("SourcePort", SINCE_AUTH_LOG),
);
const AUTH_PAM_FAILURE: &[FieldContract] = auth_common!(
    always_value("Outcome", SINCE_AUTH_LOG, "failure"),
    always("Service", SINCE_AUTH_LOG),
    conditional(
        "TargetUserName",
        SINCE_AUTH_LOG,
        "pam_unix names the account (`user=`) only when it exists"
    ),
    conditional(
        "SubjectUserName",
        SINCE_AUTH_LOG,
        "the PAM caller set a requesting user (`ruser=`), as sudo and su do"
    ),
    conditional(
        "SubjectUserId",
        SINCE_AUTH_LOG,
        "pam_unix printed the caller's `uid=`"
    ),
    conditional(
        "Terminal",
        SINCE_AUTH_LOG,
        "the PAM caller set a terminal (`tty=`)"
    ),
    conditional("SourceIp", SINCE_AUTH_LOG, AUTH_SOURCE_IP),
    conditional("SourceHostname", SINCE_AUTH_LOG, AUTH_SOURCE_HOSTNAME),
);
const AUTH_PAM_SESSION_OPENED: &[FieldContract] = auth_common!(
    never("Outcome", SINCE_AUTH_LOG, AUTH_NO_OUTCOME),
    always("Service", SINCE_AUTH_LOG),
    always("TargetUserName", SINCE_AUTH_LOG),
    always("TargetUserId", SINCE_AUTH_LOG),
    conditional(
        "SubjectUserName",
        SINCE_AUTH_LOG,
        "the opening process has a login name; pam_unix prints `by (uid=1001)` when it has none"
    ),
    always("SubjectUserId", SINCE_AUTH_LOG),
    never("SourceIp", SINCE_AUTH_LOG, AUTH_NO_SOURCE),
);
const AUTH_PAM_SESSION_CLOSED: &[FieldContract] = auth_common!(
    never("Outcome", SINCE_AUTH_LOG, AUTH_NO_OUTCOME),
    always("Service", SINCE_AUTH_LOG),
    always("TargetUserName", SINCE_AUTH_LOG),
    never(
        "TargetUserId",
        SINCE_AUTH_LOG,
        "pam_unix names only the user when a session closes"
    ),
    never("SourceIp", SINCE_AUTH_LOG, AUTH_NO_SOURCE),
);
macro_rules! auth_sudo {
    ($outcome:literal $(, $field:expr)* $(,)?) => {
        auth_common!(
            always_value("Outcome", SINCE_AUTH_LOG, $outcome),
            always_value("Service", SINCE_AUTH_LOG, "sudo"),
            always("SubjectUserName", SINCE_AUTH_LOG),
            conditional("TargetUserName", SINCE_AUTH_LOG, AUTH_SUDO_KEYS),
            conditional("USER", SINCE_AUTH_LOG, AUTH_SUDO_KEYS),
            conditional("PWD", SINCE_AUTH_LOG, AUTH_SUDO_KEYS),
            conditional("COMMAND", SINCE_AUTH_LOG, AUTH_SUDO_KEYS),
            conditional(
                "TTY",
                SINCE_AUTH_LOG,
                "sudo ran on a terminal and the line is unambiguous"
            ),
            conditional(
                "GROUP",
                SINCE_AUTH_LOG,
                "the caller asked for a group (`-g`) and the line is unambiguous"
            ),
            conditional(
                "ENV",
                SINCE_AUTH_LOG,
                "the caller set environment variables and the line is unambiguous"
            ),
            never("SourceIp", SINCE_AUTH_LOG, AUTH_NO_SOURCE),
            $($field,)*
        )
    };
}
const AUTH_SUDO_COMMAND: &[FieldContract] = auth_sudo!("success");
const AUTH_SUDO_REFUSED: &[FieldContract] = auth_sudo!("failure", always("Reason", SINCE_AUTH_LOG));
macro_rules! auth_su {
    ($outcome:literal) => {
        auth_common!(
            always_value("Outcome", SINCE_AUTH_LOG, $outcome),
            always_value("Service", SINCE_AUTH_LOG, "su"),
            always("TargetUserName", SINCE_AUTH_LOG),
            always("SubjectUserName", SINCE_AUTH_LOG),
            always("Terminal", SINCE_AUTH_LOG),
            never("SourceIp", SINCE_AUTH_LOG, AUTH_NO_SOURCE),
        )
    };
}
const AUTH_SU_SUCCESS: &[FieldContract] = auth_su!("success");
const AUTH_SU_FAILED: &[FieldContract] = auth_su!("failure");

/// One auth log shape: a record kind written by one program family.
///
/// The program family rides in the event opcode, so it is the contract's
/// `source` and not its action.
macro_rules! auth_contract {
    ($kind:ident, $program:ident, $fields:ident) => {
        EventFieldContract {
            view: FieldViewName::SYSMON,
            platform: Platform::Linux,
            category: "auth_log",
            event_id: Some(crate::models::auth_log::AuthKind::$kind.event_id()),
            event_ids: &[],
            action: None,
            provider: crate::models::auth_log::PROVIDER,
            source: crate::models::auth_log::Program::$program.contract_source(),
            fields: $fields,
        }
    };
}

const LINUX_TLS: &[FieldContract] = &[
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
    conditional("TlsCertSubject", SINCE_NETWORK_INSPECTION, TLS_CERTIFICATE),
    conditional("TlsCertKeyCurve", SINCE_NETWORK_INSPECTION, "the server certificate has an elliptic curve key, and TLS 1.2 or older was negotiated"),
    always("Initiated", SINCE_NETWORK_INSPECTION),
    always("ProcessId", SINCE_NETWORK_INSPECTION),
    conditional(
        "Image",
        SINCE_NETWORK_INSPECTION,
        "derived from the process cache",
    ),
    conditional(
        "User",
        SINCE_NETWORK_INSPECTION,
        "the effective UID can be read from task credentials",
    ),
];
const LINUX_SSH: &[FieldContract] = &[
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
    always("Initiated", SINCE_NETWORK_INSPECTION),
    always("ProcessId", SINCE_NETWORK_INSPECTION),
    conditional(
        "Image",
        SINCE_NETWORK_INSPECTION,
        "derived from the process cache",
    ),
    conditional(
        "User",
        SINCE_NETWORK_INSPECTION,
        "the effective UID can be read from task credentials",
    ),
];

const LINUX_DNS: &[FieldContract] = &[
    conditional(
        "QueryTruncated",
        SINCE_DNS_TRUNCATION,
        "the message was longer than the sensor's 512-byte capture and ended inside the name",
    ),
    always("RecordType", SINCE_BASELINE),
    always("ProcessId", SINCE_BASELINE),
    conditional(
        "QueryName",
        SINCE_BASELINE,
        "the DNS question can be parsed",
    ),
    conditional(
        "QueryRegisteredDomain",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the public-suffix registered domain of QueryName; absent for a bare suffix or an unlisted suffix; absent when the question cannot be parsed, which drops names with a label over 63 bytes; absent when QueryTruncated is true",
    ),
    conditional(
        "QueryLabelCount",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the label count of QueryName; absent when the question cannot be parsed, which drops names with a label over 63 bytes; absent when QueryTruncated is true",
    ),
    conditional(
        "QueryLongestLabel",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the longest label length of QueryName in bytes; absent when the question cannot be parsed, which drops names with a label over 63 bytes; absent when QueryTruncated is true",
    ),
    conditional(
        "QueryNameLength",
        SINCE_DNS_DERIVED,
        "derived read-only from QueryName: the length of QueryName in bytes; absent when the question cannot be parsed, which drops names with a label over 63 bytes; absent when QueryTruncated is true",
    ),
    conditional(
        "QueryResults",
        SINCE_DNS_RESPONSES,
        "the event is a response carrying A, AAAA, or CNAME answers",
    ),
    conditional(
        "Image",
        SINCE_BASELINE,
        "the process identity is still present in the process cache",
    ),
    conditional(
        "QueryStatus",
        SINCE_DNS_RESPONSES,
        "the event is a response; the value is the DNS RCODE",
    ),
];

/// The auditd view (#321). Linux eBPF telemetry stands for the audit records
/// auditd would write; nothing here is read from auditd.
const SINCE_AUDITD_VIEW: Option<&str> = Some("1.11.0");

const AUDIT_NO_KEY: &str = "an audit key is a label an operator configures on an audit rule; it is not a fact about the event, so the view never manufactures one";
const AUDIT_NO_UNIT: &str =
    "no Rustinel sensor produces service start or stop records, which carry `unit`";
const AUDIT_ARGV: &str = "the kernel argv snapshot joined this exec and holds that many arguments; capture stops at 32 arguments, 128 bytes each and 512 bytes in all";

macro_rules! audit_argv {
    ($index:literal) => {
        conditional(concat!("a", $index), SINCE_AUDITD_VIEW, AUDIT_ARGV)
    };
}

const AUDITD_PROCESS: &[FieldContract] = &[
    always_values(
        "type",
        SINCE_AUDITD_VIEW,
        &["SYSCALL", "EXECVE", "PATH"],
    ),
    conditional_values(
        "SYSCALL",
        SINCE_AUDITD_VIEW,
        &["execve", "execveat"],
        "the argv snapshot taken at syscall entry named the entry point; absent when no snapshot was joined",
    ),
    audit_argv!("0"),
    audit_argv!("1"),
    audit_argv!("2"),
    audit_argv!("3"),
    audit_argv!("4"),
    audit_argv!("5"),
    audit_argv!("6"),
    audit_argv!("7"),
    conditional(
        "comm",
        SINCE_AUDITD_VIEW,
        "the kernel supplied a non-empty task name",
    ),
    conditional(
        "euid",
        SINCE_AUDITD_VIEW,
        "runtime BTF resolves effective credentials and the kernel read succeeds",
    ),
    always("exe", SINCE_AUDITD_VIEW),
    always("name", SINCE_AUDITD_VIEW),
    never(
        "nametype",
        SINCE_AUDITD_VIEW,
        "exec telemetry does not model per-path name types",
    ),
    never("key", SINCE_AUDITD_VIEW, AUDIT_NO_KEY),
    never("unit", SINCE_AUDITD_VIEW, AUDIT_NO_UNIT),
];

macro_rules! auditd_file_fields {
    ($name:ident, $nametype:expr) => {
        const $name: &[FieldContract] = &[
            always_values("type", SINCE_AUDITD_VIEW, &["SYSCALL", "PATH"]),
            never(
                "SYSCALL",
                SINCE_AUDITD_VIEW,
                "the eBPF file probes do not retain which syscall produced the event",
            ),
            never(
                "a0",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            never(
                "a1",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            never(
                "a2",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            never(
                "a3",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            never(
                "a4",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            never(
                "a5",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            never(
                "a6",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            never(
                "a7",
                SINCE_AUDITD_VIEW,
                "raw syscall arguments are not captured for file events",
            ),
            conditional(
                "comm",
                SINCE_AUDITD_VIEW,
                "the process is still present in the process cache",
            ),
            conditional(
                "euid",
                SINCE_AUDITD_VIEW,
                "runtime BTF resolves effective credentials and the kernel read succeeds",
            ),
            conditional(
                "exe",
                SINCE_AUDITD_VIEW,
                "the process identity is still present in the process cache",
            ),
            always("name", SINCE_AUDITD_VIEW),
            always_values("nametype", SINCE_AUDITD_VIEW, $nametype),
            never("key", SINCE_AUDITD_VIEW, AUDIT_NO_KEY),
            never("unit", SINCE_AUDITD_VIEW, AUDIT_NO_UNIT),
        ];
    };
}

auditd_file_fields!(AUDITD_FILE_CREATE, &["CREATE"]);
auditd_file_fields!(AUDITD_FILE_MODIFY, &["NORMAL"]);
auditd_file_fields!(AUDITD_FILE_DELETE, &["DELETE"]);
auditd_file_fields!(AUDITD_FILE_RENAME, &["DELETE", "CREATE"]);

macro_rules! auditd_contract {
    ($category:literal, $event:expr, $action:ident, $source:expr, $fields:ident) => {
        EventFieldContract {
            view: FieldViewName::AUDITD,
            platform: Platform::Linux,
            category: $category,
            event_id: $event,
            event_ids: &[],
            action: Some(SensorAction::$action),
            provider: "ebpf",
            source: $source,
            fields: $fields,
        }
    };
}

pub(super) const CONTRACTS: &[EventFieldContract] = &[
    contract!(
        Linux,
        "process_creation",
        Some(1),
        Start,
        "ebpf",
        "execve tracepoints",
        LINUX_PROCESS
    ),
    contract!(
        Linux,
        "network_connection",
        Some(3),
        Connect,
        "ebpf",
        "socket fexit or connect tracepoints (IA32 TCP connect observed on x86-64)",
        LINUX_NETWORK
    ),
    contract!(
        Linux,
        "network_connection",
        Some(3),
        Listen,
        "ebpf",
        "inet_listen fexit with runtime BTF",
        LINUX_LISTEN
    ),
    contract!(
        Linux,
        "network_connection",
        Some(3),
        UdpSend,
        "ebpf",
        "udp_sendmsg or udpv6_sendmsg fexit with runtime BTF",
        LINUX_UDP_SEND
    ),
    contract!(
        Linux,
        "network_connection",
        Some(3),
        RawSocket,
        "ebpf",
        "socket syscall tracepoints",
        LINUX_RAW_SOCKET
    ),
    contract!(
        Linux,
        "file_event",
        None,
        Create,
        "ebpf",
        LINUX_FILE_SOURCE,
        LINUX_FILE
    ),
    contract!(
        Linux,
        "file_event",
        None,
        Modify,
        "ebpf",
        LINUX_FILE_SOURCE,
        LINUX_FILE
    ),
    contract!(
        Linux,
        "file_event",
        None,
        Delete,
        "ebpf",
        LINUX_FILE_SOURCE,
        LINUX_FILE
    ),
    contract!(
        Linux,
        "file_event",
        None,
        Rename,
        "ebpf",
        LINUX_FILE_SOURCE,
        LINUX_FILE
    ),
    contract!(
        Linux,
        "dns_query",
        Some(22),
        Query,
        "ebpf",
        "DNS socket syscall hooks (the tested IA32 DNS exchange produced no DNS event)",
        LINUX_DNS
    ),
    contract!(
        Linux,
        "driver_load",
        Some(6),
        Load,
        "ebpf",
        LINUX_MODULE_SOURCE,
        LINUX_DRIVER_LOAD
    ),
    contract!(
        Linux,
        "process_access",
        Some(10),
        Access,
        "ebpf",
        LINUX_ACCESS_SOURCE,
        LINUX_PROCESS_ACCESS
    ),
    auth_contract!(Other, Other, AUTH_OTHER),
    auth_contract!(Other, Sshd, AUTH_OTHER),
    auth_contract!(Other, Sudo, AUTH_OTHER),
    auth_contract!(Other, Su, AUTH_OTHER),
    auth_contract!(SshAccepted, Sshd, AUTH_SSH_ACCEPTED),
    auth_contract!(SshFailed, Sshd, AUTH_SSH_FAILED),
    auth_contract!(SshInvalidUser, Sshd, AUTH_SSH_INVALID_USER),
    // PAM modules log through whichever program called them.
    auth_contract!(PamAuthFailure, Other, AUTH_PAM_FAILURE),
    auth_contract!(PamAuthFailure, Sshd, AUTH_PAM_FAILURE),
    auth_contract!(PamAuthFailure, Sudo, AUTH_PAM_FAILURE),
    auth_contract!(PamAuthFailure, Su, AUTH_PAM_FAILURE),
    auth_contract!(PamSessionOpened, Other, AUTH_PAM_SESSION_OPENED),
    auth_contract!(PamSessionOpened, Sshd, AUTH_PAM_SESSION_OPENED),
    auth_contract!(PamSessionOpened, Sudo, AUTH_PAM_SESSION_OPENED),
    auth_contract!(PamSessionOpened, Su, AUTH_PAM_SESSION_OPENED),
    auth_contract!(PamSessionClosed, Other, AUTH_PAM_SESSION_CLOSED),
    auth_contract!(PamSessionClosed, Sshd, AUTH_PAM_SESSION_CLOSED),
    auth_contract!(PamSessionClosed, Sudo, AUTH_PAM_SESSION_CLOSED),
    auth_contract!(PamSessionClosed, Su, AUTH_PAM_SESSION_CLOSED),
    auth_contract!(SudoCommand, Sudo, AUTH_SUDO_COMMAND),
    auth_contract!(SudoRefused, Sudo, AUTH_SUDO_REFUSED),
    auth_contract!(SuSuccess, Su, AUTH_SU_SUCCESS),
    auth_contract!(SuFailed, Su, AUTH_SU_FAILED),
    auditd_contract!(
        "process_creation",
        Some(1),
        Start,
        "execve tracepoints (IA32 CommandLine observed on x86-64)",
        AUDITD_PROCESS
    ),
    auditd_contract!(
        "file_event",
        None,
        Create,
        LINUX_FILE_SOURCE,
        AUDITD_FILE_CREATE
    ),
    auditd_contract!(
        "file_event",
        None,
        Modify,
        LINUX_FILE_SOURCE,
        AUDITD_FILE_MODIFY
    ),
    auditd_contract!(
        "file_event",
        None,
        Delete,
        LINUX_FILE_SOURCE,
        AUDITD_FILE_DELETE
    ),
    auditd_contract!(
        "file_event",
        None,
        Rename,
        LINUX_FILE_SOURCE,
        AUDITD_FILE_RENAME
    ),
    contract!(
        Linux,
        "tls_handshake",
        None,
        Access,
        "ebpf",
        "tcp_sendmsg and tcp_recvmsg",
        LINUX_TLS
    ),
    contract!(
        Linux,
        "ssh_handshake",
        None,
        Access,
        "ebpf",
        "tcp_sendmsg and tcp_recvmsg",
        LINUX_SSH
    ),
    capture_contract!(Linux, "tls_handshake", None, Access, TLS_HANDSHAKE),
    capture_contract!(Linux, "ssh_handshake", None, Access, SSH_HANDSHAKE),
    capture_contract!(Linux, "network_connection", Some(3), Connect, CAPTURE_HTTP),
    capture_contract!(Linux, "dns_query", Some(22), Query, CAPTURE_DNS),
];
