# Limitations

What Rustinel cannot see or do.
Fields each platform never fills are listed in [Field availability](field-availability.md).

!!! warning "Silent misses"

    Items marked **Silent** make a rule quietly not fire, with no error.
    Check them before relying on a detection.

## Scope

- **Detection, not protection.**
  No anti-tamper, pre-execution blocking, or quarantine, and response happens after the fact.
  See [Security model](security.md#scope).
- **Written-file scanning depends on sensor identity.**
  A file event without object identity is skipped and counted rather than opened by path alone.
  Windows reads the identity from the path milliseconds after the event, so a file replaced within that gap is not detected as a replacement, and files on network volumes are not scanned.
  Windows cache flushes by the System process do not queue a second scan, so content written only through a memory-mapped view after the settle delay is not rescanned.
  Unsupported extensions without a recognized file signature are not scanned.
  Memory scanning is optional and needs privileges.
- **Memory-only and living-off-the-land activity** leaves little telemetry.
- **Out of scope by decision.**
  Other platforms, cross-host correlation, software inventory, vulnerability exposure, and blocking are boundaries, see [Not in scope](coverage.md#not-in-scope).

## Detection engine

- **Silent: rules without a collector.**
  A rule for a logsource the platform does not collect loads and never fires, see [Platform coverage](coverage.md).
- **Silent: fields never filled.**
  A rule that needs a field listed in [Field availability](field-availability.md) never matches.
  `rustinel sigma doctor` reports the affected rule and field, while respecting alternatives and negation in the rule condition.
- **Unsupported modifiers reject the rule.**
  The rule is dropped at load and reported, never partly applied.
- **One Sigma alert per event by default.**
  When several rules match an event, only the highest severity one is reported, unless `scanner.sigma_match_mode = "all"`.
  Correlation alerts are added separately.
- **Correlation state resets on reload.**
  Open windows are forgotten when Sigma rules reload.

## Pipeline

- **Events are dropped under bursts.**
  Queues shed events instead of blocking the sensor.
  Drops are counted, see [Telemetry loss](telemetry-loss.md), but there is no sampling or prioritization.
- **Written-file scans can be shed under pressure.**
  Written files use an 8,192-job queue and a separate 8,192-entry settle table (250 ms settle window).
  When full, new files are not scanned by YARA or hash IOCs and are counted under `artifact_resolver.written_file_dropped`.
  Base file telemetry and Sigma evaluation still run, and `rustinel doctor` reports shed scans as a detection gap.

## Windows

- **`Hashes`, `Imphash`, `Signed`, `Signature`, and `SignatureStatus` arrive after the event.**
  Rules on them run up to 2 seconds later, read the file as it is then, and cannot match in replay.
  Signature fields are absent, not `false`, when verification did not finish, for files in an AppX or MSIX package that the signed block map does not list, and revocation is not checked.
  See [Deferred pass](detection.md#deferred-pass).
- **Command lines can be missing or cut.**
  The ETW source cuts command lines at 1,024 characters.
  Rustinel reads the full value from the live process when it still exists and marks it `derived`.
  A process that exits first keeps the short value, or none.
- **Silent: registry paths are NT paths.**
  `TargetObject` starts with `\REGISTRY\MACHINE\...`, never `HKLM\...`, so `startswith: 'HKLM'` does not match.
- **Some registry and file writes have no path.**
  They are dropped and counted (`registry_path_resolution`, `file_path_attribution`).
  Writes by protected system processes are the usual cause.
- **Silent: registry value data relies on an undocumented ETW option.**
  If a Windows update removes it, `Details` is empty and a warning is logged at startup.
  Binary values appear as `Binary Data`.
- **Windows updates can change ETW event layouts.**
  Records that no longer decode are counted as `etw_decode`.
- **Extreme process bursts can overflow ETW buffers.**
  The loss is logged as a warning, and a recording made during it is marked incomplete.
- **Silent: Security events need audit policy.**
  Windows audits logons, account and group changes, and audit policy changes by default, but not scheduled tasks, registry values, credential validation, or the filtering platform.
  See [Windows host logging](windows-logging.md).
- **Silent: only the Security event IDs listed in [Windows Security events](windows-security-events.md) are collected.**
  Rules for other IDs never match.
- **Silent: connection audit events are off by default.**
  5156, 5157, and 5152 are read only with `windows.security_filtering_platform_connections = true`.
  Security 5156 auditing is evaluated separately under `service: security` and is not represented as native ETW network coverage.
- **Windows UDP flow telemetry is bounded and excludes `Initiated`.**
  `Microsoft-Windows-Kernel-Network` emits IPv4 (42, 43) and IPv6 (58, 59) UDP sends and receives as `network-udp-send` and `network-udp-receive` with `Protocol: udp`, leaving `Initiated` absent.
  Repeated datagrams for the same direction, PID, peer IP, and port are deduplicated for 10 seconds, novel flows are capped at 128 events per second, and tracked flow state is capped at 4,096 entries (`windows_udp_flows` in telemetry).
  `ProcessId` uses only the payload `PID` property and stays absent when the provider reports no valid owning PID rather than falling back to the ETW header PID.
  UDP DNS traffic overlaps with `Microsoft-Windows-DNS-Client` (`dns_query`) telemetry.
- **Silent: domain controller audit events are off by default.**
  4768, 4769, 4662, 4742, 4661, 4673, 5137, and 5141 are read only with `windows.security_domain_controller_events = true`.
- **Silent: WMI event IDs are not Sysmon's.**
  `wmi_event` rules that select on `EventID` never match.
  Permanent subscription bindings emit native 5861 events under `service: wmi`.
  Existing subscriptions are not enumerated at startup, and removing a binding does not emit another 5861 event.
- **PowerShell:** script blocks (4104) cover Windows PowerShell 5.1 and PowerShell 7 on Windows, with [separate logging policies](windows-logging.md#powershell-script-block-logging).
  Long script blocks are evaluated one fragment at a time.
  Module logging (4103) covers both engines, needs [module logging policy](windows-logging.md#powershell-module-logging), and emits text in the host's language.
  Classic engine starts include version 2 through event 400.
- **Process access is opt-in** with `windows.etw_process_access = true`.
  Kernel-Audit-API-Calls event 5 records OpenProcess attempts, including failures.
  Source and target images and users depend on the matching process lifetime being present in the cache.
  An invalid target has no target PID or image.
  Collection requires an elevated real-time ETW session.
  Provider availability across supported Windows builds and session modes is still being validated.
- **No telemetry** for named pipes, process tampering, or network data volume, and not yet for file reads.
  Named pipes and process tampering need a kernel driver.
  The rest are planned, see [Platform coverage](coverage.md#telemetry-that-is-missing).
- **Injection needs a driver or a protected process.**
  APC injection, remote memory writes, and the true `GrantedAccess` of a process handle come from the Threat Intelligence provider, which only a protected process light can consume.
  Rustinel ships no driver and does not run as one, so these stay out of reach.
- **`IntegrityLevel`** exists on process start events only.

## Linux

- **Kernel 5.8 or later.**
  Many restricted containers cannot load eBPF.
- **No telemetry** for library loads or file timestamp changes (`file_change`).
  Sensitive file reads are planned, see [Platform coverage](coverage.md#telemetry-that-is-missing).

### Processes and artifacts

- **Long values are cut.**
  `ExecPath` at 255 bytes, `CommandLine` at 512 bytes, 32 arguments, or 127 bytes per argument, and file paths at 511 bytes.
  Cutting removes the end, which is what `|endswith` and extension indicators match, see [Fields](sigma.md#fields).
- **`Image` can fall back to the invoked path.**
  Kernel resolution of the executed file needs BTF, a path of at most 511 bytes and about 60 directories, and a file reachable from a mount namespace.
  Otherwise `Image` falls back to the `execve()` path (which can be relative) and `ImageSource` is `execve`.
- **Silent: script and symlink paths do not match `Image`, and running a script does not scan the script.**
  `Image` names the interpreter or symlink target, so match scripts and symlinks via [`ExecPath`](linux-process-fields.md).
  YARA and hash indicators scan the executed interpreter; scripts are scanned when [written](detection.md#yara), and path indicators still match them through `ExecPath`.
- **Fallback and process artifact scans depend on live `/proc` state.**
  YARA and hash scans can miss a process that exits before resolution or whose `/proc` entries are unreadable (counted in [doctor](doctor.md)).
  When `Image` falls back to a script or symlink path, identity is snapshotted at resolution (using live `/proc/<pid>/cwd` for relative paths), so a file or working-directory change before resolution can alter or skip the scan.
- **Process identity fields need BTF**, and parent identity is derived for `CLONE_PARENT` or absent for processes running before startup.
  Without BTF, `User` and related fields are empty and `doctor` warns with `linux_task_<field>`.
- **A process that rewrites its own arguments reports the originals.**

### Files and kernel hooks

- **Kernel module loads are reported when the module's code is about to run.**
  A load the kernel refuses, such as one with a rejected signature, produces no event, and a module whose own init function then fails is still reported.
  Unloads and modules loaded before Rustinel started are not reported.
- **A module loaded from memory has no path.**
  `init_module` passes the module as bytes, so `ImageLoaded` is absent and `ModuleSource` is `memory`; match `ModuleName`.
  This is not suspicious by itself: `modprobe` also loads compressed modules this way when it has to decompress them itself.
  A module loaded from a memfd has `ModuleSource` `memfd` and the memfd's name, such as `memfd:x`, in `ImageLoaded`.
- **`ImageLoaded` is the path in the loader's mount namespace**, and the module file is not hashed or scanned at load.
- **Process access is normal for debuggers.**
  `gdb`, `strace`, crash handlers and profilers do what an injector does, so rules need to exclude them by `SourceImage`.
  Repeats of the same access are reported once a minute, because `strace` reads its target's memory on nearly every system call.
- **Some process access is not reported.**
  The kernel refuses a caller without the right user or capabilities before the hook runs, so those attempts leave no event.
  Read-level access, such as `/proc/<pid>/maps`, is not reported either.
  What a tracer does after it attached, such as writing registers, is not reported separately.
  The agent's own accesses are left out.
  Access to the agent is reported like any other, and also raises an `agent::tamper::ptrace_access` alert.
  Without BTF there are no process access events.
- **Silent: `io_uring` file operations have no file event.**
  File-based Sigma rules, file IOC path matching, and written-file YARA scanning miss them.
  When the submission tracepoint is available, eBPF telemetry counts submissions by process (all opcodes, no path or result); socket hooks still capture `io_uring` network connections.
- **Silent: IA32 file operations can be absent from path-bearing file telemetry.**
  On x86-64 kernels with IA32 emulation, BTF, and the raw syscall exit tracepoint, eBPF telemetry counts successful IA32 file syscalls by process (including read-only opens, without paths or identity).
  Live x86-64 validation captured IA32 TCP connections and exec arguments, but not IA32 DNS.
- **Some stable kernels run syscall hooks on CPU 0 only.**
  Ubuntu `7.0.0-38` and 7.1.y kernels from 7.1.6 skip syscall tracepoint eBPF programs that copy user memory on CPUs without a perf event.
  Rustinel opens a perf event per online CPU; if that fails (for example at the open-file limit), `doctor` reports `(per-CPU)` under `linux_ebpf_file_capability` and uncovered or later-online CPUs are missed until restart.
- **File object identity needs BTF.**
  Without it, file events keep syscall paths and success checks, but inode and device identity are unavailable and `doctor` reports `file_identity` unavailable.
- **File events whose path cannot be rebuilt are dropped** and counted as `unresolved_file_events`.
  `..` is collapsed as text without following symlinks.
- **A new link is a file creation**, so `file_event` rules match it.
  `systemctl enable` creates links in the folders that systemd persistence rules watch; use `LinkType` and `LinkTarget` to tell them apart.
  Hard links report the real path of both names, and symbolic links the real path of the link; the target of a symbolic link is the text stored in it, made absolute.
  Without BTF or `CONFIG_SECURITY_PATH`, or when a path is too deep or long to resolve in the kernel, the names given to the system call are used instead.
  `LinkTarget` is absent when the target is longer than 511 bytes, cannot be resolved, or would only name an open file through `/proc`.
  Links are not scanned again, because their content is not new.
- **Renaming a symbolic link reports `LinkType`, and `LinkTarget` if Rustinel saw the link being made.**
  `ln -sf` over an existing file does this: it makes the link under a temporary name, then renames it.
  The last 4,096 links are remembered; a restart forgets them.
  Without BTF, a renamed link has neither field.
- **Giving a name to an unnamed `O_TMPFILE` file is a file creation without link fields**, and the file is scanned.
  Without BTF or `CONFIG_SECURITY_PATH` it cannot be told from a hard link, so it is reported as one and not scanned.
- **Silent: stale directory descriptors.**
  Paths relative to a directory descriptor opened before Rustinel started, duplicated, inherited, or opened without `O_DIRECTORY` are resolved via `/proc` shortly after; if the descriptor was reused by then, the path can be wrong.

### Network and DNS

- **Silent: network source fields need BTF.**
  Without kernel BTF, only outgoing connections are seen, and `SourceIp`, `SourcePort`, and `Protocol` are empty (`doctor` warns with `linux_ebpf_network_tuple_capability`).
- **Loopback connections and failed connects are not reported.**
  A connect still in progress is reported and not retracted if it later fails.
- **Listen and unconnected UDP send events depend on runtime BTF and socket hooks.**
  IPv4/IPv6 listeners are reported once per socket lifetime (including loopback and wildcard binds).
  Unconnected UDP sends report the first send per process and remote endpoint per 10-second window (up to 128 events/s shared); raw and packet socket creation works without BTF.
- **DNS:** plain DNS on port 53 (UDP or TCP), decoding A, AAAA, and CNAME answers within the first 512 bytes.
  Sockets connected before startup are missed until reopened, and without BTF `write`/`read` DNS (such as pure-Go resolvers) is missed.
  `RecordType` is `OTHER` outside A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, and ANY; `QueryStatus` is the DNS response code (`0`, `3`, etc.).
- **DNS over TCP** requires the message and two-byte length in one buffer (or the two `sendmsg` buffers BIND and `dig` use).
  `writev` resolvers such as glibc are missed for queries (responses are still captured), and fragmented stream reads are not reassembled.
- **Silent: DNS over TLS and HTTPS are not visible.**
  Port 853 is not watched, and DoH looks like ordinary HTTPS.
- **Names are kept up to the 512-byte capture limit** (well above the 253-character RFC limit).
  Longer names are truncated with `QueryTruncated: true` and no `RecordType`; only the first `iovec` of a datagram (or first two for TCP queries) is read.

### Containers and authentication

- **Container context is on process start events only**, and requires cgroup v2.
  File, network, and DNS events carry no `ContainerId`, and cgroup v1 hosts report empty container fields.
- **Silent: unrecognized container layouts look like host processes.**
  Docker, containerd, CRI-O, Podman, and LXC are recognized; other runtimes (such as systemd-nspawn) report `CgroupPath` with no `ContainerId`.
- **Container attribution uses cgroup path only** (no runtime socket queries, so no container name, image, or labels).
  `nsenter` without a cgroup change keeps the caller's attribution, and a container removed before enrichment stays unresolved rather than misattributed to the host.
- **Authentication events need systemd-journald.**
  Hosts logging only through rsyslog files have none; only `pam_unix` and sshd/sudo/su outcome lines are parsed (Ubuntu 26.04's `sudo-rs` logs no refusal, and sshd needs `LogLevel VERBOSE` for rejected public keys).
  See [Linux authentication events](linux-auth-log.md#what-is-not-covered).

## macOS

- **Only process and file events come from Endpoint Security.**
  No image load, script, WMI, service, or task equivalents, and no `file_change`.
- **Network and DNS come from packet capture.**
  They are matched to a process through a socket list refreshed every 250 ms, so short connections can stay unattributed.
- **UDP datagrams are bounded per 4-tuple and direction.**
  `/dev/bpf` emits `network-udp-send` and `network-udp-receive` events by matching packet endpoints against local interface addresses refreshed every 5 seconds.
  Repeated datagrams for the same direction and 4-tuple are deduplicated for 10 seconds before socket attribution runs, novel flows are capped at 128 events/s, and tracked flow state is bounded to 4,096 entries with FIFO eviction.
  Neighbor broadcast and multicast traffic whose source and destination do not match a local host address is ignored and counted under `unmatched_direction` in `macos_udp_flows`.
  Rate-limited novel flows are counted in `macos_udp_flows` and `doctor`.
- **Silent: `Initiated` is always absent.**
  A packet capture cannot tell who opened a connection, so rules on it never match.
- **New interfaces are picked up within 5 seconds.**
  Packets on an interface that comes up, such as a VPN, are missed until then.
  A packet seen on two interfaces can produce two events.
- **No reassembly.**
  IP fragments are not joined, and DNS over TCP must fit in one segment.
- **Silent: parent fields need an observed parent.**
  `ParentImage` and `ParentCommandLine` are empty unless Rustinel saw the parent's exec or found it running at startup, and has not evicted it.
- **Memory scanning is mostly unavailable.**
  It needs `task_for_pid`, which macOS denies to most callers.
  Denied scans return nothing.
- **Some processes cannot be killed.** macOS protects SIP processes even from root.
  The failure is logged.

## Handshakes and packet captures

These apply to [network inspection](detection.md#tls-and-ssh-handshakes) and when you [replay a packet capture](replay.md#replay-a-packet-capture).

- **Silent: TLS 1.3 hides everything after the server's hello.**
  Rules on `TlsCert*` fields see TLS 1.2 and older only, and the chosen application protocol is hidden too.
- **Certificates are read, not verified.**
  The chain and the signature are not checked, and a self-signed certificate is one whose subject and issuer are the same name.
- **`ServerName` is what the client claims.**
  With Encrypted Client Hello, it is the public outer name.
- **Silent: DTLS and STARTTLS produce no event, and QUIC/HTTP3 inspection covers ClientHello Initial packets only.**
  RFC 9001/9369 QUIC Initial packets yield `ServerName`, `TlsAlpn`, offered/key-share groups, and `Ja4` (`q...`) on packet captures, Linux eBPF, Windows PktMon, and macOS BPF, while QUIC ServerHello negotiation is not decoded.
- **A connection already open when reading started** has no handshake to read.
- **Only the start of each direction is read**: 16 KiB in a capture, and `network_inspection.max_inspect_bytes` live.

Live, on Linux (eBPF):

- **Silent: loopback connections are not read.**
- **Kernel BTF is required.**
  Without it, `doctor` reports `linux_ebpf_network_inspection_capability` and no handshake is read.
- **Silent: Multipath TCP connections are not read**, nor data a process sends without copying it from its own memory, such as `sendfile`.
- **A connection handed to another process** is attributed to the process that sent or received its first bytes.
- **Handshakes give way to other events.**
  Under a storm of connections they are delayed, then dropped and counted, before process and file events are.

Live, on Windows (`PktMon` ETW):

- **Single OS-wide `PktMon` filter state.**
  Rustinel configures the built-in Windows Packet Monitor (`pktmon start --etw --comp nics --pkt-size 0`) with no `.etl` file on disk.
  Running another `pktmon` session at the same time on the same host interferes with capture.
- **Silent: loopback connections are not captured.**
  Filtering to `--comp nics` keeps host overhead low but excludes local loopback traffic.
- **Process attribution differs by direction.**
  Outbound packets carry the kernel `EventHeader.ProcessId` synchronously from the ETW record; inbound server handshakes rely on best-effort flow attribution.
- **Requires Administrator privileges.**

Live, on macOS (`/dev/bpf`):

- **Expanded BPF capture while enabled.**
  Enabling `network_inspection` lifts the SYN+DNS-only BPF filter to inspect TCP handshake frames (up to 2,048 bytes per frame so full Ethernet frames and post-quantum `ClientHello` records are not cut at 1,500 bytes).
- **Best-effort process attribution.**
  Process identity is resolved from a bounded socket table refreshed every 250 ms, so very short-lived connections can remain unattributed.
- **No IP fragment reassembly.**

Cryptographic compliance rules:

- **NIST Dec-2026 safe-prime FFDH:** safe-prime finite-field Diffie-Hellman groups of 2,048 bits or more (all TLS 1.3 `ffdhe*` groups and SSH `diffie-hellman-group14+`) remain acceptable through 2028; only `< 2048`-bit DH and FIPS 186-type parameters are disallowed now.
- **Policy interpretations:** NIST explicitly lists curves under 384 bits (such as `P-256` and `Ed25519`), while standalone `X25519` and SSH algorithm mappings are Rustinel policy interpretations rather than explicitly named lines in the NIST transition tables.

In a packet capture:

- **Silent: only TLS and SSH over TCP, QUIC client hellos, HTTP/1.x, and DNS over UDP are read.**
  Cleartext HTTP/2 and DNS over TCP produce no event.
- **No process.**
  Packets do not name one, so `Image`, `ProcessId`, and `User` are never present.
- **Only the first HTTP request of a connection is read**, up to its `Host` header.
