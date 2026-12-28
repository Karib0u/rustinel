//! Event types the eBPF programs emit into ring buffers.
//!
//! Each type is `#[repr(C)]` and is declared here only; the kernel programs and
//! the userspace decoder both import it from this crate. Layout rules:
//! - No implicit padding (fields are naturally aligned; padding is explicit).
//! - Fixed-size arrays for strings (null-terminated, rest zeroed).
//! - All integer fields use explicit sizes (`u32`, `u16`, etc.).

/// Maximum bytes of argv captured in the kernel for one `execve`.
///
/// A power of two so the verifier can bound the write offset with a mask.
/// Anything past this is dropped and the event is flagged truncated; the
/// userspace loader then falls back to `/proc/<pid>/cmdline`.
pub const ARGV_CAPACITY: usize = 512;

/// Maximum bytes copied for a single argument, including its NUL terminator.
pub const ARGV_ARG_MAX: usize = 128;

/// Maximum number of argv entries walked. Bounds verifier complexity; argv
/// vectors longer than this are captured up to this point and flagged
/// truncated.
pub const ARGV_MAX_ARGS: usize = 32;

/// Scratch buffer capacity needed to stage an argv capture safely for the eBPF
/// verifier: [`ARGV_CAPACITY`] plus [`ARGV_ARG_MAX`] bytes of slack so any
/// masked offset in `0..ARGV_CAPACITY` has a full [`ARGV_ARG_MAX`]-byte write
/// window inside the map value.
pub const ARGV_SCRATCH_CAPACITY: usize = ARGV_CAPACITY + ARGV_ARG_MAX;

/// Bytes captured for the resolved executable path, including the NUL
/// terminator. A power of two so the verifier can bound the write offset with
/// a mask. A longer path is not emitted at all.
pub const PROCESS_IMAGE_CAPACITY: usize = 512;

/// Bytes captured for the path passed to `execve`, including the NUL
/// terminator. A longer path is cut and flagged.
pub const EXEC_PATH_CAPACITY: usize = 256;

/// `ProcessEvent::exec_flags`: the executed inode was read, so the other bits
/// are measurements. Without it they mean nothing.
pub const EXEC_FILE_MEASURED: u32 = 1 << 0;
/// The executed file is an anonymous `memfd_create` file.
pub const EXEC_FILE_MEMFD: u32 = 1 << 1;
/// The executed file has no name on any filesystem (`i_nlink == 0`).
pub const EXEC_FILE_UNLINKED: u32 = 1 << 2;
/// The executed file has the set-user-ID mode bit.
pub const EXEC_FILE_SUID: u32 = 1 << 3;
/// The executed file has the set-group-ID mode bit.
pub const EXEC_FILE_SGID: u32 = 1 << 4;

/// `ProcessEvent::exec_syscall` for `execve(2)`.
pub const EXEC_SYSCALL_EXECVE: u8 = 1;
/// `ProcessEvent::exec_syscall` for `execveat(2)`.
pub const EXEC_SYSCALL_EXECVEAT: u8 = 2;

/// Process lifecycle event.
///
/// - kind 1 = exec (`sched_process_exec`)
/// - kind 2 = exit (`sched_process_exit`)
/// - kind 3 = fork (`sched_process_fork`), consumed as an internal state update
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessEvent {
    pub identity: crate::task_identity_abi::TaskIdentity,
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Cgroup v2 inode-like identifier measured by the kernel helper.
    pub cgroup_id: u64,
    /// Sensor-minted identity for this execution of `pid`.
    pub process_start_time: u64,
    /// Sensor-minted execution identity of `parent_pid`, when observed.
    pub parent_process_start_time: u64,
    /// Event kind: 1 = exec, 2 = exit, 3 = fork.
    pub kind: u32,
    /// Thread group ID — the POSIX "process ID".
    pub pid: u32,
    /// Real UID; effective credentials are carried in `identity`.
    pub uid: u32,
    /// Process parent captured by the fork tracepoint.
    pub parent_pid: u32,
    /// Task that invoked the creation syscall.
    pub creator_tid: u32,
    /// Thread group containing `creator_tid`.
    pub creator_tgid: u32,
    /// Null-terminated process name (`comm`, up to 15 chars).
    pub comm: [u8; 16],
    /// Null-terminated path of the file the kernel executed, resolved from
    /// `mm->exe_file`. Never partial: empty when it could not be resolved in
    /// full, and for events other than exec.
    pub image: [u8; PROCESS_IMAGE_CAPACITY],
    /// Null-terminated path as invoked: the `execve` argument, or the
    /// `/dev/fd/N` name the kernel gives a descriptor exec.
    ///
    /// Empty for events other than exec.
    pub exec_path: [u8; EXEC_PATH_CAPACITY],
    /// Number of valid bytes in `args`. Zero when no argv was captured.
    pub args_len: u16,
    /// Number of argv entries captured in `args`.
    pub args_count: u16,
    /// 1 when argv did not fit the capture limits, 0 when complete.
    pub args_truncated: u8,
    /// 1 when `exec_path` did not fit its capture buffer, 0 when complete.
    pub exec_path_truncated: u8,
    /// 1 when `CLONE_PARENT` made `parent_pid` a creator approximation.
    pub parent_pid_derived: u8,
    /// Entry point of the exec: [`EXEC_SYSCALL_EXECVE`] or
    /// [`EXEC_SYSCALL_EXECVEAT`], or 0 when no argv snapshot was joined.
    pub exec_syscall: u8,
    /// `EXEC_FILE_*` bits describing the executed file.
    pub exec_flags: u32,
    pub _pad: u32,
    /// Argv captured at `execve` entry, NUL-separated (no trailing NUL
    /// guaranteed). Only the first `args_len` bytes are meaningful.
    ///
    /// Empty for exit events.
    pub args: [u8; ARGV_CAPACITY],
}

/// `connect(2)` succeeded — the connection is established.
pub const CONNECT_RESULT_OK: i32 = 0;

/// `-EINPROGRESS`: a non-blocking `connect(2)` has been started and the
/// handshake is under way. Every asynchronous client returns this, so it must
/// count as a connection.
pub const CONNECT_RESULT_EINPROGRESS: i32 = -115;

/// `-EINTR`: a signal interrupted the wait. The kernel completes the connect
/// in the background, so this is an attempt that was made, not one that
/// failed.
pub const CONNECT_RESULT_EINTR: i32 = -4;

/// `-ERESTARTSYS` / `-ERESTARTNOINTR` / `-ERESTARTNOHAND` /
/// `-ERESTART_RESTARTBLOCK`: in-kernel errno values returned by
/// `inet_stream_connect` and `sys_exit_connect` when a signal interrupts a
/// blocking `connect(2)` without `SO_SNDTIMEO`. The kernel continues the TCP
/// handshake in the background, so these must be treated like `-EINTR`.
pub const CONNECT_RESULT_ERESTARTSYS: i32 = -512;
pub const CONNECT_RESULT_ERESTARTNOINTR: i32 = -513;
pub const CONNECT_RESULT_ERESTARTNOHAND: i32 = -514;
pub const CONNECT_RESULT_ERESTART_RESTARTBLOCK: i32 = -516;

/// Whether a `connect(2)` return value describes a connection that was
/// established or is under way.
///
/// Everything else — `ECONNREFUSED`, `EHOSTUNREACH`, `ETIMEDOUT`,
/// `ENETUNREACH`, and the rest — is a failed attempt and is not a connection.
/// `EALREADY` and `EISCONN` are excluded for a different reason: they report a
/// connect that an earlier call already emitted.
#[inline(always)]
pub fn connect_result_is_connection(result: i32) -> bool {
    matches!(
        result,
        CONNECT_RESULT_OK
            | CONNECT_RESULT_EINPROGRESS
            | CONNECT_RESULT_EINTR
            | CONNECT_RESULT_ERESTARTSYS
            | CONNECT_RESULT_ERESTARTNOINTR
            | CONNECT_RESULT_ERESTARTNOHAND
            | CONNECT_RESULT_ERESTART_RESTARTBLOCK
    )
}

/// Connection event from a kernel socket or the syscall fallback.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NetworkEvent {
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Thread group ID of the process responsible for the network event.
    pub pid: u32,
    /// Effective UID.
    pub uid: u32,
    /// Raw socket protocol argument, in host byte order for AF_PACKET.
    pub socket_protocol: u32,
    /// Return value of the observed operation.
    pub ret: i32,
    /// Destination port in **host** byte order.
    pub dport: u16,
    /// Source port (best-effort; may be 0 before bind completes).
    pub sport: u16,
    /// Linux address family.
    pub af: u16,
    /// IP protocol number read from sk_protocol; zero in the syscall fallback.
    pub protocol: u8,
    /// Tuple flags and event kind from socket_tuple_abi.
    pub tuple_flags: u8,
    /// Destination address. For AF_INET: first 4 bytes hold the IPv4 address
    /// (network byte order); remaining bytes are zero. For AF_INET6: all 16
    /// bytes hold the address.
    pub daddr: [u8; 16],
    /// Source address (best-effort; may be all-zero at connect time).
    pub saddr: [u8; 16],
    /// Sensor-minted process identity.
    pub process_start_time: u64,
}

/// Bytes captured for one file path, including the NUL terminator.
///
/// `PATH_MAX` is 4096, but a `FileEvent` holds two paths and one lives in a
/// per-thread pending map slot for the duration of every `openat`, `unlinkat`,
/// and `renameat*` call on the machine, so capturing `PATH_MAX` would cost
/// 8 KiB per in-flight syscall. 512 covers the overwhelming majority of real
/// paths; anything longer is flagged through [`FILE_FLAG_PATH_TRUNCATED`]
/// rather than passed off as complete.
pub const FILE_PATH_LEN: usize = 512;

/// `path` did not fit in [`FILE_PATH_LEN`] and was cut short.
pub const FILE_FLAG_PATH_TRUNCATED: u32 = 1 << 0;

/// `aux_path` did not fit in [`FILE_PATH_LEN`] and was cut short.
pub const FILE_FLAG_AUX_PATH_TRUNCATED: u32 = 1 << 1;

/// `path` was resolved in the kernel from `struct file->f_path` to the
/// mount-namespace root, so userspace can use it directly without `/proc`.
pub const FILE_FLAG_PATH_RESOLVED: u32 = 1 << 2;

/// `aux_path` carries the process's non-root `current->fs->root` captured in
/// the kernel for a non-rename absolute path operation (e.g. chrooted `unlink`
/// or `mkdir`).
pub const FILE_FLAG_ROOT_CAPTURED: u32 = 1 << 3;

/// A hard link gave an unnamed file (`O_TMPFILE`) its first name, so the event
/// is the creation of a file rather than a second name for one.
pub const FILE_FLAG_UNNAMED_SOURCE: u32 = 1 << 4;

/// `aux_path` is the linked file's path, resolved in the kernel from its dentry
/// to the mount-namespace root. Only hard links set it.
pub const FILE_FLAG_AUX_PATH_RESOLVED: u32 = 1 << 5;

/// The renamed file is a symbolic link.
pub const FILE_FLAG_SYMLINK_SOURCE: u32 = 1 << 6;

/// `dfd` value meaning "resolve against the process working directory".
pub const AT_FDCWD: i32 = -100;

/// File create, delete, rename, or change event.
///
/// - kind 1 = create (`openat` with `O_CREAT`, emitted on successful return)
/// - kind 2 = delete (`unlinkat`, emitted on successful return)
/// - kind 3 = rename (`renameat*`, emitted on successful return)
/// - kind 4 = change (`openat` with write intent, emitted on successful return)
/// - kind 7 = hard link (`link*`, emitted on successful return)
/// - kind 8 = symbolic link (`symlink*`, emitted on successful return)
///
/// `path` and `aux_path` are the raw pathname arguments, which the `*at`
/// syscalls allow to be relative. Each carries the directory descriptor it is
/// relative to (`dfd` for `path`, `aux_dfd` for `aux_path`) so userspace can
/// rebuild the absolute path; a path that is already absolute is paired with
/// [`AT_FDCWD`] and needs no descriptor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileEvent {
    /// Event kind: 1 = create, 2 = delete, 3 = rename, 4 = change,
    /// 7 = hard link, 8 = symbolic link.
    pub kind: u32,
    /// Thread group ID.
    pub pid: u32,
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// Effective UID.
    pub uid: u32,
    /// Bitmask of `FILE_FLAG_*` — currently path truncation.
    pub flags: u32,
    /// Directory descriptor `path` is relative to, or [`AT_FDCWD`].
    pub dfd: i32,
    /// Directory descriptor `aux_path` is relative to, or [`AT_FDCWD`].
    pub aux_dfd: i32,
    /// Kernel token for the indexed directory currently held in `dfd`.
    /// Zero means userspace must use the `/proc` fallback.
    pub dfd_token: u64,
    /// Kernel token for the indexed directory currently held in `aux_dfd`.
    /// Zero means userspace must use the `/proc` fallback.
    pub aux_dfd_token: u64,
    /// Inode number measured while the kernel still held the object.
    /// Zero means file identity was unavailable.
    pub inode: u64,
    /// Kernel `dev_t` from the inode's superblock.
    pub device: u32,
    pub _identity_pad: u32,
    /// Null-terminated file path (target/new name for renames).
    pub path: [u8; FILE_PATH_LEN],
    /// Null-terminated auxiliary path: the old name of a rename, the existing
    /// file of a hard link, or the text stored in a symbolic link.
    pub aux_path: [u8; FILE_PATH_LEN],
    /// Null-terminated process name (`comm`, up to 15 chars).
    pub comm: [u8; 16],
    /// Sensor-minted identity for the process that performed the operation.
    pub process_start_time: u64,
}

/// Compact maintenance event carried on the file ring.
///
/// Kind 6 resets every userspace directory-index entry owned by `pid`. It is
/// emitted on exec, thread exit, and `close_range`, in the same ring as file
/// events so maintenance cannot be reordered across ring drains.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileIndexEvent {
    pub kind: u32,
    pub pid: u32,
    pub fd: i32,
    pub _pad: u32,
}

/// Bytes of one DNS message copied into a [`DnsEvent`].
///
/// 512 is the classic UDP DNS limit, which holds the answer section of an
/// ordinary A, AAAA, or CNAME response. A power of two keeps the copy length
/// trivially bounded for the verifier.
pub const DNS_PAYLOAD_CAPACITY: usize = 512;

/// [`DnsEvent::kind`] for an outbound query.
pub const DNS_EVENT_QUERY: u32 = 1;
/// [`DnsEvent::kind`] for an inbound response.
pub const DNS_EVENT_RESPONSE: u32 = 2;

/// [`DnsEvent::flags`]: the message carried the two-byte length prefix of DNS
/// over TCP. The payload still starts with it.
pub const DNS_FLAG_TCP: u16 = 1;
/// [`DnsEvent::flags`]: the message was longer than [`DNS_PAYLOAD_CAPACITY`],
/// so `payload` holds only its start.
pub const DNS_FLAG_TRUNCATED: u16 = 2;

/// Raw DNS message observed on a DNS socket.
///
/// The kernel copies the message and nothing else; userspace parses the
/// question and answers from `payload`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsEvent {
    pub event_time_ns: u64,
    pub source_seq: u64,
    /// [`DNS_EVENT_QUERY`] or [`DNS_EVENT_RESPONSE`].
    pub kind: u32,
    /// Thread group ID.
    pub pid: u32,
    /// Effective UID.
    pub uid: u32,
    /// Socket file descriptor.
    pub fd: i32,
    /// Number of valid bytes in `payload`.
    pub payload_len: u16,
    /// `DNS_FLAG_*` bits.
    pub flags: u16,
    pub _pad1: u32,
    /// Sensor-minted identity for the process that owns the socket.
    pub process_start_time: u64,
    /// DNS message copied from userspace, truncated to the capacity.
    pub payload: [u8; DNS_PAYLOAD_CAPACITY],
}

/// Common prefix shared by full file events and compact index events.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileEventHeader {
    pub kind: u32,
    pub pid: u32,
}

// Layout asserts. The kernel and userspace now share one definition, so these
// guard against an accidental edit rather than a drifting copy.
const _: () = assert!(core::mem::size_of::<ProcessEvent>() == 1464);
// The argv fields follow the two paths; pin their offsets so a reordering fails the build instead of decoding garbage.
const _: () = assert!(
    core::mem::offset_of!(ProcessEvent, image) == 168
        && core::mem::offset_of!(ProcessEvent, exec_path) == 680
        && core::mem::offset_of!(ProcessEvent, args_len) == 936
        && core::mem::offset_of!(ProcessEvent, args_count) == 938
        && core::mem::offset_of!(ProcessEvent, args_truncated) == 940
        && core::mem::offset_of!(ProcessEvent, exec_path_truncated) == 941
        && core::mem::offset_of!(ProcessEvent, parent_pid_derived) == 942
        && core::mem::offset_of!(ProcessEvent, exec_flags) == 944
        && core::mem::offset_of!(ProcessEvent, args) == 952,
    "ProcessEvent argv fields moved"
);
// `ret` and `protocol` took over slots that used to be explicit padding, so a
// stale decoder would read zeros there and pass every event off as a successful
// connect of unknown transport.
const _: () = assert!(
    core::mem::size_of::<NetworkEvent>() == 80
        && core::mem::offset_of!(NetworkEvent, ret) == 28
        && core::mem::offset_of!(NetworkEvent, protocol) == 38,
    "NetworkEvent layout changed"
);
const _: () = assert!(core::mem::size_of::<FileEvent>() == 1120);
const _: () = assert!(core::mem::size_of::<FileEventHeader>() == 8);
const _: () = assert!(core::mem::size_of::<FileIndexEvent>() == 16);
const _: () = assert!(
    core::mem::size_of::<DnsEvent>() == 560
        && core::mem::offset_of!(DnsEvent, process_start_time) == 40
        && core::mem::offset_of!(DnsEvent, payload) == 48,
    "DnsEvent layout changed"
);
