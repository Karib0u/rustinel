//! Absolute-path reconstruction for Linux file events.
//!
//! `openat`, `unlinkat`, and `renameat*` take a *pathname argument*, not a
//! path: `("passwd", dirfd)` and `("passwd", AT_FDCWD)` are the same string
//! naming different files. The eBPF programs capture the directory descriptor
//! next to the name; this module turns the pair back into one absolute path.
//!
//! The base directory comes from `/proc`, which is the only place userspace can
//! read it from:
//!
//! - `AT_FDCWD` → `/proc/<pid>/cwd`
//! - any other descriptor → `/proc/<pid>/fd/<dfd>`
//!
//! ## Why `/proc` is not enough on its own
//!
//! `/proc` is read when the ring buffer is drained, milliseconds after the
//! syscall returned, and it answers for what the descriptor *number* points at
//! then. A process walking a directory tree recycles fd numbers far faster than
//! that: measured on a lab VM, three of six descriptor-relative deletes emitted
//! during one `shutil.rmtree` resolved to the wrong directory — silently, since
//! a stale answer is a well-formed absolute path.
//!
//! So the descriptor is named at the moment it is created instead. The sensor
//! reports every successful `openat` with `O_DIRECTORY` or `O_PATH`, and
//! [`DirFdIndex`] holds the resulting `(pid, fd) -> (token, path)`. The token
//! comes from kernel state at open time. `close`, `dup2`, and `dup3` invalidate
//! it; exec, exit, and `close_range` advance the process epoch. A file event may
//! use an indexed path only when its captured token matches, so a bare
//! `O_RDONLY` reopen cannot consume an entry left under the same fd number.
//!
//! Directory-open events are promoted into the index only when their path is
//! complete and was absolute or resolved through another token-matched entry.
//! A result obtained solely from `/proc` is not cached because that would turn
//! the fallback race into persistent state.
//!
//! `/proc` remains the fallback, for descriptors the index never saw:
//!
//! - opened before the sensor started;
//! - produced by `dup`, `fcntl(F_DUPFD)`, `pidfd_getfd`, or `SCM_RIGHTS`, or
//!   inherited across `fork`;
//! - opened without `O_DIRECTORY` (legal because
//!   `open("/etc", O_RDONLY)` yields a usable `dfd`).
//!
//! Those keep the race described above. A descriptor reused for a
//! *non*-directory is always caught, since `/proc/<pid>/fd` reports it as a
//! `socket:[…]`-style target rather than a path.
//!
//! When neither source names the descriptor the path is reported unresolved and
//! the caller drops the event, rather than emitting a bare relative name that
//! would match rules against the wrong file.
//!
//! `..` is resolved lexically rather than by walking the filesystem: the file
//! named by a delete or rename is frequently gone by drain time, so
//! `canonicalize` would fail on exactly the events that matter most. Lexical
//! resolution differs from the kernel's only when a component is a symlink.

use std::collections::HashMap;
use std::collections::VecDeque;

use super::events::{
    bytes_to_string, FileEvent, FILE_FLAG_AUX_PATH_RESOLVED, FILE_FLAG_AUX_PATH_TRUNCATED,
    FILE_FLAG_PATH_TRUNCATED, FILE_FLAG_SYMLINK_SOURCE, FILE_FLAG_UNNAMED_SOURCE,
};

/// `dfd` value meaning "resolve against the process working directory".
pub const AT_FDCWD: i32 = -100;

/// Suffix `/proc` appends to a link target whose directory has been unlinked.
const DELETED_SUFFIX: &str = " (deleted)";

/// Directory descriptors this sensor watched being opened.
///
/// Bounded so a process that opens directories without ever being seen to close
/// them cannot grow it without limit; the oldest entry is evicted first, which
/// is also the one least likely to still be open.
pub struct DirFdIndex {
    paths: HashMap<(u32, i32), IndexedDir>,
    order: VecDeque<(u32, i32)>,
    capacity: usize,
    /// Kept here because the same ring reader fills and reads both.
    pub(super) links: SymlinkIndex,
}

/// Targets of the symbolic links this sensor watched being made, by the link's
/// `(device, inode)`, so a later rename can say where the link leads.
///
/// `ln -sf` over an existing file makes the link under a temporary name and
/// renames it into place. Reading the target back from the filesystem instead
/// could block the ring reader on a slow or hostile mount.
#[derive(Default)]
pub(super) struct SymlinkIndex {
    targets: HashMap<(u32, u64), String>,
    order: VecDeque<(u32, u64)>,
}

/// Links remembered before the oldest is dropped, at most 2 MiB of text.
const SYMLINK_CAPACITY: usize = 4096;

impl SymlinkIndex {
    /// Learn from a file event before it is reported.
    pub(super) fn observe(&mut self, event: &FileEvent) {
        let key = (event.device, event.inode);
        if event.inode == 0 {
            return;
        }
        match event.kind {
            FILE_EVENT_SYMLINK if event.flags & FILE_FLAG_AUX_PATH_TRUNCATED == 0 => {
                let target = bytes_to_string(&event.aux_path);
                if self.targets.insert(key, target).is_none() {
                    self.order.push_back(key);
                }
                if self.order.len() > SYMLINK_CAPACITY {
                    if let Some(oldest) = self.order.pop_front() {
                        self.targets.remove(&oldest);
                    }
                }
            }
            // The inode number may be given to another link next.
            FILE_EVENT_SYMLINK | FILE_EVENT_DELETE if self.targets.remove(&key).is_some() => {
                self.order.retain(|held| *held != key);
            }
            _ => {}
        }
    }

    fn get(&self, event: &FileEvent) -> Option<&str> {
        self.targets
            .get(&(event.device, event.inode))
            .map(String::as_str)
    }
}

struct IndexedDir {
    token: u64,
    path: String,
}

/// Descriptors held before eviction starts.
///
/// A busy host keeps a few thousand directory descriptors open across all
/// processes; at an average path length this is a few hundred KiB.
const DIR_FD_CAPACITY: usize = 8192;

impl DirFdIndex {
    pub fn new() -> Self {
        Self::with_capacity(DIR_FD_CAPACITY)
    }

    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            paths: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
            links: SymlinkIndex::default(),
        }
    }

    /// Record the directory a newly opened descriptor refers to.
    pub fn insert(&mut self, pid: u32, fd: i32, token: u64, path: String) {
        if fd < 0 || token == 0 {
            return;
        }
        let key = (pid, fd);
        // A repeat of a live key is the fd number being reused, so it keeps its
        // place in the queue rather than claiming a second slot.
        if self.paths.insert(key, IndexedDir { token, path }).is_none() {
            self.order.push_back(key);
        }
        while self.order.len() > self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.paths.remove(&oldest);
            }
        }
    }

    fn get(&self, pid: u32, fd: i32, token: u64) -> Option<&str> {
        (token != 0)
            .then(|| self.paths.get(&(pid, fd)))
            .flatten()
            .filter(|entry| entry.token == token)
            .map(|entry| entry.path.as_str())
    }

    /// Forget everything a process held. Called when it exits, since its
    /// descriptor numbers become meaningless and a later PID reuse must not
    /// inherit them.
    pub fn forget_process(&mut self, pid: u32) {
        if self.paths.keys().all(|(owner, _)| *owner != pid) {
            return;
        }
        self.paths.retain(|(owner, _), _| *owner != pid);
        self.order.retain(|(owner, _)| *owner != pid);
    }

    pub(crate) fn len(&self) -> usize {
        self.paths.len() + self.links.targets.len()
    }
}

impl Default for DirFdIndex {
    fn default() -> Self {
        Self::new()
    }
}

/// Linux state the host carries for the eBPF sensor.
pub(crate) struct LinuxHostExtension {
    pub(crate) dir_fds: std::sync::Mutex<DirFdIndex>,
    pub(crate) ebpf: super::telemetry::LinuxEbpfCounters,
    pub(crate) journal: std::sync::Arc<crate::telemetry::JournalHealth>,
}

impl crate::state::HostExtension for LinuxHostExtension {
    fn from_limits(limits: &crate::state::StateLimits) -> Self {
        Self {
            dir_fds: std::sync::Mutex::new(DirFdIndex::with_capacity(limits.paths)),
            ebpf: super::telemetry::LinuxEbpfCounters::new(),
            journal: Default::default(),
        }
    }

    fn sensor_telemetry(&self, out: &mut crate::telemetry::SensorTelemetry) {
        out.linux_ebpf = self.ebpf.snapshot();
        out.linux_journal = self.journal.snapshot();
    }

    fn retained_paths(&self) -> usize {
        self.dir_fds.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Rebuild the absolute host-view path named by a `*at` pathname argument.
///
/// Returns `None` when the name is relative and its base directory cannot be
/// recovered — the caller must not fall back to the raw name.
/// For absolute names, checks `/proc/<pid>/root` so a `chroot`ed process's
/// absolute path is prefixed into the host mount-namespace view.
pub fn resolve_at_path(
    index: &DirFdIndex,
    pid: u32,
    dfd: i32,
    token: u64,
    raw: &str,
) -> Option<String> {
    resolve_at_path_with_root(index, pid, dfd, token, raw, None)
}

/// Like [`resolve_at_path`], using a kernel-captured `process_root` when
/// available before falling back to `/proc/<pid>/root`.
pub fn resolve_at_path_with_root(
    index: &DirFdIndex,
    pid: u32,
    dfd: i32,
    token: u64,
    raw: &str,
    process_root: Option<&str>,
) -> Option<String> {
    resolve_at_path_with(
        dfd,
        raw,
        || {
            process_root
                .filter(|root| root.starts_with('/') && *root != "/")
                .map(str::to_string)
                .or_else(|| read_process_root(pid))
        },
        |fd| {
            index
                .get(pid, fd, token)
                .map(str::to_string)
                .or_else(|| read_base_dir(pid, fd))
        },
    )
}

/// Resolve a directory-open path only from data captured at syscall time.
///
/// A `/proc` fallback is useful for a single event, but caching a fallback
/// result would turn its stale-fd race into persistent bad state. Only an
/// absolute path (outside a chroot) or a matching indexed base is safe to
/// promote into the index.
pub fn resolve_indexable_dir_path(
    index: &DirFdIndex,
    pid: u32,
    dfd: i32,
    token: u64,
    raw: &str,
) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('/') {
        let normalized = normalize_absolute(raw);
        return Some(apply_process_root(
            normalized,
            read_process_root(pid).as_deref(),
        ));
    }
    let base = index.get(pid, dfd, token)?;
    Some(normalize_absolute(&format!("{base}/{raw}")))
}

/// [`resolve_at_path`] with the `/proc` lookups injected, so the resolution
/// rules can be tested without a live process.
fn resolve_at_path_with<R, F>(dfd: i32, raw: &str, read_root: R, read_base: F) -> Option<String>
where
    R: FnOnce() -> Option<String>,
    F: FnOnce(i32) -> Option<String>,
{
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('/') {
        // Normalize in the process's view FIRST so `..` stops at the process's
        // own `/` and cannot escape a `chroot`, then prefix the chroot root.
        let normalized = normalize_absolute(raw);
        return Some(apply_process_root(normalized, read_root().as_deref()));
    }

    let base = read_base(dfd)?;
    Some(normalize_absolute(&format!("{base}/{raw}")))
}

/// Read a process's chroot root out of `/proc/<pid>/root`, returning `None`
/// when it is `/` (not chrooted) or unreadable.
fn read_process_root(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    let target = std::fs::read_link(format!("/proc/{pid}/root")).ok()?;
    let cleaned = clean_link_target(target.to_str()?)?;
    (cleaned != "/").then(|| cleaned.to_string())
}

/// Prefix a chroot root onto an already-normalized process-relative absolute path.
fn apply_process_root(normalized_abs: String, process_root: Option<&str>) -> String {
    let Some(root) = process_root else {
        return normalized_abs;
    };
    let root = normalize_absolute(root);
    if root == "/" {
        return normalized_abs;
    }
    if normalized_abs == "/" {
        root
    } else {
        format!("{root}{normalized_abs}")
    }
}

/// Read the directory a descriptor refers to out of `/proc`.
fn read_base_dir(pid: u32, dfd: i32) -> Option<String> {
    let link = if dfd == AT_FDCWD {
        format!("/proc/{pid}/cwd")
    } else if dfd >= 0 {
        format!("/proc/{pid}/fd/{dfd}")
    } else {
        // Negative and not AT_FDCWD: the syscall would have failed with EBADF,
        // so there is nothing to resolve against.
        return None;
    };

    let target = std::fs::read_link(link).ok()?;
    Some(clean_link_target(target.to_str()?)?.to_string())
}

/// Reject `/proc` link targets that are not paths, and drop the `(deleted)`
/// marker from the ones that are.
fn clean_link_target(target: &str) -> Option<&str> {
    // An unlinked directory still names the file that was created inside it, so
    // the marker is dropped rather than the path.
    let target = target.strip_suffix(DELETED_SUFFIX).unwrap_or(target);
    // `socket:[12345]`, `pipe:[678]`, `anon_inode:inotify`: the descriptor was
    // a directory when the syscall succeeded, so a non-path target means it has
    // since been closed and reused.
    target.starts_with('/').then_some(target)
}

/// Collapse `.`, `..`, and repeated separators in an absolute path.
fn normalize_absolute(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                // `..` at the root stays at the root, matching the kernel.
                segments.pop();
            }
            other => segments.push(other),
        }
    }

    let mut out = String::with_capacity(path.len());
    for segment in segments {
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

const FILE_EVENT_DELETE: u32 = 2;
const FILE_EVENT_RENAME: u32 = 3;
pub(super) const FILE_EVENT_LINK: u32 = 7;
pub(super) const FILE_EVENT_SYMLINK: u32 = 8;

/// What a link event says beyond the new name. Empty for every other event.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct LinkDetails {
    pub kind: Option<&'static str>,
    /// Absolute path the link leads to.
    pub target: Option<String>,
    /// `target` differs from the syscall argument.
    pub derived: bool,
}

/// Describe the link `event` created at, or renamed to, `link_path`.
///
/// Naming an unnamed (`O_TMPFILE`) file is reported as an ordinary create: the
/// file has no other name to point at, and its content is new.
///
/// A target that was cut short or cannot be resolved is left out rather than
/// reported wrong.
pub(super) fn link_details(event: &FileEvent, index: &DirFdIndex, link_path: &str) -> LinkDetails {
    let kind = match event.kind {
        FILE_EVENT_LINK if event.flags & FILE_FLAG_UNNAMED_SOURCE == 0 => "hard",
        FILE_EVENT_SYMLINK => "symbolic",
        FILE_EVENT_RENAME if event.flags & FILE_FLAG_SYMLINK_SOURCE != 0 => {
            let target = index
                .links
                .get(event)
                .map(|raw| symlink_target(raw, link_path));
            return LinkDetails {
                kind: Some("symbolic"),
                derived: target.is_some(),
                target,
            };
        }
        _ => return LinkDetails::default(),
    };
    let raw = bytes_to_string(&event.aux_path);
    let resolved = event.flags & FILE_FLAG_AUX_PATH_RESOLVED != 0;
    let target = if raw.is_empty() || event.flags & FILE_FLAG_AUX_PATH_TRUNCATED != 0 {
        None
    } else if kind == "hard" && resolved {
        Some(raw.clone())
    } else if kind == "hard" {
        // No file in /proc can be hard-linked, so such a path (or its /dev/fd
        // alias) names an open file indirectly and is not where the link leads.
        resolve_at_path(index, event.pid, event.aux_dfd, event.aux_dfd_token, &raw)
            .filter(|path| !path.starts_with("/proc/") && !path.starts_with("/dev/fd/"))
    } else {
        Some(symlink_target(&raw, link_path))
    };
    LinkDetails {
        kind: Some(kind),
        derived: target.as_ref().is_some_and(|target| *target != raw),
        target,
    }
}

/// The path a symbolic link at `link_path` leads to, given the text stored in it.
fn symlink_target(raw: &str, link_path: &str) -> String {
    if raw.starts_with('/') {
        normalize_absolute(raw)
    } else {
        // A relative symbolic link is followed from its own directory.
        normalize_absolute(&format!("{link_path}/../{raw}"))
    }
}

/// Describe which of an event's paths the kernel-side buffer cut short.
///
/// `None` when both are complete, so the marker costs nothing on the events
/// that dominate. Truncation removes a path's *suffix*, which is what
/// `endswith` rules and extension IOCs key on, so a consumer that sees this
/// knows a non-match is not evidence of absence.
pub fn truncation_marker(flags: u32, source_present: bool) -> Option<&'static str> {
    let target = flags & FILE_FLAG_PATH_TRUNCATED != 0;
    let source = source_present && flags & FILE_FLAG_AUX_PATH_TRUNCATED != 0;
    match (source, target) {
        (true, true) => Some("source,target"),
        (true, false) => Some("source"),
        (false, true) => Some("target"),
        (false, false) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_root() -> impl FnOnce() -> Option<String> {
        || None
    }

    fn root(value: &str) -> impl FnOnce() -> Option<String> + '_ {
        move || Some(value.to_string())
    }

    fn base(value: &str) -> impl FnOnce(i32) -> Option<String> + '_ {
        move |_| Some(value.to_string())
    }

    fn no_base() -> impl FnOnce(i32) -> Option<String> {
        |_| None
    }

    #[test]
    fn absolute_paths_are_kept_and_normalized() {
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "/tmp/payload.sh", no_root(), no_base()).as_deref(),
            Some("/tmp/payload.sh")
        );
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "/tmp/../etc/passwd", no_root(), no_base()).as_deref(),
            Some("/etc/passwd")
        );
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "//var//log/./syslog", no_root(), no_base()).as_deref(),
            Some("/var/log/syslog")
        );
    }

    #[test]
    fn chrooted_absolute_paths_are_prefixed_without_escaping_the_chroot() {
        assert_eq!(
            resolve_at_path_with(
                AT_FDCWD,
                "/.ssh/authorized_keys",
                root("/home/alice"),
                no_base()
            )
            .as_deref(),
            Some("/home/alice/.ssh/authorized_keys")
        );
        // `..` must stop at the process's `/` (the chroot), never climb into `/etc`.
        assert_eq!(
            resolve_at_path_with(
                AT_FDCWD,
                "/../../../etc/passwd",
                root("/home/alice"),
                no_base()
            )
            .as_deref(),
            Some("/home/alice/etc/passwd")
        );
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "/", root("/home/alice"), no_base()).as_deref(),
            Some("/home/alice")
        );
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "/etc/passwd", root("/"), no_base()).as_deref(),
            Some("/etc/passwd")
        );
    }

    #[test]
    fn cwd_relative_paths_resolve_against_the_working_directory() {
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "payload.sh", no_root(), base("/home/user")).as_deref(),
            Some("/home/user/payload.sh")
        );
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "../etc/shadow", no_root(), base("/home/user"))
                .as_deref(),
            Some("/home/etc/shadow")
        );
    }

    #[test]
    fn descriptor_relative_paths_resolve_against_the_descriptor() {
        // The same name under two descriptors must not produce the same path.
        let from_dirfd = resolve_at_path_with(7, "passwd", no_root(), base("/etc"));
        let from_cwd = resolve_at_path_with(AT_FDCWD, "passwd", no_root(), base("/home/user"));
        assert_eq!(from_dirfd.as_deref(), Some("/etc/passwd"));
        assert_eq!(from_cwd.as_deref(), Some("/home/user/passwd"));
        assert_ne!(from_dirfd, from_cwd);
    }

    #[test]
    fn relative_paths_without_a_base_are_unresolved() {
        assert!(resolve_at_path_with(7, "passwd", no_root(), no_base()).is_none());
        assert!(resolve_at_path_with(AT_FDCWD, "passwd", no_root(), no_base()).is_none());
    }

    #[test]
    fn empty_names_are_unresolved() {
        assert!(resolve_at_path_with(AT_FDCWD, "", no_root(), base("/tmp")).is_none());
    }

    #[test]
    fn root_relative_traversal_stops_at_the_root() {
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "../../../../etc/passwd", no_root(), base("/tmp"))
                .as_deref(),
            Some("/etc/passwd")
        );
        assert_eq!(
            resolve_at_path_with(AT_FDCWD, "..", no_root(), base("/")).as_deref(),
            Some("/")
        );
    }

    #[test]
    fn deleted_marker_is_stripped_from_link_targets() {
        assert_eq!(clean_link_target("/tmp/gone (deleted)"), Some("/tmp/gone"));
        assert_eq!(clean_link_target("/tmp/keep"), Some("/tmp/keep"));
    }

    #[test]
    fn non_path_link_targets_are_rejected() {
        assert_eq!(clean_link_target("socket:[12345]"), None);
        assert_eq!(clean_link_target("pipe:[678]"), None);
        assert_eq!(clean_link_target("anon_inode:inotify"), None);
    }

    #[test]
    fn negative_descriptors_other_than_at_fdcwd_have_no_base() {
        assert!(read_base_dir(std::process::id(), -3).is_none());
    }

    #[test]
    fn truncation_marker_names_the_incomplete_paths() {
        assert_eq!(truncation_marker(0, true), None);
        assert_eq!(
            truncation_marker(FILE_FLAG_PATH_TRUNCATED, false),
            Some("target")
        );
        assert_eq!(
            truncation_marker(FILE_FLAG_AUX_PATH_TRUNCATED, true),
            Some("source")
        );
        assert_eq!(
            truncation_marker(
                FILE_FLAG_PATH_TRUNCATED | FILE_FLAG_AUX_PATH_TRUNCATED,
                true
            ),
            Some("source,target")
        );
        // A source that was dropped for being unresolvable is not reported as
        // truncated: the field it would describe is not on the event.
        assert_eq!(truncation_marker(FILE_FLAG_AUX_PATH_TRUNCATED, false), None);
    }

    #[test]
    fn cwd_of_this_process_resolves() {
        let pid = std::process::id();
        let cwd = std::env::current_dir().expect("cwd should be readable");
        let resolved = resolve_at_path(&DirFdIndex::new(), pid, AT_FDCWD, 0, "marker.txt")
            .expect("own cwd should resolve");
        assert_eq!(
            resolved,
            normalize_absolute(&format!("{}/marker.txt", cwd.display()))
        );
    }

    #[test]
    fn the_index_names_a_descriptor_proc_can_no_longer_name() {
        // The failure this exists for: by drain time the number has been reused,
        // so /proc answers for a different directory - or, as here, for a
        // process that no longer exists at all.
        let mut index = DirFdIndex::new();
        index.insert(7, 3, 11, "/etc".to_string());

        assert_eq!(
            resolve_at_path(&index, 7, 3, 11, "passwd").as_deref(),
            Some("/etc/passwd")
        );
        // Same descriptor number, different process: not this process's fd.
        assert!(resolve_at_path(&index, 8, 3, 11, "passwd").is_none());
    }

    #[test]
    fn the_index_wins_over_proc() {
        // A live descriptor of this process, so /proc could answer too - the
        // index must be the one that does, since it was recorded at open time.
        use std::os::fd::AsRawFd;
        let dir = std::fs::File::open("/tmp").expect("/tmp should be openable");

        let mut index = DirFdIndex::new();
        index.insert(std::process::id(), dir.as_raw_fd(), 11, "/etc".to_string());

        assert_eq!(
            resolve_at_path(&index, std::process::id(), dir.as_raw_fd(), 11, "passwd",).as_deref(),
            Some("/etc/passwd")
        );
    }

    #[test]
    fn a_token_mismatch_uses_proc_instead_of_a_stale_index_entry() {
        use std::os::fd::AsRawFd;

        let dir = std::fs::File::open("/tmp").expect("/tmp should be openable");
        let mut index = DirFdIndex::new();
        index.insert(std::process::id(), dir.as_raw_fd(), 11, "/etc".to_string());

        assert_eq!(
            resolve_at_path(&index, std::process::id(), dir.as_raw_fd(), 12, "marker",).as_deref(),
            Some("/tmp/marker")
        );
    }

    #[test]
    fn proc_only_directory_paths_are_not_promoted_into_the_index() {
        assert!(resolve_indexable_dir_path(
            &DirFdIndex::new(),
            std::process::id(),
            AT_FDCWD,
            0,
            "relative",
        )
        .is_none());
        assert_eq!(
            resolve_indexable_dir_path(&DirFdIndex::new(), 0, AT_FDCWD, 0, "/tmp/absolute")
                .as_deref(),
            Some("/tmp/absolute")
        );
    }

    #[test]
    fn reopening_a_descriptor_number_replaces_the_entry() {
        let mut index = DirFdIndex::new();
        index.insert(7, 3, 11, "/etc".to_string());
        index.insert(7, 3, 12, "/var/log".to_string());

        assert_eq!(
            resolve_at_path(&index, 7, 3, 12, "syslog").as_deref(),
            Some("/var/log/syslog")
        );
        // One slot, not two: a hot recycled number must not push the bound.
        assert_eq!(index.len(), 1);
    }

    #[test]
    fn the_index_is_bounded_and_evicts_oldest_first() {
        let mut index = DirFdIndex::with_capacity(2);
        index.insert(7, 3, 11, "/first".to_string());
        index.insert(7, 4, 12, "/second".to_string());
        index.insert(7, 5, 13, "/third".to_string());

        assert_eq!(index.len(), 2);
        assert!(index.get(7, 3, 11).is_none());
        assert_eq!(index.get(7, 4, 12), Some("/second"));
        assert_eq!(index.get(7, 5, 13), Some("/third"));
    }

    #[test]
    fn a_process_exit_forgets_its_descriptors() {
        // PIDs are reused; a new process must not inherit the old one's fds.
        let mut index = DirFdIndex::with_capacity(4);
        index.insert(7, 3, 11, "/etc".to_string());
        index.insert(8, 3, 12, "/var".to_string());

        index.forget_process(7);
        assert!(index.get(7, 3, 11).is_none());
        assert_eq!(index.get(8, 3, 12), Some("/var"));
        // The ordering queue is pruned too, so the freed slot is reusable.
        assert_eq!(index.len(), 1);
        index.insert(9, 3, 13, "/srv".to_string());
        index.insert(10, 3, 14, "/opt".to_string());
        index.insert(11, 3, 15, "/run".to_string());
        assert_eq!(index.len(), 4);
    }

    #[test]
    fn negative_descriptors_are_never_indexed() {
        let mut index = DirFdIndex::new();
        index.insert(7, AT_FDCWD, 11, "/etc".to_string());
        index.insert(7, 3, 0, "/tmp".to_string());
        assert_eq!(index.len(), 0);
    }
}
