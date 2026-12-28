//! Linux eBPF sensor — userspace loader and ring-buffer dispatcher.
//!
//! [`EbpfSensor`] implements [`Sensor`] for Linux. On `start()` it:
//!
//! 1. Loads the eBPF object embedded at compile time (or from the path given
//!    by `RUSTINEL_EBPF_OBJECT` for development overrides).
//! 2. Loads and attaches the Linux telemetry eBPF programs.
//! 3. Freezes the maps it has finished writing, see [`super::map_freeze`].
//! 4. Takes ownership of the ring-buffer maps.
//! 5. Spawns a tokio task that polls all ring buffers and converts raw events
//!    into [`RawEvent`] values for the shared pipeline.
//!
//! Requirements: Linux 5.8+ and eBPF privileges; runtime BTF enables task identity.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use aya::maps::{Array, MapData, PerCpuArray, RingBuf};
use aya::programs::{FEntry, FExit, KProbe, TracePoint};
use aya::{Ebpf, EbpfLoader};
use rustinel_ebpf_common::activity_abi::ActivityOffsets;
use rustinel_ebpf_common::agent_access_abi::{AgentAccessConfig, AgentAccessEvent};
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc::Sender;
use tracing::{debug, error, info, warn};

use super::telemetry::{LinuxEbpfCounters, LinuxEbpfFamily, LinuxEbpfKernelSample};
use crate::models::event_actions::row_for_action;
use crate::models::{DnsQueryFields, EventCategory, FileEventFields, NetworkConnectionFields};
use crate::sensor::{
    Platform, ProcessStartKey, RawEvent, RawLinuxProcess, RawPayload, RawProcessEvent,
    RawProcessPlatform, RawUserId, Sensor, SensorAction, SensorNormalization,
};

use super::abi::validate_object_abi;
use super::events::{
    bytes_to_string, connect_result_is_connection, parse_event, BootTimeConverter, DnsEvent,
    FileEvent, FileEventHeader, FileIndexEvent, NetworkEvent, NetworkEventExt, ProcessEvent,
    ProcessEventExt, DNS_EVENT_QUERY, DNS_EVENT_RESPONSE, DNS_FLAG_TCP, DNS_FLAG_TRUNCATED,
};
use super::paths::{
    resolve_at_path, resolve_at_path_with_root, resolve_indexable_dir_path, truncation_marker,
    DirFdIndex,
};
use super::tracepoint_format::{tracepoint_exists, TracepointLayouts};

mod activity;
mod module_load;
mod process_access;
pub(super) use process_access::method_name as access_method_name;
mod namespace;
mod self_injection;

/// Sysmon-compatible event IDs emitted for Linux events.
const EVENT_ID_PROCESS_CREATE: u16 = 1;
const EVENT_ID_PROCESS_TERMINATE: u16 = 5;
const EVENT_ID_NETWORK_CONNECT: u16 = 3;
const EVENT_ID_DNS_QUERY: u16 = 22;
// File event IDs come from `SensorNormalization::for_file_action`, the shared
// table in `crate::sensor`, so they cannot drift from the other platforms.

const PROCESS_EVENT_EXEC: u32 = 1;
const PROCESS_EVENT_EXIT: u32 = 2;
const PROCESS_EVENT_FORK: u32 = 3;

const FILE_EVENT_CREATE: u32 = 1;
const FILE_EVENT_DELETE: u32 = 2;
const FILE_EVENT_RENAME: u32 = 3;
const FILE_EVENT_CHANGE: u32 = 4;
/// Not a file event: a directory descriptor being opened. Consumed by the
/// drain loop to name the `dfd` of later `*at` calls, never forwarded.
const FILE_EVENT_DIR_OPEN: u32 = 5;
const FILE_EVENT_INDEX_RESET: u32 = 6;
use super::paths::{link_details, FILE_EVENT_LINK, FILE_EVENT_SYMLINK};

#[repr(C)]
#[derive(Clone, Copy)]
struct KernelCounterRow {
    kernel_seen: u64,
    kernel_submitted: u64,
    kernel_ring_full: u64,
    kernel_oversized: u64,
    kernel_map_full: u64,
    kernel_deduplicated: u64,
    kernel_rate_limited: u64,
    kernel_read_errors: u64,
}

// SAFETY: `KernelCounterRow` is repr(C) and made only of fixed-width integers with no padding, so
// every bit pattern is valid and it can be copied to and from a BPF map as bytes.
unsafe impl aya::Pod for KernelCounterRow {}

/// Linux eBPF sensor. Implements [`Sensor`]; call `start()` from within a
/// tokio runtime context.
/// A loaded eBPF object that records each hook it attaches against the host
/// it runs for.
struct LoadedEbpf {
    bpf: Ebpf,
    host: Arc<crate::state::HostState>,
    /// Per-CPU events that keep syscall tracepoints firing on every CPU; see
    /// [`super::syscall_cpus`]. Dropped with the programs.
    syscall_cpus: super::syscall_cpus::SyscallCpuEvents,
}

impl LoadedEbpf {
    fn counters(&self) -> &LinuxEbpfCounters {
        &self.host.extension::<super::LinuxHostExtension>().ebpf
    }
}

impl std::ops::Deref for LoadedEbpf {
    type Target = Ebpf;

    fn deref(&self) -> &Ebpf {
        &self.bpf
    }
}

impl std::ops::DerefMut for LoadedEbpf {
    fn deref_mut(&mut self) -> &mut Ebpf {
        &mut self.bpf
    }
}

pub struct EbpfSensor {
    host: Arc<crate::state::HostState>,
    shutdown: Arc<AtomicBool>,
}

impl EbpfSensor {
    pub fn with_host_state(host: Arc<crate::state::HostState>) -> Self {
        Self {
            host,
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The sensor's own accounting, or `None` before a successful `start`.
    pub fn telemetry(&self) -> Option<crate::telemetry::LinuxEbpfSnapshot> {
        self.host
            .extension::<super::LinuxHostExtension>()
            .ebpf
            .snapshot()
    }
    pub fn new() -> Self {
        Self {
            host: Arc::new(crate::state::HostState::default()),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl EbpfSensor {
    /// What the agent access probes compare against. Without the `task_struct`
    /// offset the process access probes stay quiet.
    fn agent_access_config(&self) -> AgentAccessConfig {
        let task_tgid = match super::task_btf::task_tgid_offset() {
            Ok(offset) => offset,
            Err(error) => {
                let reason = format!("{error:#}");
                for feature in ["agent_ptrace_access", "process_access"] {
                    self.host
                        .extension::<super::LinuxHostExtension>()
                        .ebpf
                        .record_hook(feature, "runtime_btf", false, Some(&reason));
                }
                warn!(%reason, "Process access, including to the agent, will not be reported");
                0
            }
        };
        AgentAccessConfig {
            agent_tgid: std::process::id(),
            task_tgid,
        }
    }
}

impl Default for EbpfSensor {
    fn default() -> Self {
        Self::new()
    }
}

impl Sensor for EbpfSensor {
    /// Load eBPF programs, attach tracepoints, and spawn the ring-buffer
    /// polling task. Returns immediately; the task runs in the background.
    fn start(&self, tx: Sender<RawEvent>) -> Result<()> {
        // Use the embedded object by default; accept an env-var override so
        // developers can hot-swap a freshly compiled eBPF binary without
        // rebuilding the whole userspace crate.
        let override_bytes: Option<Vec<u8>> = match std::env::var_os(super::EBPF_OBJECT_ENV) {
            Some(path) => {
                info!("loading eBPF object from override path {:?}", path);
                Some(std::fs::read(&path).with_context(|| {
                    format!("failed to read eBPF override object from {:?}", path)
                })?)
            }
            None => {
                anyhow::ensure!(
                    super::EBPF_OBJECT_SOURCE != "stub",
                    "this build embeds the eBPF stub (RUSTINEL_EBPF_STUB=1), which has no \
                     programs; rebuild without it or set {}",
                    super::EBPF_OBJECT_ENV
                );
                info!(
                    source = super::EBPF_OBJECT_SOURCE,
                    "loading embedded eBPF object"
                );
                None
            }
        };
        let bytes: &[u8] = override_bytes.as_deref().unwrap_or(super::EBPF_BYTES);

        validate_object_abi(bytes).context("refusing to load incompatible eBPF object")?;
        let layouts = TracepointLayouts::probe();
        let task_plans = super::task_btf::TaskPlans::load();
        let io_uring = super::tracepoint_format::io_uring_submission();
        let ia32 = task_plans
            .ia32_status_offset
            .and_then(|status| Ok((status, super::tracepoint_format::raw_syscall_exit()?)));
        let (ia32_status, (syscall_id, syscall_ret)) = ia32.as_ref().copied().unwrap_or_default();
        let activity_offsets = ActivityOffsets {
            io_uring_sq_thread: io_uring.as_ref().map_or(0, |(_, offset)| *offset),
            ia32_status,
            syscall_id,
            syscall_ret,
        };
        let access_config = self.agent_access_config();
        let mut loader = EbpfLoader::new();
        loader
            .override_global("AGENT_ACCESS_CONFIG", &access_config, true)
            .override_global("PROCESS_TRACEPOINT_OFFSETS", &layouts.process, true)
            .override_global("NETWORK_TRACEPOINT_OFFSETS", &layouts.network, true)
            .override_global("FILE_TRACEPOINT_OFFSETS", &layouts.file, true)
            .override_global("DNS_TRACEPOINT_OFFSETS", &layouts.dns, true)
            .override_global("MODULE_TRACEPOINT_OFFSETS", &layouts.module, true)
            .override_global("PROCESS_ACCESS_OFFSETS", &layouts.access, true)
            .override_global("NAMESPACE_TRACEPOINT_OFFSETS", &layouts.namespace, true)
            .override_global("ACTIVITY_OFFSETS", &activity_offsets, true);
        let mut bpf = LoadedEbpf {
            bpf: loader
                .load(bytes)
                .context("eBPF object load failed; ensure the kernel is 5.8+")?,
            host: Arc::clone(&self.host),
            syscall_cpus: Default::default(),
        };
        super::syscall_cpus::raise_open_file_limit();

        for (diagnostic, reason) in &task_plans.warnings {
            warn!(%diagnostic, %reason, "kernel process identity field disabled");
        }
        let mut offsets =
            aya::maps::Array::<_, super::events::task_identity_abi::ReadPlan>::try_from(
                bpf.map_mut("TASK_IDENTITY_OFFSETS")
                    .context("missing task identity offsets map")?,
            )?;
        for (index, plan) in task_plans.plans.iter().enumerate() {
            offsets.set(index as u32, plan, 0)?;
        }

        let file_identity_layout = match super::task_btf::FileIdentityLayout::load() {
            Ok(layout) => {
                Array::<_, super::file_identity_abi::FileIdentityOffsets>::try_from(
                    bpf.map_mut("FILE_IDENTITY_OFFSETS")
                        .context("missing file identity offsets map")?,
                )?
                .set(0, &layout.offsets, 0)?;
                Some(layout)
            }
            Err(error) => {
                let reason = format!("{error:#}");
                bpf.counters()
                    .record_hook("file_identity", "runtime_btf", false, Some(&reason));
                warn!(%reason, "kernel file identity unavailable; file events remain enabled");
                None
            }
        };

        match &task_plans.exec_file {
            Ok(exec_file) => {
                Array::<_, super::exec_file_abi::ExecFileOffsets>::try_from(
                    bpf.map_mut("EXEC_FILE_OFFSETS")
                        .context("missing executed file offsets map")?,
                )?
                .set(0, exec_file, 0)?;
                bpf.counters()
                    .record_hook("executed_image", "runtime_btf", true, None);
            }
            Err(error) => {
                let reason = format!("{error:#}");
                bpf.counters()
                    .record_hook("executed_image", "runtime_btf", false, Some(&reason));
                warn!(%reason, "executed file path unavailable; Image falls back to the invoked path");
            }
        }

        // ── Attach programs ──────────────────────────────────────────────────

        attach_tracepoint(&mut bpf, "handle_exec", "sched", "sched_process_exec")?;
        attach_tracepoint(&mut bpf, "handle_fork", "sched", "sched_process_fork")?;
        attach_tracepoint(&mut bpf, "handle_exit", "sched", "sched_process_exit")?;
        attach_tracepoint(&mut bpf, "handle_file_exec", "sched", "sched_process_exec")?;
        attach_tracepoint(&mut bpf, "handle_file_exit", "sched", "sched_process_exit")?;
        // argv is only reachable while `execve` is still running, so it is
        // snapshotted at syscall entry and joined to the exec event above.
        attach_tracepoint(&mut bpf, "handle_execve", "syscalls", "sys_enter_execve")?;
        attach_optional_tracepoint(
            &mut bpf,
            "handle_execve_exit",
            "syscalls",
            "sys_exit_execve",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_execveat",
            "syscalls",
            "sys_enter_execveat",
        )?;
        attach_optional_tracepoint(
            &mut bpf,
            "handle_execveat_exit",
            "syscalls",
            "sys_exit_execveat",
        )?;
        attach_tracepoint(&mut bpf, "handle_clone", "syscalls", "sys_enter_clone")?;
        attach_optional_tracepoint(&mut bpf, "handle_clone3", "syscalls", "sys_enter_clone3")?;
        attach_optional_tracepoint(
            &mut bpf,
            "handle_process_fork",
            "syscalls",
            "sys_enter_fork",
        )?;
        attach_optional_tracepoint(
            &mut bpf,
            "handle_process_vfork",
            "syscalls",
            "sys_enter_vfork",
        )?;
        if !attach_network_fexit(&mut bpf)? {
            attach_tracepoint(&mut bpf, "handle_connect", "syscalls", "sys_enter_connect")?;
            attach_tracepoint(
                &mut bpf,
                "handle_connect_exit",
                "syscalls",
                "sys_exit_connect",
            )?;
        }
        attach_raw_socket(&mut bpf);
        attach_tracepoint(&mut bpf, "handle_openat", "syscalls", "sys_enter_openat")?;
        attach_optional_tracepoint(&mut bpf, "handle_open", "syscalls", "sys_enter_open")?;
        attach_optional_tracepoint(&mut bpf, "handle_open_exit", "syscalls", "sys_exit_open")?;
        attach_optional_tracepoint(&mut bpf, "handle_creat", "syscalls", "sys_enter_creat")?;
        attach_optional_tracepoint(&mut bpf, "handle_creat_exit", "syscalls", "sys_exit_creat")?;
        attach_tracepoint(&mut bpf, "handle_openat2", "syscalls", "sys_enter_openat2")?;
        attach_tracepoint(
            &mut bpf,
            "handle_openat2_exit",
            "syscalls",
            "sys_exit_openat2",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_openat_exit",
            "syscalls",
            "sys_exit_openat",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_unlinkat",
            "syscalls",
            "sys_enter_unlinkat",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_unlinkat_exit",
            "syscalls",
            "sys_exit_unlinkat",
        )?;
        attach_optional_tracepoint(&mut bpf, "handle_unlink", "syscalls", "sys_enter_unlink")?;
        attach_optional_tracepoint(
            &mut bpf,
            "handle_unlink_exit",
            "syscalls",
            "sys_exit_unlink",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_renameat",
            "syscalls",
            "sys_enter_renameat",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_renameat_exit",
            "syscalls",
            "sys_exit_renameat",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_renameat2",
            "syscalls",
            "sys_enter_renameat2",
        )?;
        attach_tracepoint(
            &mut bpf,
            "handle_renameat2_exit",
            "syscalls",
            "sys_exit_renameat2",
        )?;
        attach_optional_tracepoint(&mut bpf, "handle_rename", "syscalls", "sys_enter_rename")?;
        attach_optional_tracepoint(
            &mut bpf,
            "handle_rename_exit",
            "syscalls",
            "sys_exit_rename",
        )?;
        for syscall in ["linkat", "symlinkat"] {
            let program = format!("handle_{syscall}");
            attach_tracepoint(
                &mut bpf,
                &program,
                "syscalls",
                &format!("sys_enter_{syscall}"),
            )?;
            attach_tracepoint(
                &mut bpf,
                &format!("{program}_exit"),
                "syscalls",
                &format!("sys_exit_{syscall}"),
            )?;
        }
        for syscall in ["link", "symlink"] {
            let program = format!("handle_{syscall}");
            attach_optional_tracepoint(
                &mut bpf,
                &program,
                "syscalls",
                &format!("sys_enter_{syscall}"),
            )?;
            attach_optional_tracepoint(
                &mut bpf,
                &format!("{program}_exit"),
                "syscalls",
                &format!("sys_exit_{syscall}"),
            )?;
        }
        attach_optional_tracepoint(&mut bpf, "handle_mkdir", "syscalls", "sys_enter_mkdir")?;
        attach_optional_tracepoint(&mut bpf, "handle_mkdir_exit", "syscalls", "sys_exit_mkdir")?;
        attach_tracepoint(&mut bpf, "handle_mkdirat", "syscalls", "sys_enter_mkdirat")?;
        attach_tracepoint(
            &mut bpf,
            "handle_mkdirat_exit",
            "syscalls",
            "sys_exit_mkdirat",
        )?;
        attach_optional_tracepoint(&mut bpf, "handle_rmdir", "syscalls", "sys_enter_rmdir")?;
        attach_optional_tracepoint(&mut bpf, "handle_rmdir_exit", "syscalls", "sys_exit_rmdir")?;
        if let Some(layout) = &file_identity_layout {
            attach_file_identity(&mut bpf, layout)?;
        }
        attach_tracepoint(&mut bpf, "handle_file_close", "syscalls", "sys_enter_close")?;
        attach_optional_tracepoint(&mut bpf, "handle_file_dup2", "syscalls", "sys_enter_dup2")?;
        attach_tracepoint(&mut bpf, "handle_file_dup3", "syscalls", "sys_enter_dup3")?;
        attach_optional_tracepoint(
            &mut bpf,
            "handle_file_close_range",
            "syscalls",
            "sys_enter_close_range",
        )?;
        attach_tracepoint(&mut bpf, "handle_sendto", "syscalls", "sys_enter_sendto")?;
        attach_tracepoint(&mut bpf, "handle_sendmsg", "syscalls", "sys_enter_sendmsg")?;
        attach_tracepoint(
            &mut bpf,
            "handle_sendmmsg",
            "syscalls",
            "sys_enter_sendmmsg",
        )?;
        // Connected DNS sockets: `connect` marks the descriptor, after which
        // `write` and every receive on it are captured. Receives are copied at
        // exit, so each entry hook is useless without its exit hook.
        attach_tracepoint(
            &mut bpf,
            "handle_dns_connect",
            "syscalls",
            "sys_enter_connect",
        )?;
        attach_dns_socket_io(&mut bpf);
        for (entry, exit, syscall) in [
            (
                "handle_dns_recvfrom",
                "handle_dns_recvfrom_exit",
                "recvfrom",
            ),
            ("handle_dns_recvmsg", "handle_dns_recvmsg_exit", "recvmsg"),
            (
                "handle_dns_recvmmsg",
                "handle_dns_recvmmsg_exit",
                "recvmmsg",
            ),
        ] {
            attach_tracepoint(&mut bpf, exit, "syscalls", &format!("sys_exit_{syscall}"))?;
            attach_tracepoint(&mut bpf, entry, "syscalls", &format!("sys_enter_{syscall}"))?;
        }

        module_load::attach(&mut bpf)?;
        if access_config.task_tgid != 0 {
            process_access::attach(&mut bpf)?;
        }
        self_injection::attach(&mut bpf, &task_plans.self_injection)?;
        namespace::attach(&mut bpf, &task_plans.namespaces)?;

        for (program, error) in bpf.syscall_cpus.cover_pending() {
            // The hook stays attached; on an affected kernel it only misses
            // syscalls made on the uncovered CPUs, so the feature is degraded.
            let reason = format!("{error:#}");
            let hook = format!("{program} (per-CPU)");
            for feature in features_for_program(&program) {
                bpf.counters()
                    .record_hook(feature, &hook, false, Some(&reason));
            }
            warn!(program, %reason, "eBPF hook may miss syscalls on some CPUs");
        }

        info!("eBPF tracepoints attached");

        // ── Take ring-buffer maps ────────────────────────────────────────────

        {
            let host = &self.host;
            if task_plans.plans[super::events::task_identity_abi::START_BOOTTIME].len != 0 {
                if let Err(error) = super::inventory::seed(&mut bpf, host) {
                    warn!(%error, "linux_process_inventory: startup inventory unavailable");
                }
            } else {
                host.record_inventory(crate::state::InventorySnapshot {
                    error: Some("Kernel process birth time is unavailable".into()),
                    ..Default::default()
                });
            }
        }

        // The last programs to load. Nothing may load after the freeze: see
        // `ActivityMonitor::attach`.
        let activity = activity::ActivityMonitor::attach(
            &mut bpf,
            io_uring.map(|(name, _)| name),
            ia32.map(|_| ()),
        );
        let agent_objects = attach_agent_access(&mut bpf);

        // Every map the agent writes is written by now; see `map_freeze`.
        // A failed freeze leaves that map writable but the sensor working, so
        // startup goes on. tests/ebpf_load_smoke.py reads the summary line.
        let freeze = super::map_freeze::freeze_maps(&bpf);
        for (map, error) in &freeze.failed {
            warn!(map, %error, "eBPF map left writable through bpf(2)");
        }
        info!(
            frozen = freeze.frozen.len(),
            failed = freeze.failed.len(),
            "eBPF maps frozen"
        );

        let process_ring: RingBuf<MapData> = RingBuf::try_from(
            bpf.take_map("PROCESS_RING")
                .context("PROCESS_RING map not found in eBPF object")?,
        )?;
        let network_ring: RingBuf<MapData> = RingBuf::try_from(
            bpf.take_map("NETWORK_RING")
                .context("NETWORK_RING map not found in eBPF object")?,
        )?;
        let file_ring: RingBuf<MapData> = RingBuf::try_from(
            bpf.take_map("FILE_RING")
                .context("FILE_RING map not found in eBPF object")?,
        )?;
        let dns_ring: RingBuf<MapData> = RingBuf::try_from(
            bpf.take_map("DNS_RING")
                .context("DNS_RING map not found in eBPF object")?,
        )?;
        let kernel_counters: PerCpuArray<MapData, KernelCounterRow> = PerCpuArray::try_from(
            bpf.take_map("LINUX_EBPF_COUNTERS")
                .context("LINUX_EBPF_COUNTERS map not found in eBPF object")?,
        )?;
        let activity = activity.into_monitor(&mut bpf)?;
        let agent_access =
            super::agent_access::AgentAccessReporter::new(agent_objects, Arc::clone(&self.host));
        bpf.counters().activate();

        // ── Spawn polling task ───────────────────────────────────────────────

        let shutdown = Arc::clone(&self.shutdown);
        let host = Arc::clone(&self.host);

        tokio::spawn(async move {
            // Keep `bpf` alive here — dropping it detaches the programs.
            let _bpf = bpf;

            if let Err(e) = run_ring_poll(
                process_ring,
                network_ring,
                file_ring,
                dns_ring,
                kernel_counters,
                activity,
                agent_access,
                tx,
                shutdown,
                host,
            )
            .await
            {
                error!("eBPF ring-buffer poller exited with error: {:#}", e);
            }
        });

        Ok(())
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
    }
}

// ── Ring-buffer polling ──────────────────────────────────────────────────────

/// Registers a ring buffer with the tokio reactor.
fn register_ring(ring: RingBuf<MapData>) -> std::io::Result<AsyncFd<RingBuf<MapData>>> {
    // SAFETY: `RingBuf` owns its map file descriptor, which stays open and unchanged until the ring is dropped.
    unsafe { AsyncFd::register(ring) }.map_err(|e| e.into_parts().1)
}

#[allow(clippy::too_many_arguments)]
async fn run_ring_poll(
    process_ring: RingBuf<MapData>,
    network_ring: RingBuf<MapData>,
    file_ring: RingBuf<MapData>,
    dns_ring: RingBuf<MapData>,
    kernel_counters: PerCpuArray<MapData, KernelCounterRow>,
    activity: activity::ActivityMonitor,
    mut agent_access: super::agent_access::AgentAccessReporter,
    tx: Sender<RawEvent>,
    shutdown: Arc<AtomicBool>,
    host: Arc<crate::state::HostState>,
) -> Result<()> {
    let mut process_fd: AsyncFd<RingBuf<MapData>> = register_ring(process_ring)?;
    let mut network_fd: AsyncFd<RingBuf<MapData>> = register_ring(network_ring)?;
    let mut file_fd: AsyncFd<RingBuf<MapData>> = register_ring(file_ring)?;
    let mut dns_fd: AsyncFd<RingBuf<MapData>> = register_ring(dns_ring)?;
    let telemetry = &host.extension::<super::LinuxHostExtension>().ebpf;
    let mut unresolved_file_events: u64 = 0;
    let mut counter_tick = tokio::time::interval(std::time::Duration::from_secs(1));
    counter_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut activity_tick = tokio::time::interval(std::time::Duration::from_secs(10));
    activity_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut counter_read_failed = false;
    let mut time_converter = BootTimeConverter::capture();

    loop {
        if shutdown.load(Ordering::Relaxed) {
            let _ = refresh_kernel_counters(&kernel_counters, telemetry);
            activity.refresh(telemetry);
            agent_access.flush_all();
            info!("eBPF sensor shutting down");
            break;
        }

        tokio::select! {
            biased;

            _ = activity_tick.tick() => activity.refresh(telemetry),

            _ = counter_tick.tick() => {
                time_converter.refresh();
                agent_access.flush(std::time::Instant::now());
                match refresh_kernel_counters(&kernel_counters, telemetry) {
                    Ok(()) => counter_read_failed = false,
                    Err(err) if !counter_read_failed => {
                        warn!(error = %err, "failed to read Linux eBPF kernel counters");
                        counter_read_failed = true;
                    }
                    Err(_) => {}
                }
            }

            Ok(mut guard) = process_fd.readable_mut() => {
                let rb: &mut RingBuf<MapData> = guard.get_inner_mut();
                drain_process_ring(rb, &tx, telemetry, time_converter, &mut agent_access);
                guard.clear_ready();
            }

            Ok(mut guard) = network_fd.readable_mut() => {
                // A DNS answer is submitted before the connection that uses
                // it, but lives in another ring. Drain DNS first so the answer
                // reaches the DNS cache before the connection is normalized.
                drain_dns_ring(dns_fd.get_mut(), &tx, telemetry, time_converter);
                let rb: &mut RingBuf<MapData> = guard.get_inner_mut();
                drain_network_ring(rb, &tx, telemetry, time_converter);
                guard.clear_ready();
            }

            Ok(mut guard) = file_fd.readable_mut() => {
                let rb: &mut RingBuf<MapData> = guard.get_inner_mut();
                let mut dir_fds = host
                    .extension::<super::LinuxHostExtension>()
                    .dir_fds
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                drain_file_ring(
                    rb,
                    &tx,
                    telemetry,
                    &mut dir_fds,
                    &mut unresolved_file_events,
                    &host,
                    time_converter,
                );
                guard.clear_ready();
            }

            Ok(mut guard) = dns_fd.readable_mut() => {
                let rb: &mut RingBuf<MapData> = guard.get_inner_mut();
                drain_dns_ring(rb, &tx, telemetry, time_converter);
                guard.clear_ready();
            }

            // Wake up periodically to check the shutdown flag even when
            // the ring buffers are idle.
            _ = tokio::time::sleep(std::time::Duration::from_millis(200)) => {}
        }
    }

    Ok(())
}

fn refresh_kernel_counters(
    counters: &PerCpuArray<MapData, KernelCounterRow>,
    telemetry: &LinuxEbpfCounters,
) -> Result<()> {
    for family in LinuxEbpfFamily::ALL {
        let values = counters
            .get(&(family.index() as u32), 0)
            .with_context(|| format!("failed to read {} counter row", family.as_str()))?;
        let sample = values
            .iter()
            .fold(LinuxEbpfKernelSample::default(), |mut total, value| {
                total.kernel_seen = total.kernel_seen.saturating_add(value.kernel_seen);
                total.kernel_submitted = total
                    .kernel_submitted
                    .saturating_add(value.kernel_submitted);
                total.kernel_ring_full = total
                    .kernel_ring_full
                    .saturating_add(value.kernel_ring_full);
                total.kernel_oversized = total
                    .kernel_oversized
                    .saturating_add(value.kernel_oversized);
                total.kernel_map_full = total.kernel_map_full.saturating_add(value.kernel_map_full);
                total.kernel_deduplicated = total
                    .kernel_deduplicated
                    .saturating_add(value.kernel_deduplicated);
                total.kernel_rate_limited = total
                    .kernel_rate_limited
                    .saturating_add(value.kernel_rate_limited);
                total.kernel_read_errors = total
                    .kernel_read_errors
                    .saturating_add(value.kernel_read_errors);
                total
            });
        telemetry.set_kernel_sample(family, sample);
    }
    Ok(())
}

// ── Ring-buffer drain helpers ────────────────────────────────────────────────

/// A source of raw ring buffer records.
///
/// The drain functions read through this trait so tests can feed them recorded
/// bytes without a loaded eBPF program.
trait RingSource {
    fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_>;
}

impl RingSource for RingBuf<MapData> {
    fn next_record(&mut self) -> Option<impl std::ops::Deref<Target = [u8]> + '_> {
        self.next()
    }
}

/// Append every record to the file named by `RUSTINEL_EBPF_RECORD`, one JSON
/// object per line, so a live run can be turned into a test fixture.
/// Costs one atomic load per record when unset.
fn record_ring_bytes(ring: &str, bytes: &[u8]) {
    use std::io::Write;
    use std::sync::{Mutex, OnceLock};
    static SINK: OnceLock<Option<Mutex<std::fs::File>>> = OnceLock::new();
    let sink = SINK.get_or_init(|| {
        let path = std::env::var_os("RUSTINEL_EBPF_RECORD")?;
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            Ok(file) => Some(Mutex::new(file)),
            Err(err) => {
                warn!(error = %err, "cannot open RUSTINEL_EBPF_RECORD file");
                None
            }
        }
    });
    if let Some(file) = sink {
        let line = format!(
            "{{\"ring\":\"{ring}\",\"hex\":\"{}\"}}\n",
            hex::encode(bytes)
        );
        let _ = file
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_all(line.as_bytes());
    }
}

fn drain_process_ring(
    rb: &mut impl RingSource,
    tx: &Sender<RawEvent>,
    telemetry: &LinuxEbpfCounters,
    time_converter: BootTimeConverter,
    agent_access: &mut super::agent_access::AgentAccessReporter,
) {
    while let Some(item) = rb.next_record() {
        let bytes: &[u8] = &item;
        record_ring_bytes("process", bytes);
        // Not a process event and not in the process counters: the probes
        // that write it do not count it either.
        if bytes.len() == std::mem::size_of::<AgentAccessEvent>() {
            if let Some(event) = parse_event::<AgentAccessEvent>(bytes) {
                agent_access.record_object(&event, time_converter, std::time::Instant::now());
            }
            continue;
        }
        telemetry.record_received(LinuxEbpfFamily::Process);
        if let Some(ev) = module_load::parse(bytes) {
            telemetry.record_decoded(LinuxEbpfFamily::Process);
            telemetry.record_emitted(LinuxEbpfFamily::Process);
            try_send(tx, module_load::build_event(&ev, time_converter));
            continue;
        }
        if let Some(ev) = process_access::parse(bytes) {
            telemetry.record_decoded(LinuxEbpfFamily::Process);
            // First, so a full queue cannot hold up an alert about tampering.
            agent_access.record_process_access(&ev, time_converter, std::time::Instant::now());
            if ev.repeated != 0 {
                telemetry.record_internal(LinuxEbpfFamily::Process);
                continue;
            }
            telemetry.record_emitted(LinuxEbpfFamily::Process);
            try_send(tx, process_access::build_event(&ev, time_converter));
            continue;
        }
        if let Some(ev) = self_injection::parse(bytes) {
            telemetry.record_decoded(LinuxEbpfFamily::Process);
            telemetry.record_emitted(LinuxEbpfFamily::Process);
            try_send(tx, self_injection::build_event(&ev, time_converter));
            continue;
        }
        if let Some(ev) = namespace::parse(bytes) {
            telemetry.record_decoded(LinuxEbpfFamily::Process);
            telemetry.record_emitted(LinuxEbpfFamily::Process);
            let host = namespace::HostIds::of_this_host();
            try_send(tx, namespace::build_event(&ev, host, time_converter));
            continue;
        }
        let Some(ev) = parse_event::<ProcessEvent>(bytes) else {
            telemetry.record_short_read(LinuxEbpfFamily::Process);
            debug!("process ring: short read ({} bytes)", bytes.len());
            continue;
        };
        telemetry.record_decoded(LinuxEbpfFamily::Process);
        if let Some(sensor_event) = build_process_event_with_clock(&ev, time_converter) {
            telemetry.record_emitted(LinuxEbpfFamily::Process);
            try_send(tx, sensor_event);
        } else {
            telemetry.record_dropped(LinuxEbpfFamily::Process);
        }
    }
}

fn drain_network_ring(
    rb: &mut impl RingSource,
    tx: &Sender<RawEvent>,
    telemetry: &LinuxEbpfCounters,
    time_converter: BootTimeConverter,
) {
    while let Some(item) = rb.next_record() {
        telemetry.record_received(LinuxEbpfFamily::Network);
        let bytes: &[u8] = &item;
        record_ring_bytes("network", bytes);
        let Some(ev) = parse_event::<NetworkEvent>(bytes) else {
            telemetry.record_short_read(LinuxEbpfFamily::Network);
            debug!("network ring: short read ({} bytes)", bytes.len());
            continue;
        };
        telemetry.record_decoded(LinuxEbpfFamily::Network);
        if let Some(sensor_event) = build_network_event_with_clock(&ev, time_converter) {
            telemetry.record_emitted(LinuxEbpfFamily::Network);
            try_send(tx, sensor_event);
        } else {
            telemetry.record_dropped(LinuxEbpfFamily::Network);
        }
    }
}

/// Drain the file ring.
///
/// `unresolved` counts events dropped because their path could not be rebuilt.
/// It lives with the poll loop rather than being recomputed per call, so the
/// size of that blind spot stays visible in the log. See
/// [`super::paths`] for when resolution fails.
fn drain_file_ring(
    rb: &mut impl RingSource,
    tx: &Sender<RawEvent>,
    telemetry: &LinuxEbpfCounters,
    dir_fds: &mut DirFdIndex,
    unresolved: &mut u64,
    host: &crate::state::HostState,
    time_converter: BootTimeConverter,
) {
    while let Some(item) = rb.next_record() {
        telemetry.record_received(LinuxEbpfFamily::File);
        let bytes: &[u8] = &item;
        record_ring_bytes("file", bytes);
        let Some(header) = parse_event::<FileEventHeader>(bytes) else {
            telemetry.record_short_read(LinuxEbpfFamily::File);
            debug!("file ring: short read ({} bytes)", bytes.len());
            continue;
        };
        if header.kind == FILE_EVENT_INDEX_RESET {
            let Some(ev) = parse_event::<FileIndexEvent>(bytes) else {
                telemetry.record_short_read(LinuxEbpfFamily::File);
                debug!("file index ring: short read ({} bytes)", bytes.len());
                continue;
            };
            telemetry.record_decoded(LinuxEbpfFamily::File);
            dir_fds.forget_process(ev.pid);
            telemetry.record_internal(LinuxEbpfFamily::File);
            continue;
        }
        let Some(ev) = parse_event::<FileEvent>(bytes) else {
            telemetry.record_short_read(LinuxEbpfFamily::File);
            debug!("file ring: short read ({} bytes)", bytes.len());
            continue;
        };
        telemetry.record_decoded(LinuxEbpfFamily::File);
        if ev.kind == FILE_EVENT_DIR_OPEN {
            if !index_dir_open(&ev, dir_fds) {
                host.record_attribution_loss();
            }
            telemetry.record_internal(LinuxEbpfFamily::File);
            continue;
        }
        dir_fds.links.observe(&ev);
        let unresolved_before = *unresolved;
        if let Some(sensor_event) =
            build_file_event_with_clock(&ev, dir_fds, unresolved, time_converter)
        {
            telemetry.record_emitted(LinuxEbpfFamily::File);
            try_send(tx, sensor_event);
        } else if *unresolved > unresolved_before {
            telemetry.record_unresolved_file();
        } else {
            telemetry.record_dropped(LinuxEbpfFamily::File);
        }
    }
}

/// Record what a freshly opened directory descriptor points at.
///
/// `dfd` holds the descriptor the open produced and `aux_dfd` the one its own
/// name was relative to, since `openat(dirfd, "sub", O_DIRECTORY)` is ordinary.
/// A directory whose own path cannot be resolved is skipped rather than indexed
/// under a guess — the next `*at` call against it then falls back to `/proc`.
fn index_dir_open(ev: &FileEvent, dir_fds: &mut DirFdIndex) -> bool {
    let raw = bytes_to_string(&ev.path);
    if raw.is_empty()
        || ev.flags & super::events::FILE_FLAG_PATH_TRUNCATED != 0
        || ev.dfd < 0
        || ev.dfd_token == 0
    {
        return false;
    }
    if ev.flags & super::events::FILE_FLAG_PATH_RESOLVED != 0 && raw.starts_with('/') {
        dir_fds.insert(ev.pid, ev.dfd, ev.dfd_token, raw);
        return true;
    }
    if let Some(path) =
        resolve_indexable_dir_path(dir_fds, ev.pid, ev.aux_dfd, ev.aux_dfd_token, &raw)
    {
        dir_fds.insert(ev.pid, ev.dfd, ev.dfd_token, path);
        return true;
    }
    false
}

fn drain_dns_ring(
    rb: &mut impl RingSource,
    tx: &Sender<RawEvent>,
    telemetry: &LinuxEbpfCounters,
    time_converter: BootTimeConverter,
) {
    while let Some(item) = rb.next_record() {
        telemetry.record_received(LinuxEbpfFamily::Dns);
        let bytes: &[u8] = &item;
        record_ring_bytes("dns", bytes);
        let Some(ev) = parse_event::<DnsEvent>(bytes) else {
            telemetry.record_short_read(LinuxEbpfFamily::Dns);
            debug!("dns ring: short read ({} bytes)", bytes.len());
            continue;
        };
        telemetry.record_decoded(LinuxEbpfFamily::Dns);
        if let Some(sensor_event) = build_dns_event_with_clock(&ev, time_converter) {
            telemetry.record_emitted(LinuxEbpfFamily::Dns);
            try_send(tx, sensor_event);
        } else {
            telemetry.record_dropped(LinuxEbpfFamily::Dns);
        }
    }
}

// ── Event builders ───────────────────────────────────────────────────────────

fn build_process_event_with_clock(
    ev: &ProcessEvent,
    time_converter: BootTimeConverter,
) -> Option<RawEvent> {
    match ev.kind {
        PROCESS_EVENT_EXEC => {
            let image = ev.executed_image()?;

            let event_time = time_converter.system_time(ev.event_time_ns);
            Some(RawEvent {
                process_name: Some(bytes_to_string(&ev.comm)).filter(|name| !name.is_empty()),
                provenance: {
                    let mut provenance = crate::models::Provenance::default();
                    if ev.exec_path_truncated != 0 {
                        provenance.mark("ExecPath", crate::models::Fidelity::Truncated);
                    }
                    if ev.args_truncated != 0 && ev.kernel_command_line().is_some() {
                        provenance.mark("CommandLine", crate::models::Fidelity::Truncated);
                    }
                    provenance
                },
                platform: Platform::Linux,
                provider: "ebpf",
                action: SensorAction::Start,
                normalization: SensorNormalization {
                    event_id: EVENT_ID_PROCESS_CREATE,
                    action_code: 1,
                },
                pid: Some(ev.pid),
                timestamp: event_time,
                source_seq: Some(ev.source_seq),
                process_start_key: process_start_key(ev.pid, ev.process_start_time),
                parent_process_start_key: process_start_key(
                    ev.parent_pid,
                    ev.parent_process_start_time,
                ),
                payload: RawPayload::Process(RawProcessEvent {
                    process_id: ev.pid,
                    parent_process_id: (ev.parent_pid != 0).then_some(ev.parent_pid),
                    // Kept out of the Sigma-facing field view for compatibility;
                    // the sensor-minted lifetime remains routing metadata above.
                    process_start_time: None,
                    image: Some(image.path),
                    command_line: ev.kernel_command_line(),
                    parent_image: None,
                    parent_command_line: None,
                    current_directory: None,
                    integrity_level: None,
                    logon_id: None,
                    user: ev.raw_effective_uid().map(RawUserId::Unix),
                    original_file_name: None,
                    product: None,
                    description: None,
                    company: None,
                    file_version: None,
                    target_image: None,
                    platform: Box::new(RawProcessPlatform::Linux(RawLinuxProcess {
                        real_user_id: Some(ev.uid),
                        identity: ev.raw_linux_identity(),
                        cgroup_id: (ev.cgroup_id != 0).then_some(ev.cgroup_id),
                        parent_process_id_derived: ev.parent_pid_derived != 0,
                        argv: ev.kernel_argv(),
                        exec_syscall: ev.exec_syscall_name(),
                        image_source: Some(image.source.to_string()),
                        image_truncated: image.truncated.then_some(true),
                        exec_path: ev.invoked_path(),
                        exec_file: ev.executed_file_flags(),
                    })),
                }),
            })
        }
        PROCESS_EVENT_EXIT => Some(RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform: Platform::Linux,
            provider: "ebpf",
            action: SensorAction::Stop,
            normalization: SensorNormalization {
                event_id: EVENT_ID_PROCESS_TERMINATE,
                action_code: 2,
            },
            pid: Some(ev.pid),
            timestamp: time_converter.system_time(ev.event_time_ns),
            source_seq: Some(ev.source_seq),
            process_start_key: process_start_key(ev.pid, ev.process_start_time),
            parent_process_start_key: None,
            payload: RawPayload::Process(RawProcessEvent {
                process_id: ev.pid,
                parent_process_id: None,
                process_start_time: None,
                image: None,
                command_line: None,
                parent_image: None,
                parent_command_line: None,
                current_directory: None,
                integrity_level: None,
                logon_id: None,
                user: ev.raw_effective_uid().map(RawUserId::Unix),
                original_file_name: None,
                product: None,
                description: None,
                company: None,
                file_version: None,
                target_image: None,
                platform: Box::new(RawProcessPlatform::Linux(RawLinuxProcess {
                    real_user_id: Some(ev.uid),
                    identity: ev.raw_linux_identity(),
                    cgroup_id: (ev.cgroup_id != 0).then_some(ev.cgroup_id),
                    parent_process_id_derived: false,
                    argv: Vec::new(),
                    exec_syscall: None,
                    image_source: None,
                    image_truncated: None,
                    exec_path: None,
                    exec_file: None,
                })),
            }),
        }),
        PROCESS_EVENT_FORK => Some(RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform: Platform::Linux,
            provider: "ebpf",
            action: SensorAction::Fork,
            normalization: SensorNormalization {
                event_id: 0,
                action_code: 3,
            },
            pid: Some(ev.pid),
            timestamp: time_converter.system_time(ev.event_time_ns),
            source_seq: Some(ev.source_seq),
            process_start_key: process_start_key(ev.pid, ev.process_start_time),
            parent_process_start_key: process_start_key(
                ev.parent_pid,
                ev.parent_process_start_time,
            ),
            payload: RawPayload::Process(RawProcessEvent {
                process_id: ev.pid,
                parent_process_id: (ev.parent_pid != 0).then_some(ev.parent_pid),
                process_start_time: None,
                image: None,
                command_line: None,
                parent_image: None,
                parent_command_line: None,
                current_directory: None,
                integrity_level: None,
                logon_id: None,
                user: None,
                original_file_name: None,
                product: None,
                description: None,
                company: None,
                file_version: None,
                target_image: None,
                platform: Box::new(RawProcessPlatform::Linux(RawLinuxProcess {
                    real_user_id: None,
                    identity: Default::default(),
                    cgroup_id: (ev.cgroup_id != 0).then_some(ev.cgroup_id),
                    parent_process_id_derived: ev.parent_pid_derived != 0,
                    argv: Vec::new(),
                    exec_syscall: None,
                    image_source: None,
                    image_truncated: None,
                    exec_path: None,
                    exec_file: None,
                })),
            }),
        }),
        _ => None,
    }
}

fn build_network_event_with_clock(
    ev: &NetworkEvent,
    time_converter: BootTimeConverter,
) -> Option<RawEvent> {
    use super::socket_tuple_abi::{
        INBOUND, NETWORK_KIND_MASK, NETWORK_LISTEN, NETWORK_RAW_SOCKET, NETWORK_UDP_SEND,
        TUPLE_MEASURED,
    };

    let mut fields = NetworkConnectionFields {
        process_id: Some(ev.pid.to_string()),
        user: linux_user_id(ev.uid),
        ..Default::default()
    };
    let measured = ev.tuple_flags & TUPLE_MEASURED != 0;
    let action = match ev.tuple_flags & NETWORK_KIND_MASK {
        NETWORK_LISTEN if ev.ret == 0 && measured && ev.sport != 0 => {
            fields.source_ip = Some(network_ip(ev.af, ev.saddr)?.to_string());
            fields.source_port = Some(ev.sport.to_string());
            SensorAction::Listen
        }
        NETWORK_UDP_SEND if ev.ret >= 0 && ev.protocol == 17 => {
            set_network_destination(ev, &mut fields)?;
            fields.initiated = Some(true);
            SensorAction::UdpSend
        }
        NETWORK_RAW_SOCKET if ev.ret >= 0 => {
            fields.protocol = Some(raw_socket_protocol(ev.af, ev.socket_protocol));
            SensorAction::RawSocket
        }
        0 if connect_result_is_connection(ev.ret) => {
            set_network_destination(ev, &mut fields)?;
            if measured {
                fields.source_ip = Some(network_ip(ev.af, ev.saddr)?.to_string());
                fields.source_port = Some(ev.sport.to_string());
            }
            fields.initiated = Some(ev.tuple_flags & INBOUND == 0);
            SensorAction::Connect
        }
        _ => return None,
    };
    if action != SensorAction::RawSocket {
        fields.protocol = ev.transport().map(str::to_string);
    }
    let normalization = row_for_action(EventCategory::Network, action).map_or(
        SensorNormalization {
            event_id: EVENT_ID_NETWORK_CONNECT,
            action_code: 0,
        },
        |row| row.normalization(),
    );

    Some(RawEvent {
        process_name: None,
        provenance: Default::default(),
        platform: Platform::Linux,
        provider: "ebpf",
        action,
        normalization,
        pid: Some(ev.pid),
        timestamp: time_converter.system_time(ev.event_time_ns),
        source_seq: Some(ev.source_seq),
        process_start_key: process_start_key(ev.pid, ev.process_start_time),
        parent_process_start_key: None,
        payload: RawPayload::Network(fields),
    })
}

fn network_ip(family: u16, address: [u8; 16]) -> Option<IpAddr> {
    use super::socket_tuple_abi::{AF_INET, AF_INET6};

    match family {
        AF_INET => Some(Ipv4Addr::new(address[0], address[1], address[2], address[3]).into()),
        AF_INET6 => Some(Ipv6Addr::from(address).into()),
        _ => None,
    }
}

fn set_network_destination(ev: &NetworkEvent, fields: &mut NetworkConnectionFields) -> Option<()> {
    let ip = network_ip(ev.af, ev.daddr)?;
    if ev.dport == 0 || ip.is_unspecified() {
        return None;
    }
    fields.destination_ip = Some(ip.to_string());
    fields.destination_port = Some(ev.dport.to_string());
    Some(())
}

fn raw_socket_protocol(family: u16, protocol: u32) -> String {
    use super::socket_tuple_abi::{AF_INET, AF_INET6, AF_PACKET};

    match (family, protocol) {
        (AF_PACKET, _) => format!("ethertype:0x{protocol:04x}"),
        (AF_INET, 1) => "icmp".to_string(),
        (AF_INET6, 58) => "icmpv6".to_string(),
        (AF_INET | AF_INET6, _) => format!("ip:{protocol}"),
        _ => format!("family:{family}:{protocol}"),
    }
}

fn build_file_event_with_clock(
    ev: &FileEvent,
    dir_fds: &DirFdIndex,
    unresolved: &mut u64,
    time_converter: BootTimeConverter,
) -> Option<RawEvent> {
    let raw_path = bytes_to_string(&ev.path);
    if raw_path.is_empty() {
        return None;
    }

    let action = match ev.kind {
        FILE_EVENT_CREATE | FILE_EVENT_LINK | FILE_EVENT_SYMLINK => SensorAction::Create,
        FILE_EVENT_DELETE => SensorAction::Delete,
        FILE_EVENT_RENAME => SensorAction::Rename,
        FILE_EVENT_CHANGE => SensorAction::Modify,
        _ => return None,
    };
    let normalization = SensorNormalization::for_file_action(action)
        .expect("file actions are covered by the shared file normalization table");

    // When the kernel already walked `file->f_path` to the mount-namespace
    // root, use that host-view path directly without consulting `/proc` or
    // `DirFdIndex`. Otherwise reconstruct from `DirFdIndex` / `/proc` and
    // prefix any chroot root (kernel-captured or from `/proc/<pid>/root`).
    let kernel_resolved =
        ev.flags & super::events::FILE_FLAG_PATH_RESOLVED != 0 && raw_path.starts_with('/');
    let captured_root = (ev.kind != FILE_EVENT_RENAME
        && ev.flags & super::events::FILE_FLAG_ROOT_CAPTURED != 0)
        .then(|| bytes_to_string(&ev.aux_path))
        .filter(|root| root.starts_with('/') && root != "/");
    let target_filename = if kernel_resolved {
        raw_path.clone()
    } else {
        let Some(resolved) = resolve_at_path_with_root(
            dir_fds,
            ev.pid,
            ev.dfd,
            ev.dfd_token,
            &raw_path,
            captured_root.as_deref(),
        ) else {
            *unresolved += 1;
            if *unresolved == 1 || unresolved.is_multiple_of(1000) {
                debug!(
                    unresolved_file_events = *unresolved,
                    raw_path = %raw_path,
                    "Dropping file event whose path could not be resolved"
                );
            }
            return None;
        };
        resolved
    };

    // Rename resolves its two names independently: they carry separate
    // descriptors and `renameat(olddfd, .., newdfd, ..)` may cross directories.
    // A source that cannot be resolved is omitted rather than guessed, which
    // keeps the event's target usable.
    let source_filename = (ev.kind == FILE_EVENT_RENAME)
        .then(|| bytes_to_string(&ev.aux_path))
        .filter(|value| !value.is_empty())
        .and_then(|value| resolve_at_path(dir_fds, ev.pid, ev.aux_dfd, ev.aux_dfd_token, &value));

    let link = link_details(ev, dir_fds, &target_filename);
    let user = linux_user_id(ev.uid);
    let path_truncated = truncation_marker(ev.flags, source_filename.is_some()).map(str::to_string);

    Some(RawEvent {
        process_name: Some(bytes_to_string(&ev.comm)).filter(|name| !name.is_empty()),
        provenance: {
            let mut provenance = crate::models::Provenance::default();
            if !kernel_resolved && (!raw_path.starts_with('/') || target_filename != raw_path) {
                provenance.mark_derived("TargetFilename");
            }
            if source_filename.is_some()
                && (!bytes_to_string(&ev.aux_path).starts_with('/')
                    || source_filename.as_deref() != Some(bytes_to_string(&ev.aux_path).as_str()))
            {
                provenance.mark_derived("SourceFilename");
            }
            if link.derived {
                provenance.mark_derived("LinkTarget");
            }
            provenance
        },
        platform: Platform::Linux,
        provider: "ebpf",
        action,
        normalization,
        pid: Some(ev.pid),
        timestamp: time_converter.system_time(ev.event_time_ns),
        source_seq: Some(ev.source_seq),
        process_start_key: process_start_key(ev.pid, ev.process_start_time),
        parent_process_start_key: None,
        payload: RawPayload::File(FileEventFields {
            source_filename,
            link_type: link.kind.map(str::to_string),
            link_target: link.target,
            target_filename: Some(target_filename),
            process_id: Some(ev.pid.to_string()),
            // `comm` is a short process name, not an executable path. Leave
            // Image absent so identity-based normalization can fill it.
            image: None,
            creation_utc_time: None,
            previous_creation_utc_time: None,
            user,
            file_identity: crate::utils::file_identity::from_linux_event(ev.device, ev.inode),
            path_truncated,
        }),
    })
}

/// Decode a raw DNS message into a DNS event.
///
/// Queries carry the question; responses also carry the answers and the
/// response code. `None` when the question does not parse, which also sheds
/// non-DNS traffic that happened to pass the kernel's header check.
fn build_dns_event_with_clock(
    ev: &DnsEvent,
    time_converter: BootTimeConverter,
) -> Option<RawEvent> {
    let payload_len = usize::from(ev.payload_len).min(ev.payload.len());
    let mut payload = &ev.payload[..payload_len];
    if ev.flags & DNS_FLAG_TCP != 0 {
        // DNS over TCP opens with a two-byte length the kernel left in place.
        payload = payload.get(2..)?;
    }

    let (query_name, qtype, query_results, query_status) = match ev.kind {
        DNS_EVENT_QUERY => match crate::sensor::dns::parse_question(payload) {
            Some((name, qtype)) => (name, Some(qtype), None, None),
            None => (truncated_name(ev, payload)?, None, None, None),
        },
        DNS_EVENT_RESPONSE => match crate::sensor::dns::parse_response(payload) {
            Some(response) => (
                response.name,
                Some(response.qtype),
                crate::sensor::dns::format_query_results(&response.answers),
                Some(response.rcode.to_string()),
            ),
            None => (truncated_name(ev, payload)?, None, None, None),
        },
        _ => return None,
    };
    // Only a cut message has no qtype: the question ends before it.
    let query_truncated = qtype.is_none().then(|| "true".to_string());
    let record_type =
        qtype.map(|qtype| crate::sensor::dns::record_type_name(qtype).unwrap_or("OTHER"));

    Some(RawEvent {
        process_name: None,
        provenance: Default::default(),
        platform: Platform::Linux,
        provider: "ebpf",
        action: SensorAction::Query,
        normalization: SensorNormalization {
            event_id: EVENT_ID_DNS_QUERY,
            action_code: 0,
        },
        pid: Some(ev.pid),
        timestamp: time_converter.system_time(ev.event_time_ns),
        source_seq: Some(ev.source_seq),
        process_start_key: process_start_key(ev.pid, ev.process_start_time),
        parent_process_start_key: None,
        payload: RawPayload::Dns(DnsQueryFields {
            query_truncated,
            user: None,
            query_name: Some(query_name),
            query_results,
            record_type: record_type.map(str::to_string),
            query_status,
            process_id: Some(ev.pid.to_string()),
            image: None,
        }),
    })
}

/// The name from a message the kernel capped at [`DNS_PAYLOAD_CAPACITY`] bytes,
/// when the question ran past the cap.
///
/// A message that was not cut, or whose cut leaves no plain labels, is not
/// DNS worth reporting and stays dropped.
fn truncated_name(ev: &DnsEvent, payload: &[u8]) -> Option<String> {
    if ev.flags & DNS_FLAG_TRUNCATED == 0 {
        return None;
    }
    crate::sensor::dns::parse_truncated_question(payload)
}

fn process_start_key(pid: u32, start_time: u64) -> Option<ProcessStartKey> {
    (start_time != 0).then_some(ProcessStartKey { pid, start_time })
}

// ── Utilities ────────────────────────────────────────────────────────────────

/// Queue a decoded event, accounting for a drop rather than blocking.
///
/// Blocking here would stall the perf-buffer poll loop and lose the events
/// behind it in the kernel instead, so overflow is shed. The count is what
/// makes that trade auditable — see [`crate::telemetry`].
fn try_send(tx: &Sender<RawEvent>, event: RawEvent) {
    // Both the full and closed cases are already counted; the reason is in the
    // rate-limited warning the telemetry module emits.
    let _ = crate::telemetry::try_send_sensor_event(tx, event);
}

fn linux_user_id(uid: u32) -> Option<String> {
    (uid != u32::MAX).then(|| uid.to_string())
}

fn attach_network_fexit(bpf: &mut LoadedEbpf) -> Result<bool> {
    let setup = (|| -> Result<_> {
        let layouts = super::task_btf::NetworkLayouts::load()?;
        let btf = aya::Btf::from_sys_fs()?;
        Array::<_, super::socket_tuple_abi::SocketOffsets>::try_from(
            bpf.map_mut("SOCKET_OFFSETS")
                .context("missing socket offsets map")?,
        )?
        .set(0, &layouts.offsets, 0)?;
        Ok((layouts, btf))
    })();
    let (layouts, btf) = match setup {
        Ok(setup) => setup,
        Err(error) => {
            let reason = format!("{error:#}");
            for feature in ["network_tuple", "network_listen", "network_udp_send"] {
                bpf.counters()
                    .record_hook(feature, "runtime_btf", false, Some(&reason));
            }
            warn!(%reason, "kernel socket tuple unavailable; using connect syscalls");
            return Ok(false);
        }
    };

    let listen = layouts.listen.and_then(|cleanup_targets| {
        let cleanup: &mut FEntry = bpf
            .program_mut("handle_listen_cleanup")
            .context("missing listen cleanup program")?
            .try_into()?;
        let mut last_error = None;
        let mut attached_target = None;
        for target in cleanup_targets {
            match cleanup
                .load(target, &btf)
                .with_context(|| format!("load {target}"))
                .and_then(|()| cleanup.attach().with_context(|| format!("attach {target}")))
            {
                Ok(_) => {
                    attached_target = Some(target);
                    break;
                }
                Err(error) => {
                    last_error = Some(error);
                }
            }
        }
        if attached_target.is_none() {
            return Err(
                last_error.unwrap_or_else(|| anyhow::anyhow!("no listen cleanup target available"))
            );
        }
        attach_socket_fexit(bpf, "handle_listen", "inet_listen", &btf)
    });
    record_network_hook(bpf, "network_listen", "handle_listen", listen);
    let udp = layouts.udp.and_then(|offsets| {
        Array::<_, super::socket_tuple_abi::UdpOffsets>::try_from(
            bpf.map_mut("UDP_OFFSETS")
                .context("missing UDP offsets map")?,
        )?
        .set(0, &offsets, 0)
        .context("write UDP offsets")
    });
    match udp {
        Ok(()) => {
            for (name, target, prototype) in [
                ("handle_udp4_send", "udp_sendmsg", layouts.udp4),
                ("handle_udp6_send", "udpv6_sendmsg", layouts.udp6),
            ] {
                let result = prototype.and_then(|()| attach_socket_fexit(bpf, name, target, &btf));
                record_network_hook(bpf, "network_udp_send", name, result);
            }
        }
        Err(error) => record_network_hook(bpf, "network_udp_send", "runtime_btf", Err(error)),
    }
    attach_socket_tuple(bpf, layouts.accept_program, &btf)
}

fn attach_socket_fexit(
    bpf: &mut LoadedEbpf,
    name: &str,
    target: &str,
    btf: &aya::Btf,
) -> Result<()> {
    let program: &mut FExit = bpf
        .program_mut(name)
        .context("missing socket program")?
        .try_into()?;
    program
        .load(target, btf)
        .with_context(|| format!("load {target}"))?;
    program
        .attach()
        .with_context(|| format!("attach {target}"))?;
    Ok(())
}

fn record_network_hook(bpf: &LoadedEbpf, feature: &str, program: &str, result: Result<()>) {
    match result {
        Ok(()) => bpf.counters().record_hook(feature, program, true, None),
        Err(error) => {
            let reason = format!("{error:#}");
            bpf.counters()
                .record_hook(feature, program, false, Some(&reason));
            warn!(program, %reason, "eBPF hook failed to attach");
        }
    }
}

fn attach_raw_socket(bpf: &mut LoadedEbpf) {
    for (program, tracepoint) in [
        ("handle_raw_socket_exit", "sys_exit_socket"),
        ("handle_raw_socket", "sys_enter_socket"),
    ] {
        let result = if let Some(reason) = TracepointLayouts::current_unavailable_reason(program) {
            Err(anyhow!("{reason}"))
        } else {
            try_attach_tracepoint(bpf, program, "syscalls", tracepoint)
        };
        let attached = result.is_ok();
        record_network_hook(bpf, "network_raw_socket", program, result);
        if !attached {
            break;
        }
        bpf.syscall_cpus.queue(program, "syscalls", tracepoint);
    }
}

/// Try the complete connection tuple tier before enabling the syscall fallback.
fn attach_socket_tuple(
    bpf: &mut LoadedEbpf,
    accept_program: Result<&'static str>,
    btf: &aya::Btf,
) -> Result<bool> {
    let mut loaded = Vec::new();
    let result = (|| -> Result<()> {
        for (name, target) in [
            ("handle_stream_connect", "inet_stream_connect"),
            ("handle_dgram_connect", "inet_dgram_connect"),
            (accept_program?, "inet_csk_accept"),
        ] {
            let program: &mut FExit = bpf
                .program_mut(name)
                .context("missing socket program")?
                .try_into()?;
            program
                .load(target, btf)
                .with_context(|| format!("load {target}"))?;
            loaded.push(name);
            program
                .attach()
                .with_context(|| format!("attach {target}"))?;
        }
        Ok(())
    })();
    if let Err(error) = result {
        for name in loaded {
            // Unloading closes every link owned by the program.
            let program: &mut FExit = bpf
                .program_mut(name)
                .expect("loaded socket program")
                .try_into()
                .expect("socket fexit program");
            program
                .unload()
                .context("cannot roll back socket tier; refusing duplicate capture")?;
        }
        let reason = format!("{error:#}");
        bpf.counters()
            .record_hook("network_tuple", "socket_fexit", false, Some(&reason));
        warn!(%reason, "kernel socket tuple unavailable; using connect syscalls");
        return Ok(false);
    }
    for name in loaded {
        bpf.counters()
            .record_hook("network_tuple", name, true, None);
        bpf.counters().record_hook("network", name, true, None);
    }
    Ok(true)
}

/// Attach the `read`/`write` DNS hooks to `ksys_read`/`ksys_write`.
///
/// There is deliberately no syscall-tracepoint fallback: those two syscalls
/// dominate every workload, and the tracepoints cost several times more per
/// call (see `ebpf/src/dns.rs`). Without kernel BTF the hooks are reported
/// unavailable and DNS over `read`/`write` is not captured; the socket
/// syscalls are unaffected.
fn attach_dns_socket_io(bpf: &mut LoadedEbpf) {
    let btf = match aya::Btf::from_sys_fs() {
        Ok(btf) => btf,
        Err(error) => {
            let reason = format!("kernel BTF unavailable: {error}");
            for program in ["handle_dns_write", "handle_dns_read"] {
                record_unavailable_hook(bpf.counters(), program, &reason);
            }
            warn!(%reason, "DNS over read/write is not captured");
            return;
        }
    };
    let write = (|| -> Result<()> {
        let program: &mut FEntry = bpf
            .program_mut("handle_dns_write")
            .context("missing DNS write program")?
            .try_into()?;
        program
            .load("ksys_write", &btf)
            .context("load ksys_write")?;
        program.attach().context("attach ksys_write")?;
        Ok(())
    })();
    let read = (|| -> Result<()> {
        let program: &mut FExit = bpf
            .program_mut("handle_dns_read")
            .context("missing DNS read program")?
            .try_into()?;
        program.load("ksys_read", &btf).context("load ksys_read")?;
        program.attach().context("attach ksys_read")?;
        Ok(())
    })();
    for (program, result) in [("handle_dns_write", write), ("handle_dns_read", read)] {
        match result {
            Ok(()) => bpf.counters().record_hook("dns", program, true, None),
            Err(error) => {
                let reason = format!("{error:#}");
                record_unavailable_hook(bpf.counters(), program, &reason);
                warn!(program, %reason, "eBPF hook failed to attach");
            }
        }
    }
}

/// Attach a hook for a system call some architectures do not have, such as
/// `open` or `fork` on arm64. Where the kernel lacks the call no process can
/// make it, so the hook is skipped instead of reported as unavailable.
fn attach_optional_tracepoint(
    bpf: &mut LoadedEbpf,
    program: &str,
    category: &str,
    name: &str,
) -> Result<()> {
    if super::tracepoint_format::tracepoint_missing_from_category(category, name) {
        debug!(
            program,
            category, name, "system call not on this kernel; hook skipped"
        );
        return Ok(());
    }
    attach_tracepoint(bpf, program, category, name)
}

fn attach_tracepoint(
    bpf: &mut LoadedEbpf,
    program: &str,
    category: &str,
    name: &str,
) -> Result<()> {
    if let Some(reason) = TracepointLayouts::current_unavailable_reason(program) {
        record_unavailable_hook(bpf.counters(), program, reason);
        warn!(program, category, name, reason, "eBPF hook is unavailable");
        return Ok(());
    }
    if !tracepoint_exists(category, name) {
        let reason = format!("tracepoint {category}/{name} is unavailable");
        record_unavailable_hook(bpf.counters(), program, &reason);
        warn!(program, category, name, "eBPF hook is unavailable");
        return Ok(());
    }

    if let Err(err) = try_attach_tracepoint(bpf, program, category, name) {
        let reason = format!("{err:#}");
        record_unavailable_hook(bpf.counters(), program, &reason);
        warn!(program, category, name, error = %err, "eBPF hook failed to attach");
        return Ok(());
    }
    for feature in features_for_program(program) {
        bpf.counters().record_hook(feature, program, true, None);
    }
    bpf.syscall_cpus.queue(program, category, name);
    Ok(())
}

fn try_attach_tracepoint(
    bpf: &mut LoadedEbpf,
    program: &str,
    category: &str,
    name: &str,
) -> Result<()> {
    let prog: &mut TracePoint = bpf
        .program_mut(program)
        .with_context(|| format!("program '{}' not found in eBPF object", program))?
        .try_into()
        .with_context(|| format!("program '{}' is not a TracePoint", program))?;

    prog.load()
        .with_context(|| format!("failed to load tracepoint '{}'", program))?;

    prog.attach(category, name)
        .with_context(|| format!("failed to attach '{}' to {}/{}", program, category, name))?;

    Ok(())
}

fn attach_kprobe(bpf: &mut LoadedEbpf, program: &str, function: &str) -> Result<()> {
    if let Err(err) = try_attach_kprobe(bpf, program, function) {
        let reason = format!("{err:#}");
        record_unavailable_hook(bpf.counters(), program, &reason);
        warn!(program, function, error = %err, "eBPF hook failed to attach");
        return Ok(());
    }
    for feature in features_for_program(program) {
        bpf.counters().record_hook(feature, program, true, None);
    }
    Ok(())
}

/// The kernel function behind the `bpf` system call.
#[cfg(target_arch = "x86_64")]
const SYS_BPF: &str = "__x64_sys_bpf";
#[cfg(target_arch = "aarch64")]
const SYS_BPF: &str = "__arm64_sys_bpf";
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_BPF: &str = "sys_bpf";

/// Attach a probe that is already loaded to one more function.
#[cfg(target_arch = "x86_64")]
fn attach_loaded_kprobe(bpf: &mut LoadedEbpf, program: &str, function: &str) -> Result<()> {
    let prog: &mut KProbe = bpf
        .program_mut(program)
        .with_context(|| format!("program '{program}' not found in eBPF object"))?
        .try_into()?;
    prog.attach(function, 0)
        .with_context(|| format!("failed to attach '{program}' to {function}"))?;
    Ok(())
}

/// Attach `program` to `function`, and `<program>_exit` to the return of
/// `answered_by`, which gives the kernel's answer.
fn attach_answered_kprobe(bpf: &mut LoadedEbpf, program: &str, function: &str, answered_by: &str) {
    // The return probe sends what the entry probe notes, so it goes first;
    // without it the entry probe would only fill the pending map.
    let exit = format!("{program}_exit");
    if let Err(err) = try_attach_kprobe(bpf, &exit, answered_by) {
        let reason = format!("{err:#}");
        record_unavailable_hook(bpf.counters(), &exit, &reason);
        warn!(program = %exit, function = answered_by, %reason, "eBPF hook failed to attach");
        return;
    }
    for feature in features_for_program(&exit) {
        bpf.counters().record_hook(feature, &exit, true, None);
    }
    let _ = attach_kprobe(bpf, program, function);
}

/// Attach the agent access probes, then store the IDs of every object the
/// agent loaded, theirs included. Runs after the last other program loads and
/// before the freeze.
fn attach_agent_access(bpf: &mut LoadedEbpf) -> super::agent_access::AgentObjects {
    use rustinel_ebpf_common::agent_access_abi::{
        ACCESS_BPF_LINK, ACCESS_BPF_MAP, ACCESS_BPF_PROG,
    };
    attach_answered_kprobe(bpf, "handle_bpf_request", "security_bpf", SYS_BPF);
    // 32-bit x86 programs enter `bpf` through a function of their own, which
    // kernels without 32-bit support do not have.
    #[cfg(target_arch = "x86_64")]
    if let Err(error) = attach_loaded_kprobe(bpf, "handle_bpf_request_exit", "__ia32_sys_bpf") {
        debug!(reason = %format!("{error:#}"), "32-bit bpf requests are not watched");
    }
    let objects = super::agent_access::AgentObjects::collect(bpf);
    match objects.store(bpf) {
        Ok(()) => {
            bpf.counters()
                .record_hook("agent_bpf_access", "object_ids", true, None);
            info!(
                maps = objects.count(ACCESS_BPF_MAP),
                programs = objects.count(ACCESS_BPF_PROG),
                links = objects.count(ACCESS_BPF_LINK),
                "Agent eBPF objects registered for access alerts"
            );
        }
        Err(error) => {
            let reason = format!("{error:#}");
            bpf.counters()
                .record_hook("agent_bpf_access", "object_ids", false, Some(&reason));
            warn!(%reason, "Access to the agent's eBPF objects will not be reported");
        }
    }
    objects
}

/// Attach the probes that report access the kernel refuses before it calls the
/// security hook; see `ebpf/src/refused_access.rs`.
fn attach_refused_access(bpf: &mut LoadedEbpf) {
    let (exit, function) = ("handle_ptrace_check_exit", "__ptrace_may_access");
    let (exit, function) = match try_attach_kprobe(bpf, exit, function) {
        Ok(()) => (exit, function),
        Err(error) => {
            // The function is `static`, so a kernel can lack its symbol.
            let reason = format!("{error:#}; refused ptrace attaches are not reported");
            record_unavailable_hook(bpf.counters(), exit, &reason);
            warn!(program = exit, function, %reason, "eBPF hook failed to attach");
            let (exit, function) = ("handle_ptrace_check_bool_exit", "ptrace_may_access");
            if let Err(error) = try_attach_kprobe(bpf, exit, function) {
                let reason = format!("{error:#}; refused access is not reported");
                record_unavailable_hook(bpf.counters(), exit, &reason);
                warn!(program = exit, function, %reason, "eBPF hook failed to attach");
                return;
            }
            (exit, function)
        }
    };
    for feature in features_for_program(exit) {
        bpf.counters().record_hook(feature, exit, true, None);
    }
    let _ = attach_kprobe(bpf, "handle_ptrace_check", function);
}

fn attach_file_identity(
    bpf: &mut LoadedEbpf,
    layout: &super::task_btf::FileIdentityLayout,
) -> Result<()> {
    for (program, function) in [
        (layout.unlink_program, "vfs_unlink"),
        (layout.rmdir_program, "vfs_rmdir"),
        (layout.mkdir_program, "vfs_mkdir"),
        ("handle_vfs_mkdir_identity_exit", "vfs_mkdir"),
        ("handle_vfs_rename_identity", "vfs_rename"),
        // Kernels built without CONFIG_SECURITY_PATH lack the security_path hooks.
        ("handle_link_identity", "security_path_link"),
        ("handle_link_target_path", "security_path_link"),
        ("handle_link_path", "security_path_link"),
        ("handle_symlink_path", "security_path_symlink"),
        ("handle_symlink_identity_exit", "vfs_symlink"),
    ] {
        attach_kprobe(bpf, program, function)?;
    }
    bpf.counters()
        .record_hook("file_identity", "open_fd", true, None);
    Ok(())
}

fn try_attach_kprobe(bpf: &mut LoadedEbpf, program: &str, function: &str) -> Result<()> {
    let prog: &mut KProbe = bpf
        .program_mut(program)
        .with_context(|| format!("program '{}' not found in eBPF object", program))?
        .try_into()
        .with_context(|| format!("program '{}' is not a KProbe", program))?;

    prog.load()
        .with_context(|| format!("failed to load kprobe '{}'", program))?;

    prog.attach(function, 0)
        .with_context(|| format!("failed to attach '{}' to {}", program, function))?;

    Ok(())
}

fn record_unavailable_hook(counters: &LinuxEbpfCounters, program: &str, reason: &str) {
    for feature in features_for_program(program) {
        counters.record_hook(feature, program, false, Some(reason));
    }
}

fn features_for_program(program: &str) -> &'static [&'static str] {
    match program {
        "handle_bpf_request" | "handle_bpf_request_exit" => &["agent_bpf_access"],
        "handle_ptrace_access"
        | "handle_ptrace_access_exit"
        | "handle_ptrace_check"
        | "handle_ptrace_check_exit"
        | "handle_ptrace_check_bool_exit" => &["agent_ptrace_access", "process_access"],
        "handle_ptrace_request"
        | "handle_process_vm_readv"
        | "handle_process_vm_writev"
        | "handle_pidfd_getfd"
        | "handle_ptrace_traceme"
        | "handle_ptrace_traceme_exit"
        | "handle_mem_open"
        | "handle_proc_mem_open"
        | "handle_proc_mem_open_exit" => &["process_access"],
        "handle_exec_change" | "handle_exec_map" => &["process_tampering"],
        "handle_setns"
        | "handle_setns_exit"
        | "handle_unshare"
        | "handle_unshare_exit"
        | "handle_ia32_setns"
        | "handle_ia32_setns_exit"
        | "handle_ia32_unshare"
        | "handle_ia32_unshare_exit" => &["namespace_change"],
        "handle_exec"
        | "handle_fork"
        | "handle_exit"
        | "handle_execve"
        | "handle_execveat"
        | "handle_clone"
        | "handle_clone3"
        | "handle_process_fork"
        | "handle_process_vfork" => &["process"],
        "handle_connect" | "handle_connect_exit" => &["network"],
        "handle_raw_socket" | "handle_raw_socket_exit" => &["network_raw_socket"],
        "handle_sendto"
        | "handle_sendmsg"
        | "handle_sendmmsg"
        | "handle_dns_write"
        | "handle_dns_connect"
        | "handle_dns_recvfrom"
        | "handle_dns_recvfrom_exit"
        | "handle_dns_recvmsg"
        | "handle_dns_recvmsg_exit"
        | "handle_dns_recvmmsg"
        | "handle_dns_recvmmsg_exit"
        | "handle_dns_read" => &["dns"],
        "handle_vfs_unlink_identity1"
        | "handle_vfs_unlink_identity2"
        | "handle_vfs_rmdir_identity1"
        | "handle_vfs_rmdir_identity2"
        | "handle_vfs_mkdir_identity1"
        | "handle_vfs_mkdir_identity2"
        | "handle_vfs_mkdir_identity_exit"
        | "handle_vfs_rename_identity"
        | "handle_link_identity"
        | "handle_symlink_identity_exit" => &["file_identity"],
        "handle_module_load" | "handle_module_file" | "handle_module_memory" => &["module_load"],
        _ => &["file"],
    }
}

#[cfg(test)]
fn build_process_event(ev: &ProcessEvent) -> Option<RawEvent> {
    build_process_event_with_clock(ev, BootTimeConverter::capture())
}

#[cfg(test)]
fn build_network_event(ev: &NetworkEvent) -> Option<RawEvent> {
    build_network_event_with_clock(ev, BootTimeConverter::capture())
}

#[cfg(test)]
fn build_file_event(
    ev: &FileEvent,
    dir_fds: &DirFdIndex,
    unresolved: &mut u64,
) -> Option<RawEvent> {
    build_file_event_with_clock(ev, dir_fds, unresolved, BootTimeConverter::capture())
}

pub(crate) fn build_dns_event(ev: &DnsEvent) -> Option<RawEvent> {
    build_dns_event_with_clock(ev, BootTimeConverter::capture())
}

#[cfg(test)]
mod ring_fixture_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::IocConfig;
    use crate::engine::Engine;
    use crate::ioc::{IocEngine, IocKind};
    use crate::models::{CanonicalEvent, EventFields};
    use crate::normalizer::Normalizer;
    use crate::sensor::linux::events::{
        ARGV_CAPACITY, DNS_PAYLOAD_CAPACITY, EXEC_PATH_CAPACITY, FILE_FLAG_AUX_PATH_TRUNCATED,
        FILE_FLAG_PATH_TRUNCATED, FILE_PATH_LEN,
    };
    use crate::sensor::linux::paths::AT_FDCWD;
    use crate::sensor::{RawProcessPlatform, RawUserId};
    use crate::state::HostState;
    use std::sync::Arc;

    #[test]
    fn effective_root_is_distinct_from_real_uid_and_missing_credentials() {
        use super::super::events::task_identity_abi::*;
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, 424242, "/usr/bin/example");
        raw.identity.values[EUID] = 0;
        raw.identity.valid = 1 << EUID;
        let event = build_process_event(&raw).unwrap();
        let normalizer = Normalizer::new(Arc::new(HostState::default()));
        let normalized = normalizer.normalize(&event).unwrap();
        assert_eq!(normalized.get_field("User"), Some("root"));
        assert_eq!(normalized.get_field("RealUserId"), Some("1000"));
        assert_eq!(normalized.get_field("EffectiveUserId"), Some("0"));
        let recorded = serde_json::to_value(&normalized).unwrap();
        assert_eq!(recorded["fields"]["EffectiveUserId"], "0");
        assert!(recorded["fields"].get("MountNamespace").is_none());
        let replay: crate::models::NormalizedEvent = serde_json::from_value(recorded).unwrap();
        assert_eq!(replay.get_field("EffectiveUserId"), Some("0"));

        raw.identity.valid = 0;
        let absent = normalizer
            .normalize(&build_process_event(&raw).unwrap())
            .unwrap();
        assert_eq!(absent.get_field("User"), None);
        assert_eq!(absent.get_field("EffectiveUserId"), None);
        assert_eq!(absent.get_field("RealUserId"), Some("1000"));
        assert_eq!(linux_user_id(u32::MAX), None);
    }

    /// Build a `ProcessEvent` the way the kernel would, with no argv capture.
    /// Tests that exercise argv override `args*` explicitly.
    fn raw_process_event(kind: u32, pid: u32, image: &str) -> ProcessEvent {
        ProcessEvent {
            identity: Default::default(),
            event_time_ns: 0,
            source_seq: 0,
            cgroup_id: 55,
            process_start_time: 123_456,
            parent_process_start_time: 111_222,
            kind,
            pid,
            uid: 1000,
            parent_pid: 41,
            creator_tid: 43,
            creator_tgid: 41,
            comm: fixed("bash"),
            image: fixed(image),
            args_len: 0,
            args_count: 0,
            args_truncated: 0,
            exec_path: [0u8; EXEC_PATH_CAPACITY],
            exec_path_truncated: 0,
            exec_flags: 0,
            _pad: 0,
            parent_pid_derived: 0,
            exec_syscall: 0,
            args: [0u8; ARGV_CAPACITY],
        }
    }

    /// Pack argv the way `read_argv` does: NUL-separated, `args_len` bytes.
    fn packed_argv(args: &[&str]) -> ([u8; ARGV_CAPACITY], u16, u16) {
        let mut buf = [0u8; ARGV_CAPACITY];
        let mut offset = 0usize;
        for arg in args {
            let bytes = arg.as_bytes();
            buf[offset..offset + bytes.len()].copy_from_slice(bytes);
            offset += bytes.len() + 1;
        }
        (buf, offset as u16, args.len() as u16)
    }

    fn fixed<const N: usize>(value: &str) -> [u8; N] {
        let mut buf = [0u8; N];
        let bytes = value.as_bytes();
        let len = bytes.len().min(N.saturating_sub(1));
        buf[..len].copy_from_slice(&bytes[..len]);
        buf
    }

    /// Build a file event whose paths are absolute, i.e. one that needs no
    /// `/proc` lookup to resolve.
    fn file_event(kind: u32, pid: u32, path: &str, comm: &str) -> FileEvent {
        FileEvent {
            event_time_ns: 0,
            source_seq: 0,
            kind,
            pid,
            uid: 1000,
            flags: 0,
            dfd: AT_FDCWD,
            aux_dfd: AT_FDCWD,
            dfd_token: 0,
            aux_dfd_token: 0,
            inode: 0,
            device: 0,
            _identity_pad: 0,
            path: fixed(path),
            aux_path: [0u8; FILE_PATH_LEN],
            comm: fixed(comm),
            process_start_time: 123_456,
        }
    }

    fn dns_query_payload(name: &str, qtype: u16) -> ([u8; DNS_PAYLOAD_CAPACITY], u16) {
        let mut payload = [0u8; DNS_PAYLOAD_CAPACITY];
        payload[4] = 0;
        payload[5] = 1;

        let mut pos = crate::sensor::dns::HEADER_LEN;
        for label in name.split('.') {
            let bytes = label.as_bytes();
            payload[pos] = bytes.len() as u8;
            pos += 1;
            payload[pos..pos + bytes.len()].copy_from_slice(bytes);
            pos += bytes.len();
        }
        payload[pos] = 0;
        pos += 1;
        payload[pos..pos + 2].copy_from_slice(&qtype.to_be_bytes());
        pos += 2;
        payload[pos..pos + 2].copy_from_slice(&1u16.to_be_bytes());
        pos += 2;

        (payload, pos as u16)
    }

    /// A response to an A query for `name` carrying one A record per address,
    /// each owner name compressed back to the question.
    fn dns_response_payload(
        name: &str,
        addresses: &[[u8; 4]],
    ) -> ([u8; DNS_PAYLOAD_CAPACITY], u16) {
        let (mut payload, len) = dns_query_payload(name, 1);
        let mut pos = usize::from(len);
        payload[2] = 0x81;
        payload[3] = 0x80;
        payload[6..8].copy_from_slice(&(addresses.len() as u16).to_be_bytes());
        for address in addresses {
            let record: Vec<u8> = [
                &[0xc0, crate::sensor::dns::HEADER_LEN as u8][..],
                &1u16.to_be_bytes()[..],
                &1u16.to_be_bytes()[..],
                &60u32.to_be_bytes()[..],
                &4u16.to_be_bytes()[..],
                &address[..],
            ]
            .concat();
            payload[pos..pos + record.len()].copy_from_slice(&record);
            pos += record.len();
        }
        (payload, pos as u16)
    }

    fn raw_dns_event(
        kind: u32,
        (payload, payload_len): ([u8; DNS_PAYLOAD_CAPACITY], u16),
    ) -> DnsEvent {
        DnsEvent {
            event_time_ns: 0,
            source_seq: 0,
            kind,
            pid: 4242,
            uid: 1000,
            fd: 5,
            payload_len,
            flags: 0,
            _pad1: 0,
            process_start_time: 123_456,
            payload,
        }
    }

    fn raw_dns_query(name: &str, qtype: u16) -> DnsEvent {
        raw_dns_event(DNS_EVENT_QUERY, dns_query_payload(name, qtype))
    }

    fn test_normalizer() -> Normalizer {
        Normalizer::new(Arc::new(HostState::default()))
    }

    fn normalized_raw_dns_query(name: &str) -> crate::models::NormalizedEvent {
        let raw = raw_dns_query(name, 1);
        let event = build_dns_event(&raw).expect("raw dns event should build");
        test_normalizer()
            .normalize(&event)
            .expect("raw dns event should normalize")
    }

    /// Never a live pid: above every possible `/proc/sys/kernel/pid_max`.
    const DEAD_PID: u32 = u32::MAX;

    #[test]
    fn build_process_exec_event_emits_start() {
        let raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/usr/bin/bash");

        let event = build_process_event(&raw).expect("process exec should build");
        assert_eq!(event.action, SensorAction::Start);
        assert_eq!(event.normalization.event_id, EVENT_ID_PROCESS_CREATE);
        assert_eq!(
            event.process_start_key,
            Some(ProcessStartKey {
                pid: DEAD_PID,
                start_time: 123_456,
            })
        );

        match event.payload {
            RawPayload::Process(fields) => {
                assert_eq!(fields.image.as_deref(), Some("/usr/bin/bash"));
                assert_eq!(fields.process_id, DEAD_PID);
                assert!(matches!(*fields.platform, RawProcessPlatform::Linux(_)));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_process_fork_event_emits_internal_lineage_update() {
        let raw = raw_process_event(PROCESS_EVENT_FORK, 42, "");

        let event = build_process_event(&raw).expect("process fork should build");
        assert_eq!(event.action, SensorAction::Fork);
        assert_eq!(event.normalization.action_code, 3);
        assert_eq!(
            event.process_start_key,
            Some(ProcessStartKey {
                pid: 42,
                start_time: 123_456,
            })
        );
        assert_eq!(
            event.parent_process_start_key,
            Some(ProcessStartKey {
                pid: 41,
                start_time: 111_222,
            })
        );
        match event.payload {
            RawPayload::Process(fields) => {
                assert_eq!(fields.parent_process_id, Some(41));
                assert!(fields.image.is_none());
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_process_exec_uses_fork_time_parent_identity_and_cgroup() {
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/usr/bin/bash");
        raw.identity.valid = 1 << super::super::events::task_identity_abi::EUID;
        raw.identity.values[super::super::events::task_identity_abi::EUID] = 1000;

        let event = build_process_event(&raw).expect("process exec should build");
        assert_eq!(
            event.parent_process_start_key,
            Some(ProcessStartKey {
                pid: 41,
                start_time: 111_222,
            })
        );
        match event.payload {
            RawPayload::Process(fields) => {
                assert_eq!(fields.parent_process_id, Some(41));
                assert_eq!(fields.user, Some(RawUserId::Unix(1000)));
                let RawProcessPlatform::Linux(source) = *fields.platform else {
                    panic!("expected Linux process facts")
                };
                assert_eq!(source.cgroup_id, Some(55));
                assert!(!source.parent_process_id_derived);
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn process_that_predates_sensor_does_not_invent_a_parent() {
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/usr/bin/bash");
        raw.parent_pid = 0;
        raw.parent_process_start_time = 0;
        raw.creator_tid = 0;
        raw.creator_tgid = 0;

        let event = build_process_event(&raw).expect("process exec should build");
        assert!(event.parent_process_start_key.is_none());
        match event.payload {
            RawPayload::Process(fields) => assert!(fields.parent_process_id.is_none()),
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn fork_map_eviction_leaves_parent_unattributed() {
        // An LRU miss is encoded as a zeroed relationship in the kernel event.
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/usr/bin/bash");
        raw.parent_pid = 0;
        raw.parent_process_start_time = 0;
        raw.creator_tid = 0;
        raw.creator_tgid = 0;

        let event = build_process_event(&raw).expect("process exec should build");
        assert!(event.parent_process_start_key.is_none());
        match event.payload {
            RawPayload::Process(fields) => assert!(fields.parent_process_id.is_none()),
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn clone_parent_approximation_is_marked_derived() {
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/usr/bin/bash");
        raw.parent_pid_derived = 1;

        let event = build_process_event(&raw).expect("process exec should build");
        let normalized = test_normalizer()
            .normalize(&event)
            .expect("process exec should normalize");
        assert!(normalized.provenance.entries().iter().any(|entry| {
            entry.field == "ParentProcessId" && entry.fidelity == crate::models::Fidelity::Derived
        }));
    }

    #[test]
    fn repeated_exec_keeps_parent_but_mints_a_new_identity() {
        let first = raw_process_event(PROCESS_EVENT_EXEC, 42, "/usr/bin/first");
        let mut second = raw_process_event(PROCESS_EVENT_EXEC, 42, "/usr/bin/second");
        second.process_start_time = 654_321;

        let first = build_process_event(&first).expect("first exec should build");
        let second = build_process_event(&second).expect("second exec should build");
        assert_ne!(first.process_start_key, second.process_start_key);
        assert_eq!(
            first.parent_process_start_key,
            second.parent_process_start_key
        );
    }

    #[test]
    fn build_process_exec_event_keeps_relative_kernel_image() {
        let raw = unresolved_exec_event(std::process::id(), "./rustinel");

        let event = build_process_event(&raw).expect("process exec should build");
        match event.payload {
            RawPayload::Process(fields) => {
                assert_eq!(fields.image.as_deref(), Some("./rustinel"));
                assert!(matches!(*fields.platform, RawProcessPlatform::Linux(_)));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_process_exec_event_uses_kernel_argv_for_a_dead_process() {
        // The command line comes entirely from the kernel snapshot.
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/bin/true");
        let (args, args_len, args_count) = packed_argv(&["/bin/true", "--quiet"]);
        raw.args = args;
        raw.args_len = args_len;
        raw.args_count = args_count;

        let event = build_process_event(&raw).expect("process exec should build");
        match event.payload {
            RawPayload::Process(fields) => {
                assert_eq!(fields.command_line.as_deref(), Some("/bin/true --quiet"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn exec_keeps_argv_boundaries_and_the_entry_point_for_the_auditd_view() {
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/bin/sh");
        // An argument with a space and an empty argument each stay one entry.
        let (args, args_len, args_count) = packed_argv(&["sh", "-c id", "", "x"]);
        raw.args = args;
        raw.args_len = args_len;
        raw.args_count = args_count;
        raw.exec_syscall = crate::sensor::linux::events::EXEC_SYSCALL_EXECVEAT;

        let event = build_process_event(&raw).expect("process exec should build");
        let RawPayload::Process(process) = event.payload else {
            panic!("unexpected payload");
        };
        let RawProcessPlatform::Linux(source) = process.platform.as_ref() else {
            panic!("expected a Linux process");
        };
        assert_eq!(source.argv, ["sh", "-c id", "", "x"]);
        assert_eq!(source.exec_syscall, Some("execveat"));

        let exec = process.compatibility_fields().exec.expect("exec metadata");
        assert_eq!(
            exec.argv.as_deref(),
            Some(["sh", "-c id", "", "x"].map(String::from).as_slice())
        );
        assert_eq!(exec.exec_syscall.as_deref(), Some("execveat"));
    }

    #[test]
    fn exec_without_a_kernel_snapshot_has_no_argv_or_entry_point() {
        let raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/bin/true");

        let event = build_process_event(&raw).expect("process exec should build");
        let RawPayload::Process(process) = event.payload else {
            panic!("unexpected payload");
        };
        let RawProcessPlatform::Linux(source) = process.platform.as_ref() else {
            panic!("expected a Linux process");
        };
        assert!(source.argv.is_empty());
        assert_eq!(source.exec_syscall, None);
    }

    #[test]
    fn kernel_command_line_ignores_bytes_past_args_len() {
        let (mut args, args_len, args_count) = packed_argv(&["/bin/ls", "-la"]);
        // Stale bytes from a previous capture must never leak into the event.
        args[args_len as usize..args_len as usize + 5].copy_from_slice(b"stale");

        let event = ProcessEvent {
            args,
            args_len,
            args_count,
            ..raw_process_event(PROCESS_EVENT_EXEC, 42, "/bin/ls")
        };
        assert_eq!(event.kernel_command_line().as_deref(), Some("/bin/ls -la"));
    }

    #[test]
    fn kernel_command_line_is_none_without_a_capture() {
        let event = raw_process_event(PROCESS_EVENT_EXEC, 42, "/bin/ls");
        assert!(event.kernel_command_line().is_none());
    }

    #[test]
    fn kernel_argv_capture_handles_over_128_bytes_exact_capacity_and_overflow() {
        use crate::models::Fidelity;
        use rustinel_ebpf_common::{argv::capture_argv, events::ARGV_SCRATCH_CAPACITY};

        let capture_into_event = |args: &[&str]| -> (ProcessEvent, RawEvent) {
            let mut scratch = [0u8; ARGV_SCRATCH_CAPACITY];
            let cap = capture_argv(
                &mut scratch,
                |index| Ok(args.get(index).map(|arg| arg.as_bytes())),
                |arg, dest| {
                    let copy_len = arg.len().min(dest.len() - 1);
                    dest[..copy_len].copy_from_slice(&arg[..copy_len]);
                    dest[copy_len] = 0;
                    Ok(copy_len)
                },
                |offset| offset & (ARGV_CAPACITY - 1),
            );
            let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, "/bin/true");
            raw.args.copy_from_slice(&scratch[..ARGV_CAPACITY]);
            raw.args_len = cap.len;
            raw.args_count = cap.count;
            raw.args_truncated = cap.truncated;
            let event = build_process_event(&raw).expect("process exec should build");
            (raw, event)
        };

        // > 128 bytes: must not wrap or overwrite argv[0].
        let a = "a".repeat(60);
        let b = "b".repeat(60);
        let c = "c".repeat(60);
        let d = "d".repeat(60);
        let long_args = [
            "/bin/true",
            a.as_str(),
            b.as_str(),
            c.as_str(),
            d.as_str(),
            "--tail",
        ];
        let (raw, event) = capture_into_event(&long_args);
        assert_eq!(raw.args_truncated, 0);
        assert!(raw.args_len as usize > 128);
        assert!(!event.provenance.has("CommandLine", Fidelity::Truncated));
        let RawPayload::Process(process) = event.payload else {
            panic!("unexpected payload");
        };
        assert_eq!(
            process.command_line.as_deref(),
            Some(long_args.join(" ").as_str())
        );
        let RawProcessPlatform::Linux(source) = process.platform.as_ref() else {
            panic!("expected a Linux process");
        };
        assert_eq!(source.argv, long_args);

        // Exact capacity (8 * 64 = 512 bytes): complete, not truncated.
        let exact_owned: Vec<String> = (0..8)
            .map(|i| std::iter::repeat_n((b'a' + i as u8) as char, 63).collect())
            .collect();
        let exact_refs: Vec<&str> = exact_owned.iter().map(String::as_str).collect();
        let (raw, event) = capture_into_event(&exact_refs);
        assert_eq!(raw.args_len as usize, ARGV_CAPACITY);
        assert_eq!(raw.args_count, 8);
        assert_eq!(raw.args_truncated, 0);
        assert!(!event.provenance.has("CommandLine", Fidelity::Truncated));

        // > capacity: truncated, leading arguments intact.
        let mut over_owned = exact_owned.clone();
        over_owned.push(String::from("overflow"));
        let over_refs: Vec<&str> = over_owned.iter().map(String::as_str).collect();
        let (raw, event) = capture_into_event(&over_refs);
        assert_eq!(raw.args_len as usize, ARGV_CAPACITY);
        assert_eq!(raw.args_count, 8);
        assert_eq!(raw.args_truncated, 1);
        assert!(event.provenance.has("CommandLine", Fidelity::Truncated));
        let RawPayload::Process(process) = event.payload else {
            panic!("unexpected payload");
        };
        let RawProcessPlatform::Linux(source) = process.platform.as_ref() else {
            panic!("expected a Linux process");
        };
        assert_eq!(source.argv, exact_owned);
    }

    /// An exec event whose file could not be resolved in the kernel.
    fn unresolved_exec_event(pid: u32, exec_path: &str) -> ProcessEvent {
        let mut raw = raw_process_event(PROCESS_EVENT_EXEC, pid, "");
        raw.exec_path = fixed(exec_path);
        raw
    }

    fn normalized_exec(raw: &ProcessEvent) -> crate::models::NormalizedEvent {
        test_normalizer()
            .normalize(&build_process_event(raw).expect("exec should build"))
            .expect("exec should normalize")
    }

    #[test]
    fn image_is_the_executed_file_and_exec_path_the_invoked_one() {
        use crate::sensor::linux::events::{
            EXEC_FILE_MEASURED, EXEC_FILE_MEMFD, EXEC_FILE_SUID, EXEC_FILE_UNLINKED,
        };
        for (image, exec_path, flags, set) in [
            ("/usr/bin/bash", "/tmp/x.sh", 0, None),
            ("/usr/bin/python3.12", "/usr/bin/python3", 0, None),
            (
                "/usr/lib/systemd/systemd-executor",
                "/proc/self/fd/15",
                0,
                None,
            ),
            (
                "/usr/bin/passwd",
                "passwd",
                EXEC_FILE_SUID,
                Some("ExecSuid"),
            ),
            (
                "/tmp/gone",
                "./gone",
                EXEC_FILE_UNLINKED,
                Some("ExecUnlinked"),
            ),
            (
                "memfd:payload",
                "/dev/fd/3",
                EXEC_FILE_MEMFD,
                Some("ExecMemfd"),
            ),
        ] {
            let mut raw = raw_process_event(PROCESS_EVENT_EXEC, DEAD_PID, image);
            raw.exec_path = fixed(exec_path);
            raw.exec_flags = EXEC_FILE_MEASURED | flags;

            let event = normalized_exec(&raw);
            assert_eq!(event.get_field("Image"), Some(image));
            assert_eq!(event.get_field("ImageSource"), Some("exe_file"));
            assert_eq!(event.get_field("ImageTruncated"), None);
            assert_eq!(event.get_field("ExecPath"), Some(exec_path));
            for field in ["ExecMemfd", "ExecUnlinked", "ExecSuid", "ExecSgid"] {
                let expected = if Some(field) == set { "true" } else { "false" };
                assert_eq!(event.get_field(field), Some(expected), "{image}: {field}");
            }
        }
    }

    #[test]
    fn an_unresolved_file_falls_back_to_the_invoked_path() {
        let event = normalized_exec(&unresolved_exec_event(DEAD_PID, "/proc/self/fd/3"));
        assert_eq!(event.get_field("Image"), Some("/proc/self/fd/3"));
        assert_eq!(event.get_field("ImageSource"), Some("execve"));
        assert_eq!(event.get_field("ExecPath"), Some("/proc/self/fd/3"));
        // Not measured is not the same as false.
        for field in ["ExecMemfd", "ExecUnlinked", "ExecSuid", "ExecSgid"] {
            assert_eq!(event.get_field(field), None, "{field}");
        }

        // Neither path: nothing identifies the execution.
        assert!(build_process_event(&unresolved_exec_event(DEAD_PID, "")).is_none());
    }

    #[test]
    fn a_cut_invoked_path_truncates_image_only_when_image_fell_back() {
        use crate::models::Fidelity;
        let long = format!("/{}", "deep/".repeat(64));
        let mut raw = unresolved_exec_event(DEAD_PID, &long);
        raw.exec_path_truncated = 1;

        let event = normalized_exec(&raw);
        assert_eq!(event.get_field("Image").map(str::len), Some(255));
        assert_eq!(event.get_field("ImageTruncated"), Some("true"));
        assert!(event.provenance.has("Image", Fidelity::Truncated));
        assert!(event.provenance.has("ExecPath", Fidelity::Truncated));

        raw.image = fixed(&long);
        let event = normalized_exec(&raw);
        assert_eq!(event.get_field("Image"), Some(long.as_str()));
        assert_eq!(event.get_field("ImageTruncated"), None);
        assert!(!event.provenance.has("Image", Fidelity::Truncated));
        assert!(event.provenance.has("ExecPath", Fidelity::Truncated));
    }

    #[test]
    fn children_carry_both_paths_of_their_parent() {
        let host = Arc::new(HostState::default());
        let normalizer = Normalizer::new(Arc::clone(&host));
        let mut parent = raw_process_event(PROCESS_EVENT_EXEC, 5000, "memfd:payload");
        parent.exec_path = fixed("/proc/self/fd/3");
        parent.process_start_time = 10;
        normalizer
            .normalize(&build_process_event(&parent).unwrap())
            .unwrap();

        // A fork that never execs still names its parent to its own children.
        let mut fork = raw_process_event(PROCESS_EVENT_FORK, 5001, "");
        fork.parent_pid = 5000;
        fork.parent_process_start_time = 10;
        fork.process_start_time = 20;
        assert!(host
            .canonicalize(build_process_event(&fork).unwrap())
            .is_none());

        for (pid, start) in [(5000, 10), (5001, 20)] {
            let mut child = raw_process_event(PROCESS_EVENT_EXEC, 5002, "/usr/bin/id");
            child.exec_path = fixed("/bin/id");
            child.parent_pid = pid;
            child.parent_process_start_time = start;
            child.process_start_time = 30;
            let event = normalizer
                .normalize(&build_process_event(&child).unwrap())
                .unwrap();
            assert_eq!(event.get_field("ParentImage"), Some("memfd:payload"));
            assert_eq!(event.get_field("ParentExecPath"), Some("/proc/self/fd/3"));
            assert_eq!(event.get_field("ExecPath"), Some("/bin/id"));
        }
    }

    #[test]
    fn build_process_exit_event_emits_stop() {
        let raw = raw_process_event(PROCESS_EVENT_EXIT, 42, "");

        let event = build_process_event(&raw).expect("process exit should build");
        assert_eq!(event.action, SensorAction::Stop);
        assert!(event.process_name.is_none());
        assert_eq!(event.normalization.event_id, EVENT_ID_PROCESS_TERMINATE);
        assert_eq!(
            event.process_start_key,
            Some(ProcessStartKey {
                pid: 42,
                start_time: 123_456,
            })
        );

        match event.payload {
            RawPayload::Process(fields) => {
                assert_eq!(fields.process_id, 42);
                assert!(fields.image.is_none());
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    fn network_record(kind: u8) -> NetworkEvent {
        NetworkEvent {
            event_time_ns: 0,
            source_seq: 23,
            pid: 4242,
            uid: 1000,
            socket_protocol: 0,
            ret: 0,
            dport: 0,
            sport: 0,
            af: libc::AF_INET6 as u16,
            protocol: 0,
            tuple_flags: kind,
            daddr: [0; 16],
            saddr: [0; 16],
            process_start_time: 123_456,
        }
    }

    #[test]
    fn new_network_actions_decode_only_the_fields_the_hook_measured() {
        use super::super::socket_tuple_abi::{
            AF_PACKET, NETWORK_LISTEN, NETWORK_RAW_SOCKET, NETWORK_UDP_SEND, TUPLE_MEASURED,
        };

        let mut listen = network_record(NETWORK_LISTEN | TUPLE_MEASURED);
        listen.sport = 4445;
        listen.protocol = 6;
        let event = build_network_event(&listen).unwrap();
        assert_eq!(event.action, SensorAction::Listen);
        let RawPayload::Network(fields) = event.payload else {
            panic!("expected network fields");
        };
        assert_eq!(fields.source_ip.as_deref(), Some("::"));
        assert_eq!(fields.source_port.as_deref(), Some("4445"));
        assert_eq!(fields.protocol.as_deref(), Some("tcp"));
        assert!(fields.destination_ip.is_none());
        assert!(fields.destination_port.is_none());
        assert!(fields.initiated.is_none());
        listen.ret = -libc::EADDRINUSE;
        assert!(build_network_event(&listen).is_none());

        let mut udp = network_record(NETWORK_UDP_SEND);
        udp.ret = 32;
        udp.protocol = 17;
        udp.daddr = "2001:db8::1".parse::<Ipv6Addr>().unwrap().octets();
        udp.dport = 9999;
        let event = build_network_event(&udp).unwrap();
        assert_eq!(event.action, SensorAction::UdpSend);
        let RawPayload::Network(fields) = event.payload else {
            panic!("expected network fields");
        };
        assert_eq!(fields.destination_ip.as_deref(), Some("2001:db8::1"));
        assert_eq!(fields.destination_port.as_deref(), Some("9999"));
        assert_eq!(fields.protocol.as_deref(), Some("udp"));
        assert_eq!(fields.initiated, Some(true));
        assert!(fields.source_ip.is_none());
        assert!(fields.source_port.is_none());
        udp.ret = 0;
        assert!(build_network_event(&udp).is_some(), "empty datagrams count");
        udp.ret = -libc::EAGAIN;
        assert!(build_network_event(&udp).is_none());
        udp.ret = 1;
        udp.dport = 0;
        assert!(build_network_event(&udp).is_none());

        let mut raw = network_record(NETWORK_RAW_SOCKET);
        raw.af = AF_PACKET;
        raw.socket_protocol = 0x86dd;
        raw.ret = 9;
        let event = build_network_event(&raw).unwrap();
        assert_eq!(event.action, SensorAction::RawSocket);
        let RawPayload::Network(fields) = event.payload else {
            panic!("expected network fields");
        };
        assert_eq!(fields.protocol.as_deref(), Some("ethertype:0x86dd"));
        assert!(fields.destination_ip.is_none());
        assert!(fields.source_ip.is_none());
        assert!(fields.initiated.is_none());
        raw.ret = -libc::EPERM;
        assert!(build_network_event(&raw).is_none());
        raw.ret = 0;
        raw.tuple_flags |= NETWORK_UDP_SEND;
        assert!(build_network_event(&raw).is_none(), "ambiguous event kind");
    }

    #[test]
    fn linux_socket_actions_match_sigma_and_survive_recording() {
        use super::super::socket_tuple_abi::{
            AF_INET, AF_PACKET, NETWORK_LISTEN, NETWORK_RAW_SOCKET, NETWORK_UDP_SEND,
            TUPLE_MEASURED,
        };
        use crate::field_availability::{missing_always_fields, populated_never_fields};
        use crate::models::ecs::EcsAlert;

        let mut listen = network_record(NETWORK_LISTEN | TUPLE_MEASURED);
        listen.af = AF_INET;
        listen.saddr[..4].copy_from_slice(&[127, 0, 0, 1]);
        listen.sport = 4445;
        listen.protocol = 6;
        let mut udp = network_record(NETWORK_UDP_SEND);
        udp.af = AF_INET;
        udp.daddr[..4].copy_from_slice(&[192, 0, 2, 1]);
        udp.dport = 9999;
        udp.protocol = 17;
        let mut raw = network_record(NETWORK_RAW_SOCKET);
        raw.af = AF_PACKET;
        raw.socket_protocol = 3;

        let rules_dir = tempfile::tempdir().unwrap();
        let cases = [
            (
                listen,
                "network-listen",
                "SourcePort",
                "4445",
                SensorAction::Listen,
            ),
            (
                udp,
                "network-udp-send",
                "DestinationPort",
                "9999",
                SensorAction::UdpSend,
            ),
            (
                raw,
                "network-raw-socket",
                "Protocol",
                "ethertype:0x0003",
                SensorAction::RawSocket,
            ),
        ];
        for (_, action, field, value, _) in cases {
            std::fs::write(
                rules_dir.path().join(format!("{action}.yml")),
                format!(
                    r#"title: {action}
logsource:
  product: linux
  category: network_connection
detection:
  selection:
    Action: {action}
    {field}: '{value}'
  condition: selection
"#
                ),
            )
            .unwrap();
        }
        let mut engine = Engine::new_for_platform(Platform::Linux);
        engine.load_rules(rules_dir.path()).unwrap();
        assert!(engine.stats().failed_rules.is_empty());
        let normalizer = Normalizer::new(Arc::new(HostState::default()));
        for (record, name, field, value, action) in cases {
            let decoded = build_network_event(&record).unwrap();
            let normalized = normalizer.normalize(&decoded).unwrap();
            assert_eq!(normalized.get_field("Action"), Some(name));
            assert_eq!(normalized.get_field(field), Some(value));
            assert!(missing_always_fields(&normalized).is_empty());
            assert!(populated_never_fields(&normalized).is_empty());
            let capture = serde_json::to_vec(&normalized).unwrap();
            let replay = CanonicalEvent::from_normalized(serde_json::from_slice(&capture).unwrap());
            assert_eq!(replay.action, action);
            let alerts = engine.check_event(replay.normalized());
            assert_eq!(alerts.len(), 1);
            assert_eq!(alerts[0].rule_name, name);
            let ecs = EcsAlert::from(&alerts[0]);
            assert_eq!(ecs.event_action.as_deref(), Some(name));
            if action == SensorAction::RawSocket {
                assert_eq!(ecs.edr_network_socket_protocol.as_deref(), Some(value));
                assert!(ecs.network_transport.is_none());
            }
        }
    }

    #[test]
    fn build_network_event_omits_unmeasured_source_and_protocol_guessing() {
        let mut daddr = [0u8; 16];
        daddr[..4].copy_from_slice(&[198, 51, 100, 10]);

        let raw = NetworkEvent {
            event_time_ns: 0,
            source_seq: 0,
            pid: 77,
            uid: 1000,
            socket_protocol: 0,
            ret: 0,
            dport: 443,
            sport: 51324,
            af: 2,
            protocol: 0,
            tuple_flags: 0,
            daddr,
            saddr: {
                let mut source = [0u8; 16];
                source[..4].copy_from_slice(&[10, 0, 0, 5]);
                source
            },
            process_start_time: 123_456,
        };

        let mut measured = raw;
        measured.protocol = 6;
        measured.tuple_flags = super::super::socket_tuple_abi::TUPLE_MEASURED
            | super::super::socket_tuple_abi::INBOUND;
        match build_network_event(&measured).unwrap().payload {
            RawPayload::Network(fields) => {
                assert_eq!(fields.source_ip.as_deref(), Some("10.0.0.5"));
                assert_eq!(fields.source_port.as_deref(), Some("51324"));
                assert_eq!(fields.protocol.as_deref(), Some("tcp"));
                assert_eq!(fields.initiated, Some(false));
            }
            _ => panic!("expected network fields"),
        }

        let event = build_network_event(&raw).expect("network event should build");
        assert_eq!(
            event.process_start_key,
            Some(ProcessStartKey {
                pid: 77,
                start_time: 123_456,
            })
        );
        match event.payload {
            RawPayload::Network(fields) => {
                assert_eq!(fields.destination_ip.as_deref(), Some("198.51.100.10"));
                assert!(fields.source_ip.is_none());
                assert!(fields.source_port.is_none());
                assert!(fields.protocol.is_none());
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_network_event_reports_the_kernel_ip_protocol() {
        let mut daddr = [0u8; 16];
        daddr[..4].copy_from_slice(&[198, 51, 100, 10]);

        let mut raw = NetworkEvent {
            event_time_ns: 0,
            source_seq: 0,
            pid: 77,
            uid: 1000,
            socket_protocol: 0,
            ret: 0,
            dport: 53,
            sport: 0,
            af: 2,
            protocol: 17, // UDP
            tuple_flags: 0,
            daddr,
            saddr: [0u8; 16],
            process_start_time: 123_456,
        };

        let event = build_network_event(&raw).expect("udp connect should build");
        match event.payload {
            RawPayload::Network(fields) => assert_eq!(fields.protocol.as_deref(), Some("udp")),
            other => panic!("unexpected payload: {:?}", other),
        }

        raw.protocol = 6; // TCP
        let event = build_network_event(&raw).expect("tcp connect should build");
        match event.payload {
            RawPayload::Network(fields) => assert_eq!(fields.protocol.as_deref(), Some("tcp")),
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_network_event_supports_ipv6_and_omits_unmeasured_source() {
        let raw = NetworkEvent {
            event_time_ns: 0,
            source_seq: 0,
            pid: 88,
            uid: 1000,
            socket_protocol: 0,
            ret: 0,
            dport: 8443,
            sport: 5353,
            af: 10,
            protocol: 0,
            tuple_flags: 0,
            daddr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10).octets(),
            saddr: Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0x20).octets(),
            process_start_time: 123_456,
        };

        let mut measured = raw;
        measured.tuple_flags = super::super::socket_tuple_abi::TUPLE_MEASURED;
        match build_network_event(&measured).unwrap().payload {
            RawPayload::Network(fields) => {
                assert_eq!(fields.source_ip.as_deref(), Some("fe80::20"));
                assert_eq!(fields.source_port.as_deref(), Some("5353"));
                assert_eq!(fields.initiated, Some(true));
            }
            _ => panic!("expected IPv6 network fields"),
        }
        let event = build_network_event(&raw).expect("ipv6 network event should build");
        match event.payload {
            RawPayload::Network(fields) => {
                assert_eq!(fields.destination_ip.as_deref(), Some("2001:db8::10"));
                assert!(fields.source_ip.is_none());
                assert_eq!(fields.destination_port.as_deref(), Some("8443"));
                assert!(fields.source_port.is_none());
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_network_event_drops_failed_connect_attempts() {
        let mut daddr = [0u8; 16];
        daddr[..4].copy_from_slice(&[198, 51, 100, 10]);

        // -ECONNREFUSED, -EHOSTUNREACH, -ETIMEDOUT: an attempt was made, no
        // connection was established.
        for result in [-111, -113, -110] {
            let raw = NetworkEvent {
                event_time_ns: 0,
                source_seq: 0,
                pid: 77,
                uid: 1000,
                socket_protocol: 0,
                ret: result,
                dport: 443,
                sport: 0,
                af: 2,
                protocol: 0,
                tuple_flags: 0,
                daddr,
                saddr: [0u8; 16],
                process_start_time: 123_456,
            };

            assert!(
                build_network_event(&raw).is_none(),
                "connect() returning {result} is not a connection"
            );
        }
    }

    #[test]
    fn build_network_event_keeps_connects_still_in_progress() {
        let mut daddr = [0u8; 16];
        daddr[..4].copy_from_slice(&[198, 51, 100, 10]);

        // -EINPROGRESS is how every non-blocking client starts a connection,
        // and -EINTR leaves the kernel completing one in the background.
        for result in [0, -115, -4] {
            let raw = NetworkEvent {
                event_time_ns: 0,
                source_seq: 0,
                pid: 77,
                uid: 1000,
                socket_protocol: 0,
                ret: result,
                dport: 443,
                sport: 0,
                af: 2,
                protocol: 0,
                tuple_flags: 0,
                daddr,
                saddr: [0u8; 16],
                process_start_time: 123_456,
            };

            let event = build_network_event(&raw)
                .unwrap_or_else(|| panic!("connect() returning {result} is a connection"));
            match event.payload {
                RawPayload::Network(fields) => {
                    assert_eq!(fields.destination_ip.as_deref(), Some("198.51.100.10"));
                    assert_eq!(fields.initiated, Some(true));
                }
                other => panic!("unexpected payload: {:?}", other),
            }
        }
    }

    #[test]
    fn build_network_event_rejects_unspecified_destination() {
        let raw = NetworkEvent {
            event_time_ns: 0,
            source_seq: 0,
            pid: 77,
            uid: 1000,
            socket_protocol: 0,
            ret: 0,
            dport: 443,
            sport: 0,
            af: 2,
            protocol: 0,
            tuple_flags: 0,
            daddr: [0u8; 16],
            saddr: [0u8; 16],
            process_start_time: 123_456,
        };

        assert!(build_network_event(&raw).is_none());
    }

    #[test]
    fn build_file_event_does_not_report_comm_as_an_image_path() {
        let raw = file_event(1, 55, "/tmp/test.txt", "touch");

        let event =
            build_file_event(&raw, &DirFdIndex::new(), &mut 0).expect("file event should build");
        assert_eq!(
            event.process_start_key,
            Some(ProcessStartKey {
                pid: 55,
                start_time: 123_456,
            })
        );
        assert_eq!(event.process_name.as_deref(), Some("touch"));
        match event.payload {
            RawPayload::File(fields) => {
                assert!(fields.source_filename.is_none());
                assert_eq!(fields.target_filename.as_deref(), Some("/tmp/test.txt"));
                assert!(fields.image.is_none());
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_event_preserves_kernel_object_identity() {
        let mut raw = file_event(1, 55, "/tmp/test.txt", "touch");
        raw.device = (8 << 20) | 17;
        raw.inode = 42;

        let event =
            build_file_event(&raw, &DirFdIndex::new(), &mut 0).expect("file event should build");
        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(
                    fields.file_identity,
                    Some(crate::models::FileObjectIdentity {
                        device: libc::makedev(8, 17),
                        inode: 42,
                    })
                );
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_delete_event_emits_delete_action() {
        let raw = file_event(2, 55, "/tmp/deleted.txt", "rm");

        let event = build_file_event(&raw, &DirFdIndex::new(), &mut 0)
            .expect("delete file event should build");
        assert_eq!(event.action, SensorAction::Delete);
        assert_eq!(
            event.normalization,
            SensorNormalization::for_file_action(SensorAction::Delete).unwrap()
        );

        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(fields.target_filename.as_deref(), Some("/tmp/deleted.txt"));
                assert!(fields.image.is_none());
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn parse_event_struct_layout_matches_userspace_decoder() {
        let raw = file_event(2, 7, "/tmp/delete-me", "rm");

        // SAFETY: `raw` is a live, fully initialized repr(C) FileEvent, so viewing
        // its `size_of` bytes is in bounds. The layout carries explicit padding
        // fields, so no byte is uninitialized.
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (&raw as *const FileEvent).cast::<u8>(),
                std::mem::size_of::<FileEvent>(),
            )
        };
        let decoded =
            parse_event::<FileEvent>(bytes).expect("parse_event should decode file event");
        let built = build_file_event(&decoded, &DirFdIndex::new(), &mut 0)
            .expect("decoded file event should build");

        match built.payload {
            RawPayload::File(fields) => {
                let normalized = fields.clone();
                assert_eq!(
                    normalized.target_filename.as_deref(),
                    Some("/tmp/delete-me")
                );
                let event_fields = RawPayload::File(fields).into_event_fields();
                assert!(matches!(event_fields, EventFields::FileEvent(_)));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_rename_event_preserves_old_and_new_paths() {
        let mut raw = file_event(3, 99, "/tmp/new.txt", "mv");
        raw.aux_path = fixed("/tmp/old.txt");

        let event = build_file_event(&raw, &DirFdIndex::new(), &mut 0)
            .expect("rename file event should build");
        assert_eq!(event.action, SensorAction::Rename);
        assert_eq!(
            event.normalization,
            SensorNormalization::for_file_action(SensorAction::Rename).unwrap()
        );

        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(fields.source_filename.as_deref(), Some("/tmp/old.txt"));
                assert_eq!(fields.target_filename.as_deref(), Some("/tmp/new.txt"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    /// `(LinkType, LinkTarget)` of the event for a link to `target`.
    fn link_fields(kind: u32, target: &str, flags: u32) -> (Option<String>, Option<String>) {
        let mut raw = file_event(kind, 99, "/etc/systemd/system/a.wants/x.service", "ln");
        raw.aux_path = fixed(target);
        raw.flags = flags;
        let event = build_file_event(&raw, &DirFdIndex::new(), &mut 0).expect("link event");
        assert_eq!(event.action, SensorAction::Create);
        let RawPayload::File(fields) = event.payload else {
            panic!("expected a file payload");
        };
        assert_eq!(
            fields.target_filename.as_deref(),
            Some("/etc/systemd/system/a.wants/x.service")
        );
        assert_eq!(fields.source_filename, None);
        assert_eq!(fields.path_truncated, None);
        (fields.link_type, fields.link_target)
    }

    #[test]
    fn a_link_is_a_create_that_names_where_it_leads() {
        let some = |kind: &str, target: &str| (Some(kind.to_string()), Some(target.to_string()));
        assert_eq!(
            link_fields(FILE_EVENT_LINK, "/etc/shadow", 0),
            some("hard", "/etc/shadow")
        );
        assert_eq!(
            link_fields(FILE_EVENT_SYMLINK, "/tmp/x.service", 0),
            some("symbolic", "/tmp/x.service")
        );
        // A relative symbolic link is followed from its own directory.
        assert_eq!(
            link_fields(FILE_EVENT_SYMLINK, "../x.service", 0),
            some("symbolic", "/etc/systemd/system/x.service")
        );
        assert_eq!(
            link_fields(FILE_EVENT_SYMLINK, "../../../../../../etc/shadow", 0),
            some("symbolic", "/etc/shadow")
        );
    }

    #[test]
    fn a_link_target_that_is_not_known_is_left_out() {
        let hard = (Some("hard".to_string()), None);
        assert_eq!(link_fields(FILE_EVENT_LINK, "", 0), hard);
        assert_eq!(
            link_fields(
                FILE_EVENT_LINK,
                "/tmp/cut",
                super::super::events::FILE_FLAG_AUX_PATH_TRUNCATED
            ),
            hard
        );
    }

    #[test]
    fn a_hard_link_through_an_open_file_never_names_the_descriptor() {
        let hard = |target: Option<&str>| (Some("hard".to_string()), target.map(str::to_string));
        for alias in ["/proc/self/fd/3", "/proc/self/cwd/x", "/dev/fd/3"] {
            assert_eq!(link_fields(FILE_EVENT_LINK, alias, 0), hard(None));
        }
        // The kernel's own path is taken as it is, on any mount.
        assert_eq!(
            link_fields(
                FILE_EVENT_LINK,
                "/etc/shadow",
                super::super::events::FILE_FLAG_AUX_PATH_RESOLVED
            ),
            hard(Some("/etc/shadow"))
        );
        // Text stored in a symbolic link is kept even when it points there.
        assert_eq!(
            link_fields(FILE_EVENT_SYMLINK, "/proc/self/fd/3", 0)
                .1
                .as_deref(),
            Some("/proc/self/fd/3")
        );
    }

    #[test]
    fn a_renamed_symbolic_link_keeps_its_target() {
        use super::super::events::FILE_FLAG_SYMLINK_SOURCE;

        let observed = |inode: u64, kind: u32, target: &str| {
            let mut raw = file_event(kind, 99, "/home/a/Cu5fbzbl", "ln");
            raw.aux_path = fixed(target);
            (raw.device, raw.inode) = (7, inode);
            raw
        };
        let renamed = |index: &DirFdIndex, inode: u64, flags: u32| {
            let mut raw = observed(inode, FILE_EVENT_RENAME, "/home/a/Cu5fbzbl");
            raw.path = fixed("/home/a/sub/.bash_history");
            raw.flags = flags;
            let event = build_file_event(&raw, index, &mut 0).expect("rename event");
            assert_eq!(event.action, SensorAction::Rename);
            let RawPayload::File(fields) = event.payload else {
                panic!("expected a file payload");
            };
            assert_eq!(fields.source_filename.as_deref(), Some("/home/a/Cu5fbzbl"));
            (fields.link_type, fields.link_target)
        };
        let symbolic =
            |target: Option<&str>| (Some("symbolic".to_string()), target.map(str::to_string));

        let mut index = DirFdIndex::new();
        index
            .links
            .observe(&observed(1, FILE_EVENT_SYMLINK, "/dev/null"));
        index
            .links
            .observe(&observed(2, FILE_EVENT_SYMLINK, "../x"));
        let mut cut = observed(3, FILE_EVENT_SYMLINK, "/cut");
        cut.flags = super::super::events::FILE_FLAG_AUX_PATH_TRUNCATED;
        index.links.observe(&cut);

        let link = FILE_FLAG_SYMLINK_SOURCE;
        assert_eq!(renamed(&index, 1, link), symbolic(Some("/dev/null")));
        // Relative text is followed from where the link is now.
        assert_eq!(renamed(&index, 2, link), symbolic(Some("/home/a/x")));
        // Cut short, or made before the sensor started.
        assert_eq!(renamed(&index, 3, link), symbolic(None));
        assert_eq!(renamed(&index, 4, link), symbolic(None));
        assert_eq!(renamed(&index, 0, link), symbolic(None));
        // The inode now belongs to an ordinary file.
        assert_eq!(renamed(&index, 1, 0), (None, None));

        index.links.observe(&observed(1, FILE_EVENT_DELETE, ""));
        assert_eq!(renamed(&index, 1, link), symbolic(None));
    }

    #[test]
    fn naming_an_unnamed_file_is_an_ordinary_create() {
        assert_eq!(
            link_fields(
                FILE_EVENT_LINK,
                "/proc/self/fd/3",
                super::super::events::FILE_FLAG_UNNAMED_SOURCE
            ),
            (None, None)
        );
    }

    #[test]
    fn a_rule_can_tell_links_apart_by_where_they_lead() {
        let rule = r#"
title: Unit linked from outside the packaged units
id: 0f8b6a3e-2b0c-4a35-9d44-7f3a8d8c1f20
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|startswith: '/etc/systemd/system/'
    LinkType: 'symbolic'
  filter:
    LinkTarget|startswith: '/usr/lib/systemd/system/'
  condition: selection and not filter
level: medium
"#;
        let mut engine = crate::engine::Engine::new_for_platform(Platform::Linux);
        let rules = tempfile::tempdir().unwrap();
        std::fs::write(rules.path().join("link.yml"), rule).unwrap();
        engine.load_rules(rules.path()).unwrap();
        assert!(engine.stats().failed_rules.is_empty());
        let normalizer = crate::normalizer::Normalizer::new(Arc::new(HostState::default()));
        for (target, expected) in [
            ("/tmp/x.service", 1),
            ("/usr/lib/systemd/system/x.service", 0),
        ] {
            let mut raw = file_event(
                FILE_EVENT_SYMLINK,
                u32::MAX - 1,
                "/etc/systemd/system/x.service",
                "ln",
            );
            raw.aux_path = fixed(target);
            let event = build_file_event(&raw, &DirFdIndex::new(), &mut 0).unwrap();
            let event = normalizer.normalize(&event).unwrap();
            assert_eq!(engine.check_event(&event).len(), expected, "{target}");
        }
    }

    #[test]
    fn build_file_event_resolves_cwd_relative_paths() {
        let cwd = std::env::current_dir().expect("cwd should be readable");
        let mut raw = file_event(1, std::process::id(), "payload.sh", "sh");
        raw.dfd = AT_FDCWD;

        let event = build_file_event(&raw, &DirFdIndex::new(), &mut 0)
            .expect("cwd-relative event should build");
        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(
                    fields.target_filename.as_deref(),
                    Some(format!("{}/payload.sh", cwd.display()).as_str())
                );
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_event_resolves_descriptor_relative_paths() {
        use std::os::fd::AsRawFd;

        let dir = std::fs::File::open("/etc").expect("/etc should be openable");
        let mut raw = file_event(2, std::process::id(), "passwd", "rm");
        raw.dfd = dir.as_raw_fd();

        let event = build_file_event(&raw, &DirFdIndex::new(), &mut 0)
            .expect("dirfd-relative event should build");
        match event.payload {
            RawPayload::File(fields) => {
                // Without the descriptor this is the bare string "passwd",
                // which names a different file under every directory on the
                // disk.
                assert_eq!(fields.target_filename.as_deref(), Some("/etc/passwd"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn a_directory_open_names_the_descriptor_for_later_events() {
        // What the sensor actually receives: the open of the directory, then a
        // delete against the descriptor it produced. /proc cannot answer for
        // either here - pid 4242 does not exist - so only the index can.
        let mut dir_fds = DirFdIndex::new();

        let mut dir_open = file_event(FILE_EVENT_DIR_OPEN, 4242, "/tmp/watched", "find");
        dir_open.dfd = 9;
        dir_open.aux_dfd = AT_FDCWD;
        dir_open.dfd_token = 101;
        index_dir_open(&dir_open, &mut dir_fds);

        let mut delete = file_event(FILE_EVENT_DELETE, 4242, "victim.txt", "find");
        delete.dfd = 9;
        delete.dfd_token = 101;

        let event =
            build_file_event(&delete, &dir_fds, &mut 0).expect("indexed dfd should resolve");
        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(
                    fields.target_filename.as_deref(),
                    Some("/tmp/watched/victim.txt")
                );
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn a_recycled_descriptor_resolves_to_the_directory_it_now_names() {
        // The bug the index exists for: fd 9 is reopened onto another directory,
        // and every later event must follow the new one, not the old.
        let mut dir_fds = DirFdIndex::new();

        let mut first = file_event(FILE_EVENT_DIR_OPEN, 4242, "/tmp/first", "rm");
        first.dfd = 9;
        first.dfd_token = 101;
        index_dir_open(&first, &mut dir_fds);

        let mut second = file_event(FILE_EVENT_DIR_OPEN, 4242, "/tmp/second", "rm");
        second.dfd = 9;
        second.dfd_token = 102;
        index_dir_open(&second, &mut dir_fds);

        let mut delete = file_event(FILE_EVENT_DELETE, 4242, "victim.txt", "rm");
        delete.dfd = 9;
        delete.dfd_token = 102;

        let event =
            build_file_event(&delete, &dir_fds, &mut 0).expect("indexed dfd should resolve");
        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(
                    fields.target_filename.as_deref(),
                    Some("/tmp/second/victim.txt")
                );
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn an_old_index_token_is_never_used_after_untracked_fd_reuse() {
        let mut dir_fds = DirFdIndex::new();

        let mut old_dir = file_event(FILE_EVENT_DIR_OPEN, 4242, "/tmp/old", "rm");
        old_dir.dfd = 9;
        old_dir.dfd_token = 101;
        index_dir_open(&old_dir, &mut dir_fds);

        // Kernel close tracking removed token 101 before a bare O_RDONLY open
        // reused fd 9. The later event therefore carries token zero. PID 4242
        // does not exist, so `/proc` cannot hide an accidental cache hit.
        let mut delete = file_event(FILE_EVENT_DELETE, 4242, "victim.txt", "rm");
        delete.dfd = 9;
        delete.dfd_token = 0;

        let mut unresolved = 0;
        assert!(build_file_event(&delete, &dir_fds, &mut unresolved).is_none());
        assert_eq!(unresolved, 1);
    }

    #[test]
    fn a_truncated_directory_path_is_not_promoted_into_the_index() {
        let mut dir_fds = DirFdIndex::new();

        let mut dir_open = file_event(FILE_EVENT_DIR_OPEN, 4242, "/tmp/cut", "find");
        dir_open.dfd = 9;
        dir_open.dfd_token = 101;
        dir_open.flags = FILE_FLAG_PATH_TRUNCATED;
        index_dir_open(&dir_open, &mut dir_fds);

        let mut delete = file_event(FILE_EVENT_DELETE, 4242, "victim.txt", "find");
        delete.dfd = 9;
        delete.dfd_token = 101;

        assert!(build_file_event(&delete, &dir_fds, &mut 0).is_none());
    }

    #[test]
    fn a_directory_opened_under_another_descriptor_is_indexed_absolutely() {
        // `openat(dirfd, "sub", O_DIRECTORY)` is ordinary, so the directory's
        // own name is resolved before it becomes a base for anything else.
        let mut dir_fds = DirFdIndex::new();

        let mut parent = file_event(FILE_EVENT_DIR_OPEN, 4242, "/srv/data", "tar");
        parent.dfd = 4;
        parent.dfd_token = 101;
        index_dir_open(&parent, &mut dir_fds);

        let mut child = file_event(FILE_EVENT_DIR_OPEN, 4242, "nested", "tar");
        child.dfd = 5;
        child.aux_dfd = 4;
        child.dfd_token = 102;
        child.aux_dfd_token = 101;
        index_dir_open(&child, &mut dir_fds);

        let mut create = file_event(FILE_EVENT_CREATE, 4242, "payload.sh", "tar");
        create.dfd = 5;
        create.dfd_token = 102;

        let event = build_file_event(&create, &dir_fds, &mut 0).expect("nested dfd should resolve");
        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(
                    fields.target_filename.as_deref(),
                    Some("/srv/data/nested/payload.sh")
                );
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_event_drops_and_counts_unresolvable_relative_paths() {
        // PID 0 is never a real process, so /proc/0/cwd cannot be read.
        let raw = file_event(1, 0, "payload.sh", "sh");

        let mut unresolved = 0;
        assert!(build_file_event(&raw, &DirFdIndex::new(), &mut unresolved).is_none());
        assert_eq!(unresolved, 1);
    }

    #[test]
    fn build_file_event_keeps_absolute_paths_without_touching_proc() {
        // A dead PID must not matter when the name is already absolute.
        let raw = file_event(1, 0, "/tmp/absolute.txt", "sh");

        let mut unresolved = 0;
        let event = build_file_event(&raw, &DirFdIndex::new(), &mut unresolved)
            .expect("absolute event should build");
        assert_eq!(unresolved, 0);
        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(fields.target_filename.as_deref(), Some("/tmp/absolute.txt"));
                assert!(fields.path_truncated.is_none());
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_event_marks_truncated_paths() {
        let long_path = format!("/tmp/{}", "a".repeat(FILE_PATH_LEN));
        let mut raw = file_event(1, 55, &long_path, "dd");
        raw.flags = FILE_FLAG_PATH_TRUNCATED;

        let event = build_file_event(&raw, &DirFdIndex::new(), &mut 0)
            .expect("truncated event should build");
        match event.payload {
            RawPayload::File(fields) => {
                let target = fields.target_filename.expect("target should be present");
                assert_eq!(target.len(), FILE_PATH_LEN - 1);
                assert_eq!(fields.path_truncated.as_deref(), Some("target"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_rename_event_resolves_each_side_against_its_own_descriptor() {
        use std::os::fd::AsRawFd;

        let etc = std::fs::File::open("/etc").expect("/etc should be openable");
        let tmp = std::fs::File::open("/tmp").expect("/tmp should be openable");

        let mut raw = file_event(3, std::process::id(), "shadow.bak", "mv");
        raw.dfd = tmp.as_raw_fd();
        raw.aux_path = fixed("shadow");
        raw.aux_dfd = etc.as_raw_fd();
        raw.flags = FILE_FLAG_AUX_PATH_TRUNCATED;

        let event =
            build_file_event(&raw, &DirFdIndex::new(), &mut 0).expect("rename event should build");
        match event.payload {
            RawPayload::File(fields) => {
                assert_eq!(fields.source_filename.as_deref(), Some("/etc/shadow"));
                assert_eq!(fields.target_filename.as_deref(), Some("/tmp/shadow.bak"));
                assert_eq!(fields.path_truncated.as_deref(), Some("source"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_file_rename_event_keeps_the_target_when_the_source_is_unresolvable() {
        let mut raw = file_event(3, 0, "/tmp/new.txt", "mv");
        raw.aux_path = fixed("old.txt");

        let mut unresolved = 0;
        let event = build_file_event(&raw, &DirFdIndex::new(), &mut unresolved)
            .expect("rename event should build");
        assert_eq!(unresolved, 0);
        match event.payload {
            RawPayload::File(fields) => {
                // Omitted rather than emitted as the bare name "old.txt".
                assert!(fields.source_filename.is_none());
                assert_eq!(fields.target_filename.as_deref(), Some("/tmp/new.txt"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_dns_event_maps_linux_dns_payload() {
        let raw = raw_dns_query("example.test", 1);

        let event = build_dns_event(&raw).expect("dns event should build");
        assert_eq!(event.action, SensorAction::Query);
        assert_eq!(event.normalization.event_id, EVENT_ID_DNS_QUERY);
        assert_eq!(
            event.process_start_key,
            Some(ProcessStartKey {
                pid: 4242,
                start_time: 123_456,
            })
        );

        match event.payload {
            RawPayload::Dns(fields) => {
                assert_eq!(fields.query_name.as_deref(), Some("example.test"));
                assert_eq!(fields.query_results, None);
                assert_eq!(fields.query_status, None);
                assert_eq!(fields.record_type.as_deref(), Some("A"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    fn dns_fields(event: RawEvent) -> DnsQueryFields {
        match event.payload {
            RawPayload::Dns(fields) => fields,
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_dns_event_skips_the_tcp_length_prefix() {
        let (message, len) = dns_query_payload("tcp.example.test", 28);
        let mut raw = raw_dns_event(DNS_EVENT_QUERY, (message, len));
        raw.payload = [0u8; DNS_PAYLOAD_CAPACITY];
        raw.payload[..2].copy_from_slice(&len.to_be_bytes());
        raw.payload[2..2 + usize::from(len)].copy_from_slice(&message[..usize::from(len)]);
        raw.payload_len = len + 2;
        raw.flags = DNS_FLAG_TCP;

        let fields = dns_fields(build_dns_event(&raw).expect("tcp query should build"));
        assert_eq!(fields.query_name.as_deref(), Some("tcp.example.test"));
        assert_eq!(fields.record_type.as_deref(), Some("AAAA"));
        assert_eq!(fields.query_truncated, None);
    }

    #[test]
    fn build_dns_event_reads_the_longest_legal_name_untruncated() {
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(name.len(), 253);

        let fields = dns_fields(build_dns_event(&raw_dns_query(&name, 1)).expect("builds"));
        assert_eq!(fields.query_name.as_deref(), Some(name.as_str()));
        assert_eq!(fields.query_truncated, None);
    }

    #[test]
    fn build_dns_event_keeps_a_name_cut_by_the_capture_limit() {
        // Eight 63-byte labels need 520 bytes, more than the capture holds.
        let label = "a".repeat(63);
        let mut message = vec![0u8; crate::sensor::dns::HEADER_LEN];
        message[5] = 1;
        for _ in 0..8 {
            message.push(63);
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut raw = raw_dns_query("placeholder.test", 1);
        raw.payload
            .copy_from_slice(&message[..DNS_PAYLOAD_CAPACITY]);
        raw.payload_len = DNS_PAYLOAD_CAPACITY as u16;
        raw.flags = DNS_FLAG_TRUNCATED;

        let fields = dns_fields(build_dns_event(&raw).expect("a cut name should still report"));
        let name = fields.query_name.expect("name");
        assert!(
            name.starts_with(&label) && name.len() > 400,
            "{}",
            name.len()
        );
        assert_eq!(fields.query_truncated.as_deref(), Some("true"));
        assert_eq!(fields.record_type, None);
    }

    #[test]
    fn build_dns_event_drops_a_cut_message_that_is_not_dns() {
        let mut raw = raw_dns_query("example.test", 1);
        raw.payload_len = (crate::sensor::dns::HEADER_LEN + 4) as u16;
        raw.payload[crate::sensor::dns::HEADER_LEN] = 0xc0;
        raw.flags = DNS_FLAG_TRUNCATED;
        assert!(build_dns_event(&raw).is_none());
    }

    #[test]
    fn build_dns_event_decodes_response_answers_and_status() {
        let raw = raw_dns_event(
            DNS_EVENT_RESPONSE,
            dns_response_payload("example.test", &[[198, 51, 100, 10], [198, 51, 100, 11]]),
        );

        match build_dns_event(&raw)
            .expect("response should build")
            .payload
        {
            RawPayload::Dns(fields) => {
                assert_eq!(fields.query_name.as_deref(), Some("example.test"));
                assert_eq!(fields.record_type.as_deref(), Some("A"));
                assert_eq!(
                    fields.query_results.as_deref(),
                    Some("198.51.100.10;198.51.100.11;")
                );
                assert_eq!(fields.query_status.as_deref(), Some("0"));
            }
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    #[test]
    fn build_dns_event_rejects_a_direction_that_does_not_match_the_message() {
        let query = dns_query_payload("example.test", 1);
        let response = dns_response_payload("example.test", &[[192, 0, 2, 1]]);
        assert!(build_dns_event(&raw_dns_event(DNS_EVENT_RESPONSE, query)).is_none());
        assert!(build_dns_event(&raw_dns_event(DNS_EVENT_QUERY, response)).is_none());
        assert!(build_dns_event(&raw_dns_event(7, query)).is_none());
    }

    #[test]
    fn build_dns_event_drops_a_truncated_question() {
        let mut raw = raw_dns_query("example.test", 1);
        raw.payload_len = (crate::sensor::dns::HEADER_LEN + 4) as u16;
        assert!(build_dns_event(&raw).is_none());
    }

    #[test]
    fn build_dns_event_names_unlisted_record_types_other() {
        let raw = raw_dns_query("example.test", 65);
        match build_dns_event(&raw).expect("query should build").payload {
            RawPayload::Dns(fields) => assert_eq!(fields.record_type.as_deref(), Some("OTHER")),
            other => panic!("unexpected payload: {:?}", other),
        }
    }

    /// The acceptance path for issue #439: an answer observed on Linux names
    /// the connection that follows it, and a domain IOC fires on that
    /// connection rather than only on the lookup.
    #[test]
    fn dns_response_names_the_following_connection_for_domain_iocs() {
        let tempdir = tempfile::tempdir().expect("create ioc tempdir");
        let root = tempdir.path().join("ioc");
        std::fs::create_dir_all(&root).expect("create ioc dir");
        let hashes_path = root.join("hashes.txt");
        let ips_path = root.join("ips.txt");
        let domains_path = root.join("domains.txt");
        let paths_regex_path = root.join("paths_regex.txt");
        std::fs::write(&hashes_path, "").expect("write hashes");
        std::fs::write(&ips_path, "").expect("write ips");
        std::fs::write(&domains_path, "c2.example.test; beacon").expect("write domains");
        std::fs::write(&paths_regex_path, "").expect("write path regexes");
        let engine = IocEngine::load(&IocConfig {
            enabled: true,
            hashes_path,
            ips_path,
            domains_path,
            paths_regex_path,
            default_severity: "high".to_string(),
            max_file_size_mb: 16,
            hash_allowlist_paths: Vec::new(),
        });

        let host = Arc::new(HostState::default());
        let normalizer = Normalizer::new(Arc::clone(&host));
        let response = raw_dns_event(
            DNS_EVENT_RESPONSE,
            dns_response_payload("C2.example.test", &[[203, 0, 113, 9]]),
        );
        normalizer
            .normalize(&build_dns_event(&response).unwrap())
            .expect("response should normalize");
        assert_eq!(host.dns.count(), 1);

        let mut daddr = [0u8; 16];
        daddr[..4].copy_from_slice(&[203, 0, 113, 9]);
        let connection = NetworkEvent {
            event_time_ns: 0,
            source_seq: 0,
            pid: 4242,
            uid: 1000,
            socket_protocol: 0,
            ret: 0,
            dport: 443,
            sport: 40000,
            af: 2,
            protocol: 6,
            tuple_flags: super::super::socket_tuple_abi::TUPLE_MEASURED,
            daddr,
            saddr: [0u8; 16],
            process_start_time: 123_456,
        };
        let event = normalizer
            .normalize(&build_network_event(&connection).unwrap())
            .expect("connection should normalize");
        assert_eq!(
            event.get_field("DestinationHostname"),
            Some("C2.example.test")
        );

        let event = CanonicalEvent::from_normalized(event);
        let matches = engine.check_event(&event);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].kind, IocKind::Domain);
        assert_eq!(matches[0].observed, "c2.example.test");
    }

    #[test]
    fn raw_dns_payload_query_name_matches_real_sigma_dns_rule() {
        let tempdir = tempfile::tempdir().expect("create sigma tempdir");
        let rules_dir = tempdir.path().join("sigma");
        std::fs::create_dir_all(&rules_dir).expect("create sigma rules dir");
        std::fs::write(
            rules_dir.join("dns.yml"),
            r#"title: Raw Linux DNS QueryName
logsource:
  product: linux
  category: dns_query
detection:
  selection:
    QueryName|endswith: ".example.test"
    RecordType: "A"
  condition: selection
level: high
"#,
        )
        .expect("write sigma rule");

        let mut engine = Engine::new_for_platform(Platform::Linux);
        engine.load_rules(&rules_dir).expect("load sigma rule");
        assert_eq!(engine.stats().failed_rules, Vec::<(String, String)>::new());

        let event = normalized_raw_dns_query("sub.example.test");
        assert_eq!(event.get_field("QueryName"), Some("sub.example.test"));
        assert_eq!(event.get_field("query"), Some("sub.example.test"));
        assert_eq!(event.get_field("RecordType"), Some("A"));

        let alert = engine
            .check_event(&event)
            .into_iter()
            .next()
            .expect("dns Sigma rule should match raw eBPF QueryName");
        assert_eq!(alert.rule_name, "Raw Linux DNS QueryName");
    }

    #[test]
    fn descriptor_relative_file_event_matches_a_path_sigma_rule() {
        use std::os::fd::AsRawFd;

        let tempdir = tempfile::tempdir().expect("create sigma tempdir");
        let rules_dir = tempdir.path().join("sigma");
        std::fs::create_dir_all(&rules_dir).expect("create sigma rules dir");
        std::fs::write(
            rules_dir.join("file.yml"),
            r#"title: Raw Linux Sensitive File Write
logsource:
  product: linux
  category: file_event
detection:
  selection:
    TargetFilename|endswith: "/etc/passwd"
  condition: selection
level: high
"#,
        )
        .expect("write sigma rule");

        let mut engine = Engine::new_for_platform(Platform::Linux);
        engine.load_rules(&rules_dir).expect("load sigma rule");
        assert_eq!(engine.stats().failed_rules, Vec::<(String, String)>::new());

        // The kernel hands the sensor the bare name "passwd" plus a descriptor.
        // Before resolution that string matched no path rule at all.
        let dir = std::fs::File::open("/etc").expect("/etc should be openable");
        let mut raw = file_event(FILE_EVENT_CREATE, std::process::id(), "passwd", "sh");
        raw.dfd = dir.as_raw_fd();

        let sensor_event =
            build_file_event(&raw, &DirFdIndex::new(), &mut 0).expect("file event should build");
        let event = test_normalizer()
            .normalize(&sensor_event)
            .expect("file event should normalize");
        assert_eq!(event.get_field("TargetFilename"), Some("/etc/passwd"));

        let alert = engine
            .check_event(&event)
            .into_iter()
            .next()
            .expect("file Sigma rule should match the resolved path");
        assert_eq!(alert.rule_name, "Raw Linux Sensitive File Write");
    }

    #[test]
    fn descriptor_relative_file_event_matches_a_path_regex_ioc() {
        use std::os::fd::AsRawFd;

        let tempdir = tempfile::tempdir().expect("create ioc tempdir");
        let root = tempdir.path().join("ioc");
        std::fs::create_dir_all(&root).expect("create ioc dir");
        let hashes_path = root.join("hashes.txt");
        let ips_path = root.join("ips.txt");
        let domains_path = root.join("domains.txt");
        let paths_regex_path = root.join("paths_regex.txt");
        std::fs::write(&hashes_path, "").expect("write hashes");
        std::fs::write(&ips_path, "").expect("write ips");
        std::fs::write(&domains_path, "").expect("write domains");
        std::fs::write(&paths_regex_path, "^/etc/passwd$; sensitive file")
            .expect("write path regexes");

        let engine = IocEngine::load(&IocConfig {
            enabled: true,
            hashes_path,
            ips_path,
            domains_path,
            paths_regex_path,
            default_severity: "high".to_string(),
            max_file_size_mb: 16,
            hash_allowlist_paths: Vec::new(),
        });

        let dir = std::fs::File::open("/etc").expect("/etc should be openable");
        let mut raw = file_event(FILE_EVENT_CREATE, std::process::id(), "passwd", "sh");
        raw.dfd = dir.as_raw_fd();

        let sensor_event =
            build_file_event(&raw, &DirFdIndex::new(), &mut 0).expect("file event should build");
        let event = CanonicalEvent::from_normalized(
            test_normalizer()
                .normalize(&sensor_event)
                .expect("file event should normalize"),
        );

        let matches = engine.check_event(&event);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].observed, "/etc/passwd");
    }

    #[test]
    fn raw_dns_payload_query_name_matches_domain_ioc() {
        let tempdir = tempfile::tempdir().expect("create ioc tempdir");
        let root = tempdir.path().join("ioc");
        std::fs::create_dir_all(&root).expect("create ioc dir");
        let hashes_path = root.join("hashes.txt");
        let ips_path = root.join("ips.txt");
        let domains_path = root.join("domains.txt");
        let paths_regex_path = root.join("paths_regex.txt");
        std::fs::write(&hashes_path, "").expect("write hashes");
        std::fs::write(&ips_path, "").expect("write ips");
        std::fs::write(&domains_path, ".example.test; raw dns suffix").expect("write domains");
        std::fs::write(&paths_regex_path, "").expect("write path regexes");

        let engine = IocEngine::load(&IocConfig {
            enabled: true,
            hashes_path,
            ips_path,
            domains_path,
            paths_regex_path,
            default_severity: "high".to_string(),
            max_file_size_mb: 16,
            hash_allowlist_paths: Vec::new(),
        });
        let event = CanonicalEvent::from_normalized(normalized_raw_dns_query("sub.example.test"));

        let matches = engine.check_event(&event);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].kind, IocKind::Domain);
        assert_eq!(matches[0].observed, "sub.example.test");

        let alert = engine.build_alert_for_match(&matches[0], &event);
        assert_eq!(alert.rule_name, "ioc:domain:.example.test");
    }

    #[test]
    fn build_dns_event_drops_a_payload_that_is_not_dns() {
        let raw = raw_dns_event(DNS_EVENT_QUERY, ([0u8; DNS_PAYLOAD_CAPACITY], 64));
        assert!(build_dns_event(&raw).is_none());
    }
}
