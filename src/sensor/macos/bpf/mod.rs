//! macOS network and DNS sensor backed by `/dev/bpf` packet capture.
//!
//! Endpoint Security does not surface network connections or DNS, so the macOS
//! sensor pairs ESF with a BPF capture device. [`BpfSensor`] opens a `/dev/bpf`
//! device for each active interface and reads link-layer frames on dedicated
//! capture threads. Captured frames are parsed into [`RawEvent`] values
//! (network connections and DNS queries) for the shared pipeline.
//!
//! Requirements: root (or access to the bpf device nodes). PID attribution for
//! captured flows is best-effort via libproc; see the socket helper.

mod device;
mod dispatch;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::CStr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use tokio::sync::mpsc::Sender;
use tracing::{error, info, warn};

use crate::sensor::udp_flows::{MacosUdpFlowKey, UdpFlowLimiter};
use crate::sensor::{RawEvent, Sensor};

use self::device::BpfDevice;
use self::dispatch::{run_attribution_worker, run_capture, AttributionJob};

/// Optional comma-separated capture interface override. Defaults to every
/// interface marked UP and RUNNING at startup.
const INTERFACE_ENV: &str = "RUSTINEL_BPF_INTERFACE";

/// Read timeout so the kernel batches packets inside the 256 KiB BPF buffer
/// while still flushing promptly and observing shutdown.
pub(super) const READ_TIMEOUT: Duration = Duration::from_millis(50);

/// How often the supervisor re-enumerates active interfaces and reconciles
/// capture workers. A new interface starts capturing within this interval.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(5);
/// Supervisor wake-up granularity, so shutdown is observed promptly.
const SUPERVISOR_TICK: Duration = Duration::from_millis(200);
/// First delay before restarting a failed worker; doubles per failure.
const RESTART_BACKOFF_INITIAL: Duration = Duration::from_secs(1);
/// Upper bound on the restart delay.
const RESTART_BACKOFF_MAX: Duration = Duration::from_secs(60);
/// Consecutive failures after which an interface is reported as persistently
/// failing (in the log and in the interface `error` telemetry).
const PERSISTENT_FAILURE_THRESHOLD: u32 = 5;
/// A worker that ran this long is considered healthy and resets its backoff.
const STABLE_UPTIME: Duration = Duration::from_secs(60);

/// Bound on connection-attribution jobs queued for the worker thread. When the
/// worker falls behind (a burst of new connections), the capture thread emits
/// the event unattributed rather than blocking the read loop.
const ATTRIBUTION_QUEUE_CAP: usize = 1024;

pub(super) type FlowTuple = ((IpAddr, u16), (IpAddr, u16));
pub(super) type FlowPidCache = Arc<Mutex<std::collections::HashMap<FlowTuple, u32>>>;
pub(super) type LocalIpSet = Arc<RwLock<HashSet<IpAddr>>>;
pub(super) type SharedUdpFlowLimiter = Arc<Mutex<UdpFlowLimiter<MacosUdpFlowKey>>>;

/// Destination for full TCP frames when `network_inspection.enabled` is true.
#[derive(Clone)]
pub struct PacketTap {
    pub frames: Sender<crate::sensor::stream::NetworkInput>,
}

/// macOS `/dev/bpf` network/DNS sensor. Implements [`Sensor`].
pub struct BpfSensor {
    shutdown: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    collectors: crate::telemetry::MacosCollectors,
    udp_flows: Arc<crate::telemetry::MacosUdpFlowCounters>,
    network_inspection: Arc<crate::telemetry::NetworkInspectionHealth>,
    packet_tap: Mutex<Option<PacketTap>>,
}

impl BpfSensor {
    /// Report collector health to `host`, so the runtime's telemetry sees it.
    pub fn with_host_state(host: &crate::state::HostState) -> Self {
        Self {
            collectors: Arc::clone(&host.macos_collectors),
            udp_flows: Arc::clone(&host.macos_udp_flows),
            network_inspection: Arc::clone(&host.network_inspection),
            ..Self::new()
        }
    }

    pub fn new() -> Self {
        Self {
            shutdown: Arc::new(AtomicBool::new(false)),
            threads: Mutex::new(Vec::new()),
            collectors: Default::default(),
            udp_flows: Arc::default(),
            network_inspection: Default::default(),
            packet_tap: Mutex::new(None),
        }
    }

    /// Forward full TCP frames to `tap` for live TLS and SSH handshake inspection.
    pub fn tap_packets(&mut self, tap: PacketTap) {
        *self.packet_tap.get_mut().unwrap_or_else(|e| e.into_inner()) = Some(tap);
    }
}

impl Default for BpfSensor {
    fn default() -> Self {
        Self::new()
    }
}

impl Sensor for BpfSensor {
    /// Each interface has its own device and capture thread. A failed open
    /// does not prevent the remaining interfaces from starting. After the
    /// initial start a supervisor thread reconciles the active interface set
    /// every [`RECONCILE_INTERVAL`]: it starts capture on new interfaces,
    /// restarts failed workers with bounded backoff, and stops workers whose
    /// interface went away.
    fn start(&self, tx: Sender<RawEvent>) -> Result<()> {
        let (interfaces, initial_local_ips) = capture_inventory()?;
        let mut threads = self.threads.lock().expect("bpf thread mutex poisoned");
        let packet_tap = self
            .packet_tap
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        let flow_pids: FlowPidCache = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let local_ips: LocalIpSet = Arc::new(RwLock::new(initial_local_ips));
        let udp_limiter: SharedUdpFlowLimiter = Arc::new(Mutex::new(UdpFlowLimiter::new_nanos()));
        let (attribution_tx, attribution_rx) = std::sync::mpsc::sync_channel(ATTRIBUTION_QUEUE_CAP);
        let worker_tx = tx.clone();
        let worker_pids = Arc::clone(&flow_pids);
        let attribution_worker = std::thread::Builder::new()
            .name("rustinel-bpf-attr".to_string())
            .spawn(move || run_attribution_worker(attribution_rx, worker_tx, worker_pids))
            .map_err(|e| warn!("failed to spawn bpf attribution worker: {e}"))
            .ok();

        let mut supervisor = Supervisor::new(
            tx,
            attribution_tx,
            Arc::clone(&self.collectors),
            Arc::clone(&self.udp_flows),
            Arc::clone(&self.network_inspection),
            packet_tap,
            flow_pids,
            local_ips,
            udp_limiter,
        );
        supervisor.reconcile(&interfaces, Instant::now());
        let started = supervisor.has_workers();
        let mut result = if started {
            Ok(())
        } else {
            Err(anyhow!("no capture interfaces available"))
        };
        if started {
            let shutdown = Arc::clone(&self.shutdown);
            match std::thread::Builder::new()
                .name("rustinel-bpf-supervisor".to_string())
                .spawn(move || supervisor.run(shutdown))
            {
                Ok(handle) => threads.push(handle),
                Err(e) => result = Err(anyhow!("failed to spawn bpf supervisor thread: {e}")),
            }
        } else {
            drop(supervisor);
        }
        if let Some(worker) = attribution_worker {
            // Join the supervisor (and so every capture thread) first, then the
            // shared worker once every sender has closed.
            threads.push(worker);
        }
        result
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for handle in self
            .threads
            .lock()
            .expect("bpf thread mutex poisoned")
            .drain(..)
        {
            let _ = handle.join();
        }
    }
}

/// A running per-interface capture thread.
struct Worker {
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
    started: Instant,
}

/// Restart bookkeeping for an interface that has failed.
struct Retry {
    failures: u32,
    next_attempt: Instant,
}

/// Owns every capture worker and reconciles them against the interface set.
struct Supervisor {
    tx: Sender<RawEvent>,
    attribution_tx: SyncSender<AttributionJob>,
    workers: BTreeMap<String, Worker>,
    retries: BTreeMap<String, Retry>,
    collectors: crate::telemetry::MacosCollectors,
    udp_flows: Arc<crate::telemetry::MacosUdpFlowCounters>,
    network_inspection: Arc<crate::telemetry::NetworkInspectionHealth>,
    packet_tap: Option<PacketTap>,
    flow_pids: FlowPidCache,
    local_ips: LocalIpSet,
    udp_limiter: SharedUdpFlowLimiter,
}

impl Supervisor {
    #[allow(clippy::too_many_arguments)]
    fn new(
        tx: Sender<RawEvent>,
        attribution_tx: SyncSender<AttributionJob>,
        collectors: crate::telemetry::MacosCollectors,
        udp_flows: Arc<crate::telemetry::MacosUdpFlowCounters>,
        network_inspection: Arc<crate::telemetry::NetworkInspectionHealth>,
        packet_tap: Option<PacketTap>,
        flow_pids: FlowPidCache,
        local_ips: LocalIpSet,
        udp_limiter: SharedUdpFlowLimiter,
    ) -> Self {
        Self {
            collectors,
            udp_flows,
            network_inspection,
            packet_tap,
            flow_pids,
            local_ips,
            udp_limiter,
            tx,
            attribution_tx,
            workers: BTreeMap::new(),
            retries: BTreeMap::new(),
        }
    }

    fn has_workers(&self) -> bool {
        !self.workers.is_empty()
    }

    fn run(mut self, shutdown: Arc<AtomicBool>) {
        let mut last = Instant::now();
        while !shutdown.load(Ordering::Relaxed) {
            std::thread::sleep(SUPERVISOR_TICK);
            if last.elapsed() < RECONCILE_INTERVAL {
                continue;
            }
            last = Instant::now();
            match capture_inventory() {
                Ok((desired, ips)) => {
                    *self.local_ips.write().unwrap_or_else(|e| e.into_inner()) = ips;
                    self.reconcile(&desired, Instant::now());
                }
                // Keep the current workers: a transient getifaddrs failure
                // must not tear down healthy capture.
                Err(error) => warn!(%error, "bpf interface enumeration failed"),
            }
        }
        self.stop_all();
    }

    /// One reconcile pass: reap dead workers, stop workers for interfaces that
    /// are gone, and start (or retry) capture on the rest.
    fn reconcile(&mut self, desired: &BTreeSet<String>, now: Instant) {
        self.reap(now);
        let running: BTreeSet<String> = self.workers.keys().cloned().collect();
        let (start, stop) = plan_reconcile(desired, &running);
        for interface in stop {
            if let Some(worker) = self.workers.remove(&interface) {
                worker.stop.store(true, Ordering::SeqCst);
                let _ = worker.handle.join();
            }
            info!(interface = %interface, "bpf interface removed, capture stopped");
        }
        // Forget interfaces that are gone, including ones that never started.
        let gone: Vec<String> = self
            .retries
            .keys()
            .filter(|name| !desired.contains(*name))
            .cloned()
            .collect();
        for interface in gone {
            self.retries.remove(&interface);
        }
        remove_interface_status(&self.collectors, |name| !desired.contains(name));
        for interface in start {
            if self
                .retries
                .get(&interface)
                .is_some_and(|retry| retry.next_attempt > now)
            {
                continue;
            }
            self.start_worker(&interface, now);
        }
    }

    /// Collect workers whose thread exited on its own and schedule a restart.
    fn reap(&mut self, now: Instant) {
        let finished: Vec<String> = self
            .workers
            .iter()
            .filter(|(_, worker)| worker.handle.is_finished())
            .map(|(name, _)| name.clone())
            .collect();
        for interface in finished {
            let Some(worker) = self.workers.remove(&interface) else {
                continue;
            };
            let uptime = now.saturating_duration_since(worker.started);
            let _ = worker.handle.join();
            warn!(interface = %interface, ?uptime, "bpf capture worker exited, scheduling restart");
            let previous = self.retries.get(&interface).map_or(0, |r| r.failures);
            self.record_failure(&interface, now, uptime, previous, None);
        }
    }

    fn start_worker(&mut self, interface: &str, now: Instant) {
        match self.spawn_worker(interface) {
            Ok(worker) => {
                if self.retries.contains_key(interface) {
                    info!(interface = %interface, "bpf capture restarted");
                    note_restart(&self.collectors, interface);
                }
                self.workers.insert(interface.to_string(), worker);
            }
            Err(error) => {
                warn!(interface = %interface, %error, "bpf interface unavailable");
                let previous = self.retries.get(interface).map_or(0, |r| r.failures);
                self.record_failure(interface, now, Duration::ZERO, previous, Some(error));
            }
        }
    }

    fn spawn_worker(&self, interface: &str) -> Result<Worker> {
        let device = BpfDevice::open(interface, self.packet_tap.is_some())?;
        set_interface_status(
            &self.collectors,
            interface,
            true,
            Some(device.link_type),
            None,
        );
        info!(interface = %interface, link_type = device.link_type,
            buffer_len = device.buffer_len, network_inspection = self.packet_tap.is_some(),
            "bpf capture device ready");
        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let tx = self.tx.clone();
        let attribution_tx = self.attribution_tx.clone();
        let collectors = Arc::clone(&self.collectors);
        let udp_flows = Arc::clone(&self.udp_flows);
        let network_inspection = Arc::clone(&self.network_inspection);
        let packet_tap = self.packet_tap.clone();
        let flow_pids = Arc::clone(&self.flow_pids);
        let local_ips = Arc::clone(&self.local_ips);
        let udp_limiter = Arc::clone(&self.udp_limiter);
        let handle = std::thread::Builder::new()
            .name(format!("rustinel-bpf-{interface}"))
            .spawn(move || {
                run_capture(
                    device,
                    tx,
                    worker_stop,
                    attribution_tx,
                    collectors,
                    udp_flows,
                    network_inspection,
                    packet_tap,
                    flow_pids,
                    local_ips,
                    udp_limiter,
                )
            })
            .map_err(|e| anyhow!("failed to spawn bpf capture thread: {e}"))?;
        Ok(Worker {
            stop,
            handle,
            started: Instant::now(),
        })
    }

    /// Schedule the next attempt and surface persistent failure in telemetry.
    fn record_failure(
        &mut self,
        interface: &str,
        now: Instant,
        uptime: Duration,
        previous: u32,
        error: Option<anyhow::Error>,
    ) {
        let failures = next_failure_count(previous, uptime);
        let delay = restart_delay(failures);
        self.retries.insert(
            interface.to_string(),
            Retry {
                failures,
                next_attempt: now + delay,
            },
        );
        let persistent = failures >= PERSISTENT_FAILURE_THRESHOLD;
        if failures == PERSISTENT_FAILURE_THRESHOLD {
            error!(interface = %interface, failures,
                "bpf capture is failing persistently, still retrying with backoff");
        }
        let cause = error
            .map(|e| e.to_string())
            .or_else(|| recorded_interface_error(&self.collectors, interface))
            .unwrap_or_else(|| "capture worker exited".to_string());
        let message = format!(
            "{}{cause} (failure {failures}, retry in {}s)",
            if persistent {
                "persistent failure: "
            } else {
                ""
            },
            delay.as_secs()
        );
        set_interface_status(&self.collectors, interface, false, None, Some(message));
    }

    fn stop_all(&mut self) {
        for worker in self.workers.values() {
            worker.stop.store(true, Ordering::SeqCst);
        }
        for (_, worker) in std::mem::take(&mut self.workers) {
            let _ = worker.handle.join();
        }
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        // Workers that outlive the supervisor must still observe shutdown.
        for worker in self.workers.values() {
            worker.stop.store(true, Ordering::SeqCst);
        }
    }
}

/// Which interfaces need a worker started, and which workers must be stopped.
fn plan_reconcile(
    desired: &BTreeSet<String>,
    running: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    (
        desired.difference(running).cloned().collect(),
        running.difference(desired).cloned().collect(),
    )
}

/// Consecutive failure count after another failure. A worker that stayed up
/// for [`STABLE_UPTIME`] is treated as healthy, so its next failure starts a
/// fresh backoff rather than extending a stale one.
fn next_failure_count(previous: u32, uptime: Duration) -> u32 {
    if uptime >= STABLE_UPTIME {
        1
    } else {
        previous.saturating_add(1)
    }
}

/// Exponential restart delay: 1s, 2s, 4s, ... capped at [`RESTART_BACKOFF_MAX`].
fn restart_delay(failures: u32) -> Duration {
    let shift = failures.saturating_sub(1).min(16);
    RESTART_BACKOFF_INITIAL
        .saturating_mul(1u32 << shift)
        .min(RESTART_BACKOFF_MAX)
}

fn capture_inventory() -> Result<(BTreeSet<String>, HashSet<IpAddr>)> {
    let (active_names, local_ips) = active_interfaces_and_ips()?;
    if let Ok(value) = std::env::var(INTERFACE_ENV) {
        let names: BTreeSet<_> = value
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        if names.is_empty() {
            return Err(anyhow!("{INTERFACE_ENV} contains no interface names"));
        }
        return Ok((names, local_ips));
    }
    Ok((active_names, local_ips))
}

/// Strip the BSD/macOS KAME embedded scope ID from link-local IPv6 addresses
/// returned by `getifaddrs` (`fe80:<if_index>::...`) so they match wire packets.
fn normalize_bsd_ipv6_octets(mut octets: [u8; 16]) -> Ipv6Addr {
    if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
        octets[2] = 0;
        octets[3] = 0;
    }
    Ipv6Addr::from(octets)
}

/// Extract an IPv4 or IPv6 address from a `getifaddrs` `sockaddr` pointer.
fn extract_sockaddr_ip(addr: *const libc::sockaddr) -> Option<IpAddr> {
    if addr.is_null() {
        return None;
    }
    // SAFETY: `addr` is a non-null `sockaddr` owned by `getifaddrs` for the
    // duration of the list traversal.
    match i32::from(unsafe { (*addr).sa_family }) {
        libc::AF_INET => {
            // SAFETY: `sa_family == AF_INET` guarantees a `sockaddr_in`.
            let sin = unsafe { &*(addr.cast::<libc::sockaddr_in>()) };
            Some(IpAddr::V4(Ipv4Addr::from(
                sin.sin_addr.s_addr.to_ne_bytes(),
            )))
        }
        libc::AF_INET6 => {
            // SAFETY: `sa_family == AF_INET6` guarantees a `sockaddr_in6`.
            let sin6 = unsafe { &*(addr.cast::<libc::sockaddr_in6>()) };
            Some(IpAddr::V6(normalize_bsd_ipv6_octets(
                sin6.sin6_addr.s6_addr,
            )))
        }
        _ => None,
    }
}

/// getifaddrs can return multiple addresses per interface; collect unique names
/// and the set of local host IP addresses for UDP direction classification.
fn active_interfaces_and_ips() -> Result<(BTreeSet<String>, HashSet<IpAddr>)> {
    let mut first = std::ptr::null_mut();
    // SAFETY: `first` is a valid out-pointer; the list it receives is freed below.
    if unsafe { libc::getifaddrs(&mut first) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let mut names = BTreeSet::new();
    let mut ips = HashSet::new();
    let mut current = first;
    while !current.is_null() {
        // SAFETY: getifaddrs owns this null-terminated list until freeifaddrs.
        let entry = unsafe { &*current };
        let active = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
        if entry.ifa_flags & active == active && !entry.ifa_name.is_null() {
            // SAFETY: `ifa_name` is non-null (checked above) and NUL-terminated.
            let name = unsafe { CStr::from_ptr(entry.ifa_name) }
                .to_string_lossy()
                .into_owned();
            names.insert(name);
            if let Some(ip) = extract_sockaddr_ip(entry.ifa_addr) {
                ips.insert(ip);
            }
        }
        current = entry.ifa_next;
    }
    // SAFETY: `first` came from the successful getifaddrs call above, and no
    // entry reference outlives this point.
    unsafe { libc::freeifaddrs(first) };
    Ok((names, ips))
}

#[cfg(test)]
fn active_interfaces() -> Result<BTreeSet<String>> {
    active_interfaces_and_ips().map(|(names, _)| names)
}

pub(super) fn set_interface_status(
    collectors: &crate::telemetry::MacosCollectors,
    interface: &str,
    active: bool,
    link_type: Option<u32>,
    error: Option<String>,
) {
    let mut collectors = collectors.lock().unwrap();
    let bpf = collectors.bpf.get_or_insert_with(Default::default);
    let entry = bpf.interfaces.entry(interface.to_string()).or_default();
    entry.active = active;
    if link_type.is_some() {
        entry.link_type = link_type;
    }
    entry.error = error;
}

/// The error a capture worker recorded just before it exited, if any.
fn recorded_interface_error(
    collectors: &crate::telemetry::MacosCollectors,
    interface: &str,
) -> Option<String> {
    let collectors = collectors.lock().unwrap();
    collectors
        .bpf
        .as_ref()?
        .interfaces
        .get(interface)?
        .error
        .clone()
}

/// Drop telemetry entries for interfaces matching `gone`, so a removed
/// interface does not linger as a stale (or stale-active) entry.
fn remove_interface_status(
    collectors: &crate::telemetry::MacosCollectors,
    gone: impl Fn(&str) -> bool,
) {
    let mut collectors = collectors.lock().unwrap();
    if let Some(bpf) = collectors.bpf.as_mut() {
        bpf.interfaces.retain(|name, _| !gone(name));
    }
}

fn note_restart(collectors: &crate::telemetry::MacosCollectors, interface: &str) {
    let mut collectors = collectors.lock().unwrap();
    let bpf = collectors.bpf.get_or_insert_with(Default::default);
    bpf.interfaces
        .entry(interface.to_string())
        .or_default()
        .restarts += 1;
}
