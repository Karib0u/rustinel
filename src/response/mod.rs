//! Active response engine (optional prevention).
//!
//! Non-blocking alert intake with a background worker that can terminate
//! processes on alerts that meet the configured severity threshold.

mod process;

use crate::config::ResponseConfig;
use crate::models::{Alert, AlertSeverity, DetectionEngine, EventFields, Fidelity};
use crate::utils::{
    hash_command_line, normalize_path_for_comparison, LogRateLimiter, ProcessIdentity,
};
use arc_swap::ArcSwap;
pub(crate) use process::ProcessStart;
use process::ProcessTarget;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

const TARGET_RESPONSE: &str = "response";
const RESPONSE_WARNING_WINDOW: Duration = Duration::from_secs(60);
static IDENTITY_MISMATCH_SKIPS: AtomicU64 = AtomicU64::new(0);
static RESPONSE_WARNINGS: LazyLock<Mutex<LogRateLimiter>> =
    LazyLock::new(|| Mutex::new(LogRateLimiter::new(RESPONSE_WARNING_WINDOW)));

fn warn_limited(key: &str, emit: impl FnOnce(u64)) {
    let decision = match RESPONSE_WARNINGS.lock() {
        Ok(mut limiter) => limiter.should_emit(key),
        Err(poisoned) => poisoned.into_inner().should_emit(key),
    };
    if decision.should_emit {
        emit(decision.suppressed_since_last_emit);
    }
}

#[derive(Debug)]
struct ResponseTask {
    severity: AlertSeverity,
    rule_name: String,
    engine: DetectionEngine,
    pid: Option<u32>,
    image: Option<String>,
    identity: Option<ProcessIdentity>,
    /// Latest start time the live process may have, when the alert has no
    /// birth time to compare exactly. Set on Linux only, in `/proc` ticks.
    latest_start: Option<u64>,
    /// True when the alert's Linux process runs in a mount namespace different
    /// from the agent's host mount namespace, so host path allowlists must not
    /// exempt it.
    foreign_mount_namespace: bool,
}

#[derive(Clone)]
pub struct ResponseEngine {
    config: Arc<ArcSwap<ResponseConfig>>,
    self_pid: u32,
    tx: mpsc::Sender<ResponseTask>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResponseDecision {
    Disabled,
    BelowSeverity {
        severity: AlertSeverity,
        min_severity: AlertSeverity,
    },
    MissingPid,
    ProtectedPid {
        pid: u32,
    },
    ProtectedProcess {
        pid: u32,
        image: String,
    },
    MissingImage {
        pid: u32,
    },
    Allowlisted {
        pid: u32,
        image: String,
    },
    DryRun {
        pid: u32,
        image: String,
    },
    Terminate {
        pid: u32,
        image: String,
    },
}

impl ResponseEngine {
    pub fn new(cfg: Arc<ArcSwap<ResponseConfig>>) -> (Self, tokio::task::JoinHandle<()>) {
        let channel_capacity = cfg.load().channel_capacity;
        let (tx, mut rx) = mpsc::channel(channel_capacity);
        let self_pid = std::process::id();
        let worker_cfg = cfg.clone();

        let handle = tokio::spawn(async move {
            let initial = worker_cfg.load();
            debug!(
                target: TARGET_RESPONSE,
                enabled = initial.enabled,
                prevention_enabled = initial.prevention_enabled,
                min_severity = %initial.min_severity,
                "Active response worker started"
            );

            let mut prepared = PreparedConfig::from_raw(&worker_cfg.load());

            while let Some(task) = rx.recv().await {
                let current_raw = worker_cfg.load();
                prepared.refresh_if_changed(&current_raw);

                if !prepared.enabled {
                    continue;
                }

                handle_task(
                    task,
                    prepared.prevention_enabled,
                    self_pid,
                    &prepared.allowlist_images,
                    &prepared.allowlist_paths,
                );
            }

            debug!(target: TARGET_RESPONSE, "Active response worker shutting down");
        });

        (
            Self {
                config: cfg,
                self_pid,
                tx,
            },
            handle,
        )
    }

    /// Queue a response using only the process identity the alert itself has.
    pub fn handle_alert(&self, alert: &Alert) {
        self.handle_alert_for(alert, None);
    }

    /// Queue a response to an alert on a process whose start the sensor
    /// measured. Alerts raised after queued work report a PID that may have
    /// been reused since, and do not all carry the start in their own fields.
    pub(crate) fn handle_alert_for(&self, alert: &Alert, start: Option<ProcessStart>) {
        let decision = self.decision_for_alert(alert);
        if matches!(
            decision,
            ResponseDecision::Disabled | ResponseDecision::BelowSeverity { .. }
        ) {
            return;
        }

        let (pid, image) = extract_process_info(alert);
        let mut identity = extract_process_identity(alert);
        let mut latest_start = extract_latest_start(alert);
        if let (Some(start), Some(pid), Some(image)) = (start, pid, &image) {
            if start.pid == pid {
                let identity = identity.get_or_insert_with(|| ProcessIdentity {
                    pid,
                    image: image.clone(),
                    start_time: None,
                    command_line_hash: None,
                });
                identity.start_time = identity.start_time.or(start.start_time);
                latest_start = latest_start.or(start.latest_start);
                if (identity.start_time.is_some() || latest_start.is_some())
                    && alert
                        .event
                        .provenance
                        .has("CommandLine", Fidelity::Truncated)
                {
                    identity.command_line_hash = None;
                }
            }
        }

        let task = ResponseTask {
            severity: alert.severity,
            rule_name: alert.rule_name.clone(),
            engine: alert.engine,
            pid,
            image,
            identity,
            latest_start,
            foreign_mount_namespace: alert_is_foreign_mount_namespace(alert),
        };

        if let Err(err) =
            crate::telemetry::try_send(crate::telemetry::ChannelId::ActiveResponse, &self.tx, task)
        {
            warn_limited("queue", |suppressed_warnings| {
                warn!(
                    target: TARGET_RESPONSE,
                    error = %err,
                    suppressed_warnings,
                    "Active response queue unavailable; dropping task"
                );
            });
        }
    }

    pub fn decision_for_alert(&self, alert: &Alert) -> ResponseDecision {
        let current_cfg = self.config.load();
        if !current_cfg.enabled {
            return ResponseDecision::Disabled;
        }

        let severity = alert.severity;
        let min_severity = parse_min_severity(&current_cfg.min_severity);
        if !severity_at_least(severity, min_severity) {
            return ResponseDecision::BelowSeverity {
                severity,
                min_severity,
            };
        }

        let (pid, image) = extract_process_info(alert);
        let allowlist_images = normalize_allowlist_images(&current_cfg.allowlist_images);
        let allowlist_paths = normalize_allowlist_paths(&current_cfg.allowlist_paths);
        let foreign_mount_namespace = alert_is_foreign_mount_namespace(alert);
        decide_response_with_namespace(
            pid,
            image.as_deref(),
            current_cfg.prevention_enabled,
            self.self_pid,
            &allowlist_images,
            &allowlist_paths,
            foreign_mount_namespace,
        )
    }
}

/// Pre-computed / cached view of a `ResponseConfig`, rebuilt only when
/// the underlying `Arc` pointer changes (i.e. on hot-reload).
struct PreparedConfig {
    /// Pointer to the raw config this snapshot was built from.
    source: Arc<ResponseConfig>,
    enabled: bool,
    prevention_enabled: bool,
    allowlist_images: Vec<String>,
    allowlist_paths: Vec<String>,
}

impl PreparedConfig {
    fn from_raw(raw: &Arc<ResponseConfig>) -> Self {
        let missing = raw.missing_system_paths();
        if raw.enabled && !missing.is_empty() {
            warn!(
                target: TARGET_RESPONSE,
                missing_paths = ?missing,
                "Response allowlist override omits default system paths; built-in protected processes remain guarded"
            );
        }
        Self {
            source: Arc::clone(raw),
            enabled: raw.enabled,
            prevention_enabled: raw.prevention_enabled,
            allowlist_images: normalize_allowlist_images(&raw.allowlist_images),
            allowlist_paths: normalize_allowlist_paths(&raw.allowlist_paths),
        }
    }

    /// Rebuild the cached snapshot only if the underlying `Arc` pointer has changed.
    fn refresh_if_changed(&mut self, current: &Arc<ResponseConfig>) {
        if !Arc::ptr_eq(&self.source, current) {
            *self = Self::from_raw(current);
        }
    }
}

#[cfg(test)]
fn decide_response(
    pid: Option<u32>,
    image: Option<&str>,
    prevention_enabled: bool,
    self_pid: u32,
    allowlist_images: &[String],
    allowlist_paths: &[String],
) -> ResponseDecision {
    decide_response_with_namespace(
        pid,
        image,
        prevention_enabled,
        self_pid,
        allowlist_images,
        allowlist_paths,
        false,
    )
}

fn decide_response_with_namespace(
    pid: Option<u32>,
    image: Option<&str>,
    prevention_enabled: bool,
    self_pid: u32,
    allowlist_images: &[String],
    allowlist_paths: &[String],
    foreign_mount_namespace: bool,
) -> ResponseDecision {
    let pid = match pid {
        Some(pid) => pid,
        None => return ResponseDecision::MissingPid,
    };

    if pid <= 4 || pid == self_pid {
        return ResponseDecision::ProtectedPid { pid };
    }

    let image = match image {
        Some(image) => image,
        None => return ResponseDecision::MissingImage { pid },
    };

    if !foreign_mount_namespace && is_protected_process(image) {
        return ResponseDecision::ProtectedProcess {
            pid,
            image: image.to_string(),
        };
    }

    if !foreign_mount_namespace && is_allowlisted(image, allowlist_images, allowlist_paths) {
        return ResponseDecision::Allowlisted {
            pid,
            image: image.to_string(),
        };
    }

    if prevention_enabled {
        ResponseDecision::Terminate {
            pid,
            image: image.to_string(),
        }
    } else {
        ResponseDecision::DryRun {
            pid,
            image: image.to_string(),
        }
    }
}

#[cfg(target_os = "linux")]
fn alert_is_foreign_mount_namespace(alert: &Alert) -> bool {
    use std::os::unix::fs::MetadataExt;
    use std::sync::OnceLock;

    static HOST_MNT_NS: OnceLock<Option<u64>> = OnceLock::new();

    let EventFields::ProcessCreation(fields) = &alert.event.fields else {
        return false;
    };
    let Some(event_ns) = fields
        .linux_identity
        .mount_namespace
        .as_deref()
        .and_then(|value| value.parse::<u64>().ok())
    else {
        return false;
    };
    let host_ns = *HOST_MNT_NS.get_or_init(|| {
        std::fs::metadata("/proc/self/ns/mnt")
            .ok()
            .map(|metadata| metadata.ino())
    });
    host_ns.is_some_and(|host| event_ns != host)
}

#[cfg(not(target_os = "linux"))]
fn alert_is_foreign_mount_namespace(_alert: &Alert) -> bool {
    false
}

fn handle_task(
    task: ResponseTask,
    prevention_enabled: bool,
    self_pid: u32,
    allowlist_images: &[String],
    allowlist_paths: &[String],
) {
    handle_task_with_hook(
        task,
        prevention_enabled,
        self_pid,
        allowlist_images,
        allowlist_paths,
        |_, _| {},
    );
}

// The hook lets tests redirect bare PID lookups after validation while keeping
// the native process reference unchanged. Production uses a no-op hook.
fn handle_task_with_hook(
    task: ResponseTask,
    prevention_enabled: bool,
    self_pid: u32,
    allowlist_images: &[String],
    allowlist_paths: &[String],
    after_validation: impl FnOnce(&mut u32, &mut ProcessTarget),
) {
    match decide_response_with_namespace(
        task.pid,
        task.image.as_deref(),
        prevention_enabled,
        self_pid,
        allowlist_images,
        allowlist_paths,
        task.foreign_mount_namespace,
    ) {
        ResponseDecision::MissingPid => {
            warn_limited("missing_pid", |suppressed_warnings| {
                warn!(
                    target: TARGET_RESPONSE,
                    rule = %task.rule_name,
                    engine = ?task.engine,
                    severity = ?task.severity,
                    suppressed_warnings,
                    "Active response skipped: missing pid"
                );
            });
        }
        ResponseDecision::ProtectedPid { pid } => {
            info!(
                target: TARGET_RESPONSE,
                pid,
                rule = %task.rule_name,
                engine = ?task.engine,
                severity = ?task.severity,
                "Active response skipped: protected pid"
            );
        }
        ResponseDecision::ProtectedProcess { pid, image } => {
            info!(
                target: TARGET_RESPONSE,
                pid,
                image = %image,
                rule = %task.rule_name,
                "Active response skipped: protected process"
            );
        }
        ResponseDecision::MissingImage { pid } => {
            warn_limited("missing_image", |suppressed_warnings| {
                warn!(
                    target: TARGET_RESPONSE,
                    pid,
                    rule = %task.rule_name,
                    engine = ?task.engine,
                    severity = ?task.severity,
                    suppressed_warnings,
                    "Active response skipped: missing image"
                );
            });
        }
        ResponseDecision::Allowlisted { pid, image } => {
            info!(
                target: TARGET_RESPONSE,
                pid,
                image = %image,
                rule = %task.rule_name,
                engine = ?task.engine,
                severity = ?task.severity,
                "Active response skipped: allowlisted"
            );
        }
        ResponseDecision::DryRun { pid, image } => {
            info!(
                target: TARGET_RESPONSE,
                pid,
                image = %image,
                rule = %task.rule_name,
                engine = ?task.engine,
                severity = ?task.severity,
                dry_run = true,
                "Active response would terminate process"
            );
        }
        ResponseDecision::Terminate { mut pid, image } => {
            let expected_identity = task.identity.unwrap_or_else(|| ProcessIdentity {
                pid,
                image: image.clone(),
                start_time: None,
                command_line_hash: None,
            });

            let target = ProcessTarget::open(&expected_identity).and_then(|target| {
                target.ensure_started_by(task.latest_start)?;
                Ok(target)
            });
            match target {
                Ok(mut target) => {
                    after_validation(&mut pid, &mut target);
                    match target.terminate() {
                        Ok(()) => {
                            info!(
                                target: TARGET_RESPONSE,
                                pid,
                                image = %image,
                                current_image = %target.identity.image,
                                rule = %task.rule_name,
                                engine = ?task.engine,
                                severity = ?task.severity,
                                "Active response terminated process"
                            );
                        }
                        Err(err) => {
                            error!(
                                target: TARGET_RESPONSE,
                                pid,
                                image = %image,
                                rule = %task.rule_name,
                                engine = ?task.engine,
                                severity = ?task.severity,
                                error = %err,
                                "Active response failed to terminate process"
                            );
                        }
                    }
                }
                Err(err) => {
                    let skipped_identity_mismatch_count =
                        IDENTITY_MISMATCH_SKIPS.fetch_add(1, Ordering::Relaxed) + 1;
                    warn_limited("identity_mismatch", |suppressed_warnings| {
                        warn!(
                            target: TARGET_RESPONSE,
                            pid,
                            image = %image,
                            rule = %task.rule_name,
                            engine = ?task.engine,
                            severity = ?task.severity,
                            skipped_identity_mismatch_count,
                            suppressed_warnings,
                            reason = %err,
                            "Active response skipped: process identity mismatch"
                        );
                    });
                }
            }
        }
        ResponseDecision::Disabled | ResponseDecision::BelowSeverity { .. } => {}
    }
}

fn parse_min_severity(value: &str) -> AlertSeverity {
    match value.trim().to_ascii_lowercase().as_str() {
        "critical" => AlertSeverity::Critical,
        "high" => AlertSeverity::High,
        "medium" => AlertSeverity::Medium,
        "low" => AlertSeverity::Low,
        other => {
            warn!(
                target: TARGET_RESPONSE,
                min_severity = %other,
                "Unknown response.min_severity; defaulting to critical"
            );
            AlertSeverity::Critical
        }
    }
}

fn severity_rank(severity: AlertSeverity) -> u8 {
    match severity {
        AlertSeverity::Informational => 0,
        AlertSeverity::Low => 1,
        AlertSeverity::Medium => 2,
        AlertSeverity::High => 3,
        AlertSeverity::Critical => 4,
    }
}

fn severity_at_least(severity: AlertSeverity, min: AlertSeverity) -> bool {
    severity_rank(severity) >= severity_rank(min)
}

fn extract_process_info(alert: &Alert) -> (Option<u32>, Option<String>) {
    let mut pid = None;
    let mut image = None;

    match &alert.event.fields {
        EventFields::ProcessCreation(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::ProcessAccess(f) => {
            return (
                parse_pid(f.source_process_id.as_deref()),
                f.source_image.clone(),
            );
        }
        EventFields::ProcessTampering(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::NamespaceChange(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::FileEvent(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::RegistryEvent(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::NetworkConnection(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::DnsQuery(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::RemoteThread(f) => {
            pid = Some(f.source_process_id);
            image = f.source_image.clone();
        }
        EventFields::ImageLoad(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::PowerShellScript(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::PowerShellModule(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        // These records do not identify an actor. An enriched context can
        // name the Event Log emitter, which must never become a kill target.
        // An auth log record names the sshd, sudo or su process that wrote
        // it, which is the logger, not necessarily the actor.
        EventFields::PowerShellClassicStart(_)
        | EventFields::ApplicationEvent(_)
        | EventFields::AuthLog(_) => {
            return (None, None);
        }
        EventFields::WmiEvent(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::ServiceCreation(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::TaskCreation(f) => {
            pid = parse_pid(f.process_id.as_deref());
            image = f.image.clone();
        }
        EventFields::SecurityAudit(f) => {
            pid = f.process_id();
            image = f.get_non_placeholder("ProcessName").map(str::to_string);
        }
        EventFields::Generic(_) => {}
    }

    if pid.is_none() {
        pid = alert
            .event
            .process_context
            .as_ref()
            .and_then(|ctx| parse_pid(ctx.process_id.as_deref()));
    }

    if image.is_none() {
        image = alert
            .event
            .process_context
            .as_ref()
            .and_then(|ctx| ctx.image.clone());
    }

    (pid, image)
}

fn extract_process_identity(alert: &Alert) -> Option<ProcessIdentity> {
    let (pid, image, start_time, command_line) = match &alert.event.fields {
        EventFields::ProcessCreation(f) => (
            parse_pid(f.process_id.as_deref()),
            f.image.clone(),
            #[cfg(target_os = "linux")]
            f.linux_identity.kernel_start_boottime.map(proc_start_ticks),
            #[cfg(not(target_os = "linux"))]
            f.process_start_time,
            f.command_line.as_deref(),
        ),
        _ => (
            alert
                .event
                .process_context
                .as_ref()
                .and_then(|ctx| parse_pid(ctx.process_id.as_deref())),
            alert
                .event
                .process_context
                .as_ref()
                .and_then(|ctx| ctx.image.clone()),
            // A Linux context has no birth time: see `extract_latest_start`.
            #[cfg(target_os = "linux")]
            None,
            #[cfg(not(target_os = "linux"))]
            alert
                .event
                .process_context
                .as_ref()
                .and_then(|ctx| ctx.process_start_time),
            alert
                .event
                .process_context
                .as_ref()
                .and_then(|ctx| ctx.command_line.as_deref()),
        ),
    };

    // A command line the sensor truncated never matches the live one. Drop that
    // comparison only when a start time still rejects a process that reused the PID.
    let truncated = alert
        .event
        .provenance
        .has("CommandLine", Fidelity::Truncated);
    let has_start_time = start_time.is_some() || extract_latest_start(alert).is_some();
    let command_line = command_line.filter(|_| !(truncated && has_start_time));

    Some(ProcessIdentity {
        pid: pid?,
        image: image?,
        start_time,
        command_line_hash: command_line.map(hash_command_line),
    })
}

/// Bound the live process's start time when a Linux alert has no birth time.
///
/// On Linux `process_start_time` is when the sensor saw the process exec, fork
/// or appear in the startup inventory. It is never the birth time, but the
/// process was alive then, so anything born later has reused its PID.
#[cfg(target_os = "linux")]
fn extract_latest_start(alert: &Alert) -> Option<u64> {
    let observed_ns = match &alert.event.fields {
        EventFields::ProcessCreation(f) if f.linux_identity.kernel_start_boottime.is_some() => None,
        EventFields::ProcessCreation(f) => f.process_start_time,
        _ => alert.event.process_context.as_ref()?.process_start_time,
    };
    observed_ns.map(proc_start_ticks)
}

/// Other platforms report the native start time, which is compared exactly.
#[cfg(not(target_os = "linux"))]
fn extract_latest_start(_alert: &Alert) -> Option<u64> {
    None
}

/// Convert sensor nanoseconds since boot to `/proc/<pid>/stat` ticks. A value
/// that cannot be converted becomes 0, so the identity check rejects the
/// process instead of skipping the comparison.
#[cfg(target_os = "linux")]
fn proc_start_ticks(boot_time_ns: u64) -> u64 {
    crate::utils::process::linux_boot_time_ns_to_start_ticks(boot_time_ns).unwrap_or(0)
}

fn parse_pid(value: Option<&str>) -> Option<u32> {
    let value = value?.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse::<u32>().ok()
    }
}

fn normalize_allowlist_paths(values: &[String]) -> Vec<String> {
    crate::utils::path_allowlist::PathAllowlistPolicy::ResponseDirectory.normalize_prefixes(values)
}

#[cfg(windows)]
fn windows_system_directory() -> Option<&'static str> {
    static DIRECTORY: LazyLock<Option<String>> = LazyLock::new(|| {
        let mut buffer = vec![0u16; 32_768];
        // SAFETY: the API writes within the supplied live UTF-16 buffer.
        let len = unsafe {
            windows::Win32::System::SystemInformation::GetSystemDirectoryW(Some(&mut buffer))
        } as usize;
        if len == 0 || len >= buffer.len() {
            return None;
        }
        Some(format!(
            "{}\\",
            normalize_path_for_comparison(&String::from_utf16_lossy(&buffer[..len]))
        ))
    });
    DIRECTORY.as_deref()
}

/// Exact system image paths, independent of configurable allowlists.
fn is_protected_process(image: &str) -> bool {
    let image = normalize_path_for_comparison(image);
    #[cfg(windows)]
    {
        // If the OS directory cannot be resolved, do not risk terminating a
        // critical image. Environment/config overrides never select this path.
        let Some(system32) = windows_system_directory() else {
            return true;
        };
        image.strip_prefix(system32).is_some_and(|name| {
            matches!(
                name,
                "lsass.exe"
                    | "csrss.exe"
                    | "wininit.exe"
                    | "services.exe"
                    | "smss.exe"
                    | "winlogon.exe"
            )
        })
    }
    #[cfg(target_os = "linux")]
    {
        matches!(
            image.as_str(),
            "/sbin/init"
                | "/usr/sbin/init"
                | "/lib/systemd/systemd"
                | "/usr/lib/systemd/systemd"
                | "/sbin/sshd"
                | "/usr/sbin/sshd"
                | "/bin/sshd"
                | "/usr/bin/sshd"
                | "/usr/lib/ssh/sshd-session"
                | "/usr/lib/ssh/sshd-auth"
                | "/usr/lib/openssh/sshd-session"
                | "/usr/lib/openssh/sshd-auth"
                | "/usr/libexec/sshd-session"
                | "/usr/libexec/sshd-auth"
                | "/usr/libexec/openssh/sshd-session"
                | "/usr/libexec/openssh/sshd-auth"
        )
    }
    #[cfg(target_os = "macos")]
    {
        image == "/sbin/launchd"
    }
}

fn normalize_allowlist_images(values: &[String]) -> Vec<String> {
    values
        .iter()
        .filter(|v| !v.trim().is_empty())
        .map(|value| normalize_path_for_comparison(value))
        .collect()
}

fn image_basename(path: &str) -> &str {
    let path = path.trim_end_matches('\\').trim_end_matches('/');
    let separator = path.rfind('\\').or_else(|| path.rfind('/'));
    match separator {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

fn is_allowlisted(image: &str, allowlist_images: &[String], allowlist_paths: &[String]) -> bool {
    let normalized = normalize_path_for_comparison(image);

    if crate::utils::path_allowlist::matches_normalized(&normalized, allowlist_paths) {
        return true;
    }

    let basename = image_basename(&normalized);
    for entry in allowlist_images {
        if entry.contains('\\') || entry.contains('/') {
            if normalized == *entry {
                return true;
            }
        } else if basename == entry {
            return true;
        }
    }

    false
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::models::{
        Alert, AlertSeverity, DetectionEngine, EventCategory, EventFields, NormalizedEvent,
        ProcessCreationFields,
    };
    #[cfg(any(windows, target_os = "linux"))]
    use crate::utils::validate_process_identity;
    use crate::vocab::{Platform, ProcessStartKey};
    use std::{
        io::{self, Write},
        sync::{Arc, Mutex},
    };
    use tracing_subscriber::fmt::MakeWriter;

    fn protected_images() -> Vec<String> {
        #[cfg(windows)]
        {
            let directory = windows_system_directory().expect("Windows system directory");
            ["lsass", "csrss", "wininit", "services", "smss", "winlogon"]
                .into_iter()
                .map(|name| format!("{directory}{name}.exe"))
                .collect()
        }
        #[cfg(target_os = "linux")]
        {
            ["/usr/sbin/sshd", "/sbin/init", "/usr/lib/systemd/systemd"]
                .into_iter()
                .map(str::to_string)
                .collect()
        }
        #[cfg(target_os = "macos")]
        {
            vec!["/sbin/launchd".into()]
        }
    }

    #[test]
    fn critical_images_are_protected_with_empty_or_excluding_allowlists() {
        for image in protected_images() {
            for paths in [vec![], normalize_allowlist_paths(&["!/".into()])] {
                assert_eq!(
                    decide_response(Some(4242), Some(&image), true, 9999, &[], &paths),
                    ResponseDecision::ProtectedProcess {
                        pid: 4242,
                        image: image.clone()
                    }
                );
            }
            let imitation = format!("/tmp/{}", image_basename(&image));
            assert!(matches!(
                decide_response(Some(4242), Some(&imitation), true, 9999, &[], &[]),
                ResponseDecision::Terminate { .. }
            ));
        }
    }

    #[test]
    fn critical_image_logs_protected_process_without_opening_a_target() {
        let logs = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            handle_task(
                ResponseTask {
                    severity: AlertSeverity::Critical,
                    rule_name: "critical-system-image".into(),
                    engine: DetectionEngine::Sigma,
                    pid: Some(4242),
                    image: Some(protected_images().remove(0)),
                    identity: None,
                    latest_start: None,
                    foreign_mount_namespace: false,
                },
                true,
                9999,
                &[],
                &[],
            );
        });
        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("Active response skipped: protected process"),
            "{output}"
        );
        assert!(!output.contains("process identity mismatch"), "{output}");
    }

    #[test]
    fn emitter_context_never_becomes_an_event_log_response_target() {
        for fields in [
            EventFields::PowerShellClassicStart(crate::models::PowerShellClassicStartFields {
                data: None,
            }),
            EventFields::ApplicationEvent(Default::default()),
        ] {
            let mut alert = test_process_alert(None, None);
            alert.event.provider = "windows_event_log".into();
            alert.event.fields = fields;
            alert.event.process_context = Some(
                serde_json::from_value(serde_json::json!({
                    "ProcessId": "4242", "Image": "/tmp/emitter"
                }))
                .unwrap(),
            );
            assert_eq!(extract_process_info(&alert), (None, None));
        }
        let mut alert = test_process_alert(None, None);
        let mut fields = crate::models::SecurityAuditFields::default();
        fields.insert("ProcessId", "0x1092");
        fields.insert("ProcessName", "C:\\Temp\\actor.exe");
        alert.event.provider = "windows_event_log".into();
        alert.event.fields = EventFields::SecurityAudit(fields);
        assert_eq!(
            extract_process_info(&alert),
            (Some(4242), Some("C:\\Temp\\actor.exe".into()))
        );
    }

    // Spawn this test in a separate copy of the test executable. It needs no
    // example build, shell, privileges, or platform-specific external program.
    #[test]
    fn response_child_fixture() {
        let Some(ready) = std::env::var_os("RUSTINEL_RESPONSE_TEST_READY") else {
            return;
        };
        std::fs::write(ready, b"ready").expect("write child readiness marker");
        std::thread::sleep(Duration::from_secs(60));
    }

    pub(crate) struct ResponseChild {
        child: std::process::Child,
        _ready_dir: tempfile::TempDir,
    }

    impl ResponseChild {
        pub(crate) fn spawn() -> Self {
            let ready_dir = tempfile::tempdir().expect("child readiness directory");
            let ready = ready_dir.path().join("ready");
            let child =
                std::process::Command::new(std::env::current_exe().expect("test executable"))
                    .args(["--exact", "response::tests::response_child_fixture"])
                    .env("RUSTINEL_RESPONSE_TEST_READY", &ready)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .expect("spawn response child");
            let mut child = Self {
                child,
                _ready_dir: ready_dir,
            };
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !ready.exists() {
                assert!(
                    child.child.try_wait().expect("child status").is_none(),
                    "child exited before ready"
                );
                assert!(
                    std::time::Instant::now() < deadline,
                    "child readiness timed out"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            child
        }

        pub(crate) fn identity(&self) -> ProcessIdentity {
            crate::utils::query_process_identity(self.child.id()).expect("child identity")
        }

        /// The start key a sensor reports for this child, or for an earlier
        /// process that had the same PID and executable.
        pub(crate) fn start_key(&self, earlier_process: bool) -> ProcessStartKey {
            let birth = self.identity().start_time.expect("child start time");
            // A Linux key is measured at exec, after the birth.
            #[cfg(target_os = "linux")]
            let start_time = boot_ns_within_tick(if earlier_process {
                birth - 1
            } else {
                birth + 3
            });
            #[cfg(not(target_os = "linux"))]
            let start_time = if earlier_process { birth - 1 } else { birth };
            ProcessStartKey {
                pid: self.child.id(),
                start_time,
            }
        }

        fn task(&self) -> ResponseTask {
            let identity = self.identity();
            ResponseTask {
                severity: AlertSeverity::Critical,
                rule_name: "Response child test".to_string(),
                engine: DetectionEngine::Sigma,
                pid: Some(identity.pid),
                image: Some(identity.image.clone()),
                identity: Some(identity),
                latest_start: None,
                foreign_mount_namespace: false,
            }
        }

        pub(crate) fn assert_running(&mut self) {
            assert!(
                self.child.try_wait().expect("child status").is_none(),
                "response killed a child that should survive"
            );
        }

        pub(crate) fn assert_running_after_response(&mut self) {
            // SIGKILL is asynchronous, so give a wrong kill time to show.
            std::thread::sleep(Duration::from_millis(100));
            self.assert_running();
        }

        pub(crate) fn wait_for_exit(&mut self) {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while self.child.try_wait().expect("child status").is_none() {
                assert!(
                    std::time::Instant::now() < deadline,
                    "response did not terminate child"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    impl Drop for ResponseChild {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    #[test]
    fn response_terminates_validated_child() {
        let mut child = ResponseChild::spawn();
        handle_task(child.task(), true, std::process::id(), &[], &[]);
        child.wait_for_exit();
    }

    #[test]
    fn response_dry_run_preserves_child() {
        let mut child = ResponseChild::spawn();
        let mut validated = false;
        handle_task_with_hook(child.task(), false, std::process::id(), &[], &[], |_, _| {
            validated = true
        });
        assert!(!validated, "dry run must not open a termination target");
        child.assert_running();
    }

    #[test]
    fn response_rejects_mismatched_child_identity() {
        let mut child = ResponseChild::spawn();
        for mismatch in 0..3 {
            let mut task = child.task();
            let identity = task.identity.as_mut().expect("expected identity");
            match mismatch {
                0 => identity.image = "/different/executable".to_string(),
                1 => identity.start_time = Some(identity.start_time.expect("child start time") + 1),
                // macOS cannot query a command-line hash.
                _ if cfg!(target_os = "macos") => continue,
                _ => identity.command_line_hash = Some("different hash".to_string()),
            }
            let mut validated = false;
            handle_task_with_hook(task, true, std::process::id(), &[], &[], |_, _| {
                validated = true
            });
            assert!(!validated, "mismatched identity must skip termination");
            child.assert_running();
        }
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn response_target_swap_after_validation_preserves_replacement() {
        let mut original = ResponseChild::spawn();
        let mut replacement = None;
        handle_task_with_hook(
            original.task(),
            true,
            std::process::id(),
            &[],
            &[],
            |pid, target| {
                original
                    .child
                    .kill()
                    .expect("end original process after validation");
                original.child.wait().expect("reap original process");
                let child = ResponseChild::spawn();
                // Deterministically simulate PID lookup resolving to a replacement.
                // Kernel PID reuse cannot be forced portably in unprivileged CI.
                // Termination must use the retained handle even if the stored PID
                // and all identity metadata are redirected to the replacement.
                *pid = child.child.id();
                target.identity = child.task().identity.expect("replacement identity");
                replacement = Some(child);
            },
        );
        let mut replacement = replacement.expect("swap hook ran after validation");
        std::thread::sleep(Duration::from_millis(100));
        replacement.assert_running();
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn response_termination_uses_retained_handle_despite_pid_change() {
        let mut original = ResponseChild::spawn();
        let mut replacement = ResponseChild::spawn();
        let mut validated = false;
        handle_task_with_hook(
            original.task(),
            true,
            std::process::id(),
            &[],
            &[],
            |pid, target| {
                validated = true;
                *pid = replacement.child.id();
                target.identity = replacement.task().identity.expect("replacement identity");
            },
        );
        assert!(validated, "original identity was validated");
        original.wait_for_exit();
        replacement.assert_running();
    }

    /// Nanoseconds since boot inside the given `/proc` start tick, off the tick
    /// boundary as real kernel timestamps are.
    #[cfg(target_os = "linux")]
    pub(crate) fn boot_ns_within_tick(ticks: u64) -> u64 {
        // SAFETY: sysconf takes an integer name and has no pointer arguments.
        let hz = u64::try_from(unsafe { libc::sysconf(libc::_SC_CLK_TCK) }).expect("clock ticks");
        let tick_ns = 1_000_000_000 / hz;
        ticks * tick_ns + tick_ns / 3
    }

    /// An engine whose queued tasks stay readable instead of being handled.
    pub(crate) struct QueuedResponses(mpsc::Receiver<ResponseTask>);

    impl QueuedResponses {
        pub(crate) fn engine() -> (ResponseEngine, Self) {
            let (tx, rx) = mpsc::channel(16);
            let engine = ResponseEngine {
                config: Arc::new(ArcSwap::from(config(true, vec![]))),
                self_pid: std::process::id(),
                tx,
            };
            (engine, Self(rx))
        }

        /// The exact start time the next queued response will compare.
        pub(crate) fn next_start_time(&mut self) -> Option<u64> {
            let task = self.0.try_recv().expect("queued response task");
            task.identity?.start_time
        }

        fn handle_next(&mut self) {
            let task = self.0.try_recv().expect("queued response task");
            handle_task(task, true, std::process::id(), &[], &[]);
        }
    }

    // A Sigma alert whose process has left the cache has no process context,
    // but the event's start key still identifies the process.
    #[test]
    fn start_key_protects_alert_without_process_context() {
        let mut child = ResponseChild::spawn();
        let identity = child.identity();
        let mut alert = test_process_alert(None, None);
        alert.severity = AlertSeverity::Critical;
        alert.event.fields = EventFields::FileEvent(
            serde_json::from_value(serde_json::json!({
                "ProcessId": identity.pid.to_string(),
                "Image": identity.image,
            }))
            .expect("file event fields"),
        );
        assert!(extract_process_identity(&alert).is_none());

        let (engine, mut queued) = QueuedResponses::engine();
        for earlier_process in [true, false] {
            let key = child.start_key(earlier_process);
            engine.handle_alert_for(&alert, Some(ProcessStart::from_key(key)));
            queued.handle_next();
            if earlier_process {
                child.assert_running_after_response();
            }
        }
        child.wait_for_exit();
    }

    #[test]
    fn start_of_another_pid_is_ignored() {
        let alert = {
            let mut alert = test_process_alert(Some("4242"), Some("/tmp/sample"));
            alert.severity = AlertSeverity::Critical;
            alert
        };
        let (engine, mut queued) = QueuedResponses::engine();
        engine.handle_alert_for(&alert, Some(ProcessStart::born(4243, 7)));
        assert_eq!(queued.next_start_time(), None);
        engine.handle_alert_for(&alert, Some(ProcessStart::born(4242, 7)));
        assert_eq!(queued.next_start_time(), Some(7));
    }

    /// Sends an alert through intake and the worker's task handler.
    #[cfg(target_os = "linux")]
    fn respond_to_alert(mut alert: Alert) {
        let (engine, mut queued) = QueuedResponses::engine();
        alert.severity = AlertSeverity::Critical;
        engine.handle_alert(&alert);
        queued.handle_next();
    }

    /// A process start as the eBPF sensor reports it: both times are
    /// nanoseconds since boot, and the exec follows the birth.
    #[cfg(target_os = "linux")]
    fn process_start_alert(
        child: &ResponseChild,
        birth_ticks: Option<u64>,
        exec_ticks: u64,
    ) -> Alert {
        let identity = child.task().identity.expect("child identity");
        let mut alert = test_process_alert(Some(&identity.pid.to_string()), Some(&identity.image));
        let EventFields::ProcessCreation(fields) = &mut alert.event.fields else {
            unreachable!("test alert is a process start");
        };
        fields.linux_identity.kernel_start_boottime = birth_ticks.map(boot_ns_within_tick);
        fields.process_start_time = Some(boot_ns_within_tick(exec_ticks));
        alert
    }

    /// An alert whose only identity is the attached process context, which has
    /// the exec time but no birth time.
    #[cfg(target_os = "linux")]
    fn process_context_alert(child: &ResponseChild, exec_ticks: u64) -> Alert {
        let identity = child.task().identity.expect("child identity");
        let mut alert = test_process_alert(None, None);
        alert.event.fields = EventFields::Generic(Default::default());
        alert.event.process_context = Some(
            serde_json::from_value(serde_json::json!({
                "ProcessId": identity.pid.to_string(),
                "Image": identity.image,
                "ProcessStartTime": boot_ns_within_tick(exec_ticks),
            }))
            .expect("process context"),
        );
        alert
    }

    #[cfg(target_os = "linux")]
    fn child_birth_ticks(child: &ResponseChild) -> u64 {
        let identity = child.task().identity.expect("child identity");
        identity.start_time.expect("child start time")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_terminates_linux_process_start_alert() {
        let mut child = ResponseChild::spawn();
        let birth = child_birth_ticks(&child);
        respond_to_alert(process_start_alert(&child, Some(birth), birth + 3));
        child.wait_for_exit();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_rejects_linux_process_start_alert_for_another_birth_time() {
        let mut child = ResponseChild::spawn();
        let birth = child_birth_ticks(&child);
        for other in [birth - 1, birth + 1] {
            respond_to_alert(process_start_alert(&child, Some(other), birth + 3));
            child.assert_running_after_response();
        }
    }

    // Without a measured birth time, a process born after the sensor saw the
    // alerted one is a PID reuse. One born before it can still be the same.
    #[cfg(target_os = "linux")]
    #[test]
    fn response_without_birth_time_rejects_linux_process_born_after_exec() {
        for alert in [
            (|child, exec| process_start_alert(child, None, exec))
                as fn(&ResponseChild, u64) -> Alert,
            process_context_alert,
        ] {
            let mut child = ResponseChild::spawn();
            let birth = child_birth_ticks(&child);
            respond_to_alert(alert(&child, birth - 1));
            child.assert_running_after_response();
            respond_to_alert(alert(&child, birth + 3));
            child.wait_for_exit();
        }
    }

    /// Gives the alert a command line the live process does not have, cut as the
    /// sensor cuts it or complete.
    #[cfg(target_os = "linux")]
    fn with_command_line(mut alert: Alert, command_line: &str, truncated: bool) -> Alert {
        match &mut alert.event.fields {
            EventFields::ProcessCreation(fields) => &mut fields.command_line,
            _ => {
                let context = alert.event.process_context.as_mut();
                &mut context.expect("process context").command_line
            }
        }
        .replace(command_line.to_string());
        if truncated {
            let provenance = &mut alert.event.provenance;
            provenance.mark("CommandLine", Fidelity::Truncated);
        }
        alert
    }

    // A truncated command line never matches `/proc`, so one long argument must
    // not stop response. The start time still has to tie the alert to the process.
    #[cfg(target_os = "linux")]
    #[test]
    fn response_terminates_linux_process_with_truncated_command_line() {
        for alert in [
            (|child, birth| process_start_alert(child, Some(birth), birth + 3))
                as fn(&ResponseChild, u64) -> Alert,
            |child, exec| process_start_alert(child, None, exec),
            process_context_alert,
        ] {
            let mut child = ResponseChild::spawn();
            let birth = child_birth_ticks(&child);
            respond_to_alert(with_command_line(alert(&child, birth - 1), "cut", true));
            child.assert_running_after_response();
            respond_to_alert(with_command_line(alert(&child, birth), "cut", true));
            child.wait_for_exit();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_rejects_linux_process_with_another_complete_command_line() {
        let mut child = ResponseChild::spawn();
        let birth = child_birth_ticks(&child);
        let live = crate::utils::query_process_command_line(child.child.id()).expect("live argv");
        for alert in [
            process_start_alert(&child, Some(birth), birth + 3),
            process_context_alert(&child, birth + 3),
        ] {
            respond_to_alert(with_command_line(alert, &format!("{live} other"), false));
            child.assert_running_after_response();
        }
        let alert = process_start_alert(&child, Some(birth), birth + 3);
        respond_to_alert(with_command_line(alert, &live, false));
        child.wait_for_exit();
    }

    // Without a start time the command line is the only check left, so it stays
    // even when truncated and the response is skipped.
    #[test]
    fn truncated_command_line_is_compared_only_without_a_start_time() {
        let command_line_hash = |start_time, truncated| {
            let mut alert = test_process_alert(Some("4242"), Some("/tmp/sample"));
            let EventFields::ProcessCreation(fields) = &mut alert.event.fields else {
                unreachable!("test alert is a process start");
            };
            fields.command_line = Some("/tmp/sample long".to_string());
            fields.process_start_time = start_time;
            if truncated {
                let provenance = &mut alert.event.provenance;
                provenance.mark("CommandLine", Fidelity::Truncated);
            }
            let identity = extract_process_identity(&alert).expect("identity");
            identity.command_line_hash
        };
        let hash = Some(hash_command_line("/tmp/sample long"));
        assert_eq!(command_line_hash(Some(133_800_000_123_456_789), true), None);
        assert_eq!(
            command_line_hash(Some(133_800_000_123_456_789), false),
            hash
        );
        assert_eq!(command_line_hash(None, true), hash);
    }
    // Windows and macOS sensors report the same native start time that the live
    // query returns, so it must reach the identity check unconverted.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn native_start_time_is_compared_unconverted() {
        let start_time = 133_800_000_123_456_789;
        let mut alert = test_process_alert(Some("4242"), Some("/tmp/sample"));
        let EventFields::ProcessCreation(fields) = &mut alert.event.fields else {
            unreachable!("test alert is a process start");
        };
        fields.process_start_time = Some(start_time);
        let identity = extract_process_identity(&alert).expect("identity");
        assert_eq!(identity.start_time, Some(start_time));

        let mut alert = test_process_alert(None, None);
        alert.event.fields = EventFields::Generic(Default::default());
        alert.event.process_context = Some(
            serde_json::from_value(serde_json::json!({
                "ProcessId": "4242", "Image": "/tmp/sample", "ProcessStartTime": start_time
            }))
            .expect("process context"),
        );
        let identity = extract_process_identity(&alert).expect("identity");
        assert_eq!(identity.start_time, Some(start_time));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn response_pidfd_liveness_rejects_exited_process() {
        let mut child = ResponseChild::spawn();
        let target = ProcessTarget::open(&child.task().identity.expect("child identity"))
            .expect("open live child pidfd");
        child.child.kill().expect("end child");
        child.child.wait().expect("reap child");
        assert!(target.ensure_live().is_err());
        assert!(target.terminate().is_err());
    }

    #[test]
    fn yara_response_intake_respects_severity_and_preserves_it_in_tasks() {
        let (tx, mut rx) = mpsc::channel(4);
        let engine = ResponseEngine {
            config: Arc::new(ArcSwap::from_pointee(ResponseConfig {
                enabled: true,
                prevention_enabled: false,
                min_severity: "high".to_string(),
                channel_capacity: 4,
                allowlist_images: vec![],
                allowlist_paths: vec![],
            })),
            self_pid: std::process::id(),
            tx,
        };
        let mut alert = test_process_alert(Some("99999999"), Some("/tmp/sample"));
        alert.engine = DetectionEngine::Yara;

        engine.handle_alert(&alert);
        assert!(matches!(
            rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        alert.severity = AlertSeverity::High;
        engine.handle_alert(&alert);
        let task = rx.try_recv().expect("high YARA response task");
        assert_eq!(task.severity, AlertSeverity::High);
        assert_eq!(task.engine, DetectionEngine::Yara);
    }

    #[derive(Clone, Default)]
    struct LogBuffer(Arc<Mutex<Vec<u8>>>);

    struct LogWriter(LogBuffer);

    impl Write for LogWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                 .0
                .lock()
                .expect("log buffer lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for LogBuffer {
        type Writer = LogWriter;

        fn make_writer(&'a self) -> Self::Writer {
            LogWriter(self.clone())
        }
    }

    fn test_process_alert(pid: Option<&str>, image: Option<&str>) -> Alert {
        Alert {
            severity: AlertSeverity::Low,
            rule_name: "Test process rule".to_string(),
            rule_description: None,
            rule_id: None,
            sigma_metadata: None,
            engine: DetectionEngine::Sigma,
            event: NormalizedEvent {
                timestamp: "2026-02-03T00:00:00Z".to_string(),
                source_seq: None,
                ingest_seq: 0,
                platform: Platform::Linux,
                provider: "test".to_string(),
                category: EventCategory::Process,
                event_id: 1,
                event_id_string: "1".to_string(),
                opcode: 1,
                fields: EventFields::ProcessCreation(ProcessCreationFields {
                    hashes: None,
                    imphash: None,
                    container: Default::default(),
                    linux_identity: Default::default(),
                    cgroup_id: None,
                    exec: Default::default(),
                    parent_process_id_derived: false,
                    windows: Default::default(),
                    image: image.map(str::to_string),
                    image_source: None,
                    image_truncated: None,
                    process_id: pid.map(str::to_string),
                    process_start_time: None,
                    command_line: None,
                    original_file_name: None,
                    product: None,
                    description: None,
                    company: None,
                    file_version: None,
                    target_image: None,
                    parent_process_id: None,
                    parent_image: None,
                    parent_command_line: None,
                    ancestry: None,
                    parent_user: None,
                    current_directory: None,
                    integrity_level: None,
                    logon_id: None,
                    user: None,
                }),
                process_name: None,
                provenance: Default::default(),
                process_context: None,
            },
            match_details: None,
        }
    }

    #[test]
    fn test_parse_pid_decimal() {
        assert_eq!(parse_pid(Some("1234")), Some(1234));
    }

    #[test]
    fn test_parse_pid_hex() {
        assert_eq!(parse_pid(Some("0x4D2")), Some(1234));
    }

    #[test]
    fn test_allowlist_image_basename() {
        let allowlist_images = vec!["cmd.exe".to_string()];
        let allowlist_paths = vec![];
        assert!(is_allowlisted(
            "C:\\Windows\\System32\\cmd.exe",
            &normalize_allowlist_images(&allowlist_images),
            &normalize_allowlist_paths(&allowlist_paths),
        ));
    }

    #[test]
    fn test_allowlist_path_prefix() {
        #[cfg(windows)]
        {
            let allowlist_paths = vec!["C:\\Windows\\".to_string()];
            let allowlist_images = vec![];
            assert!(is_allowlisted(
                "C:\\Windows\\System32\\svchost.exe",
                &normalize_allowlist_images(&allowlist_images),
                &normalize_allowlist_paths(&allowlist_paths),
            ));
        }
        #[cfg(not(windows))]
        {
            let allowlist_paths = vec!["/usr/bin/".to_string()];
            let allowlist_images = vec![];
            assert!(is_allowlisted(
                "/usr/bin/bash",
                &normalize_allowlist_images(&allowlist_images),
                &normalize_allowlist_paths(&allowlist_paths),
            ));
        }
    }

    #[test]
    fn test_allowlist_full_path_entry_matches_exact_image_only() {
        let (critical, other_dir, sibling) = if cfg!(windows) {
            (
                r"C:\Windows\System32\lsass.exe",
                r"C:\Temp\lsass.exe",
                r"C:\Windows\System32\lsass.exe.bak",
            )
        } else {
            ("/usr/sbin/sshd", "/tmp/sshd", "/usr/sbin/sshd.bak")
        };
        let images = normalize_allowlist_images(&[critical.to_string()]);
        let paths = normalize_allowlist_paths(&[]);

        assert!(is_allowlisted(critical, &images, &paths));
        // A full-path entry must not degrade into a basename match.
        assert!(!is_allowlisted(other_dir, &images, &paths));
        assert!(!is_allowlisted(sibling, &images, &paths));
    }

    #[test]
    fn test_allowlist_basename_entry_does_not_match_full_path_entry_rules() {
        let (entry, image) = if cfg!(windows) {
            ("lsass.exe", r"C:\Temp\lsass.exe")
        } else {
            ("sshd", "/tmp/sshd")
        };
        let images = normalize_allowlist_images(&[entry.to_string()]);
        assert!(is_allowlisted(image, &images, &[]));
        assert!(!is_allowlisted(&format!("{image}.bak"), &images, &[]));
    }

    fn config(prevention_enabled: bool, allowlist_images: Vec<String>) -> Arc<ResponseConfig> {
        Arc::new(ResponseConfig {
            enabled: true,
            prevention_enabled,
            min_severity: "critical".to_string(),
            channel_capacity: 16,
            allowlist_images,
            allowlist_paths: vec![],
        })
    }

    // Drives the worker's cached `PreparedConfig` through hot reloads. Each
    // task is fully handled before the next config swap, so a survivor proves
    // the worker used the reloaded config rather than its startup snapshot.
    #[test]
    fn worker_applies_hot_reloaded_config_to_kills() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let mut before_reload = ResponseChild::spawn();
        let mut prevention_off = ResponseChild::spawn();
        let mut prevention_back_on = ResponseChild::spawn();
        let mut allowlisted = ResponseChild::spawn();
        let mut allowlist_removed = ResponseChild::spawn();
        let full_path = allowlisted.task().image.expect("child image");

        rt.block_on(async {
            let cfg = Arc::new(ArcSwap::from(config(true, vec![])));
            let (engine, worker) = ResponseEngine::new(cfg.clone());

            // Waits until the worker has taken the task off the queue and had
            // time to act on it.
            async fn settle(engine: &ResponseEngine, child: &ResponseChild) {
                engine
                    .tx
                    .try_send(child.task())
                    .expect("queue response task");
                while engine.tx.capacity() != engine.tx.max_capacity() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }

            settle(&engine, &before_reload).await;
            before_reload.wait_for_exit();

            cfg.store(config(false, vec![]));
            settle(&engine, &prevention_off).await;
            prevention_off.assert_running();

            cfg.store(config(true, vec![]));
            settle(&engine, &prevention_back_on).await;
            prevention_back_on.wait_for_exit();

            cfg.store(config(true, vec![full_path]));
            settle(&engine, &allowlisted).await;
            allowlisted.assert_running();

            cfg.store(config(true, vec![]));
            settle(&engine, &allowlist_removed).await;
            allowlist_removed.wait_for_exit();

            drop(engine);
            let _ = worker.await;
        });
    }

    #[test]
    fn handle_alert_logs_allowlisted_decision() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let logs = LogBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(logs.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(async {
                let cfg = std::sync::Arc::new(arc_swap::ArcSwap::from(std::sync::Arc::new(
                    ResponseConfig {
                        enabled: true,
                        prevention_enabled: true,
                        min_severity: "low".to_string(),
                        channel_capacity: 4,
                        allowlist_images: vec![],
                        allowlist_paths: vec!["/usr/bin/".to_string()],
                    },
                )));
                let (engine, worker) = ResponseEngine::new(cfg);

                engine.handle_alert(&test_process_alert(Some("4242"), Some("/usr/bin/sleep")));
                drop(engine);
                worker.await.expect("response worker");
            });
        });

        let output =
            String::from_utf8(logs.0.lock().expect("log buffer lock").clone()).expect("UTF-8 logs");
        assert!(
            output.contains("Active response skipped: allowlisted"),
            "expected allowlist decision in logs, got: {output}"
        );
        assert!(output.contains("pid=4242"));
        assert!(output.contains("image=/usr/bin/sleep"));
        assert!(output.contains("Response allowlist override omits default system paths"));
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn validate_process_identity_accepts_current_process() {
        let pid = std::process::id();
        let identity = crate::utils::query_process_identity(pid).expect("current process identity");
        assert!(validate_process_identity(&identity).is_ok());
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn validate_process_identity_rejects_image_mismatch() {
        let pid = std::process::id();
        let mut identity =
            crate::utils::query_process_identity(pid).expect("current process identity");
        identity.image = if cfg!(windows) {
            r"C:\definitely-not-rustinel.exe".to_string()
        } else {
            "/definitely/not/rustinel".to_string()
        };

        assert!(validate_process_identity(&identity).is_err());
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[test]
    fn validate_process_identity_rejects_start_time_mismatch_when_available() {
        let pid = std::process::id();
        let mut identity =
            crate::utils::query_process_identity(pid).expect("current process identity");
        let Some(start_time) = identity.start_time else {
            return;
        };
        identity.start_time = Some(start_time.saturating_add(1));

        assert!(validate_process_identity(&identity).is_err());
    }

    #[test]
    fn test_extract_process_info() {
        let alert = test_process_alert(Some("4242"), Some("C:\\Temp\\evil.exe"));

        let (pid, image) = extract_process_info(&alert);
        assert_eq!(pid, Some(4242));
        assert_eq!(image, Some("C:\\Temp\\evil.exe".to_string()));
    }
}
