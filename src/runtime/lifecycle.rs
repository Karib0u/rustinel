//! Agent heartbeat and start/stop alerts.
//!
//! When the agent stops, the alert stream just ends. These give a SIEM
//! something regular to miss (the heartbeat) and say why a run ended
//! (`stopping`) or that it never got to say (`unclean_shutdown`).
//!
//! Everything here is written straight to the alert sink or to its own file,
//! so it bypasses deduplication, active response, and the `sensor_events`
//! queue.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};
use tracing_appender::non_blocking::WorkerGuard;

use crate::alerts::{AlertSink, AlertWriterMetrics};
use crate::config::AppConfig;
use crate::identity::Identity;
use crate::models::ecs::{
    AgentLifecycle, DuplicateInstanceInfo, EcsAlert, LifecycleActor, LifecycleKind,
};
use crate::models::{CanonicalEvent, EventFields};
use crate::runtime::logging::open_daily_appender;
use crate::runtime::telemetry::host_platform;
use crate::sensor::CanonicalEventHandler;
use crate::telemetry::{snapshot_path, PipelineProbes, TelemetrySnapshot, HEARTBEAT_FILE_NAME};
use crate::utils::query_process_identity;
use crate::vocab::{Platform, SensorAction};

/// Records whether the last run reached the end of its shutdown.
const RUN_STATE_FILE_NAME: &str = "run-state";
/// `running <pid> <start_time>` while a run is in progress.
const STATE_RUNNING: &str = "running";
const STATE_STOPPED: &str = "stopped";

/// Why the agent is stopping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// SIGINT, SIGTERM, SIGHUP, or Ctrl+C.
    Signal,
    /// The Windows service manager asked the service to stop.
    ServiceStop,
    /// A sensor or critical worker failed.
    SensorFailure,
}

impl StopReason {
    pub fn from_signal(signal: &str) -> Self {
        if signal == "service stop" {
            Self::ServiceStop
        } else {
            Self::Signal
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::ServiceStop => "service_stop",
            Self::SensorFailure => "sensor_failure",
        }
    }
}

/// Context describing why and by whom the agent is stopping.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopDetails {
    pub reason: StopReason,
    pub signal: Option<String>,
    pub stopped_by: Option<LifecycleActor>,
}

impl StopDetails {
    pub fn from_reason(reason: StopReason) -> Self {
        Self {
            reason,
            signal: None,
            stopped_by: None,
        }
    }

    pub(crate) fn from_trigger(trigger: &crate::runtime::sensors::ShutdownTrigger) -> Self {
        let reason = StopReason::from_signal(&trigger.label);
        let signal = (reason == StopReason::Signal).then(|| trigger.label.clone());
        Self {
            reason,
            signal,
            stopped_by: trigger.stopped_by.clone(),
        }
    }
}

/// One heartbeat line: identity and just enough to tell a live agent from a
/// struggling one. The full counters stay in `telemetry.json`.
#[derive(Serialize)]
struct HeartbeatLine<'a> {
    #[serde(rename = "@timestamp")]
    timestamp: String,
    #[serde(rename = "event.dataset")]
    dataset: &'static str,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    identity: Option<&'a Identity>,
    uptime_secs: u64,
    /// Total losses across channels, kernel/sensors, and webhook delivery.
    dropped_total: u64,
    /// Items shed by bounded pipeline channels (including `alert_writer`).
    channel_dropped: u64,
    /// Events lost in kernel buffers or platform sensors before channel ingress.
    sensor_dropped: u64,
    /// Alerts that failed external webhook delivery.
    delivery_dropped: u64,
}

fn heartbeat_line(identity: Option<&Identity>, snapshot: &TelemetrySnapshot) -> Option<String> {
    let line = HeartbeatLine {
        timestamp: now(),
        dataset: "edr.agent.heartbeat",
        identity,
        uptime_secs: snapshot.uptime_secs,
        dropped_total: snapshot.overall_dropped(),
        channel_dropped: snapshot.total_dropped(),
        sensor_dropped: snapshot.sensor_dropped(),
        delivery_dropped: snapshot.delivery_dropped(),
    };
    serde_json::to_string(&line).ok()
}

struct Heartbeat {
    handle: JoinHandle<()>,
    _guard: WorkerGuard,
}

/// Owns the heartbeat task and the run-state marker.
pub struct Lifecycle {
    alert_sink: AlertSink,
    platform: Platform,
    marker: Option<PathBuf>,
    heartbeat: Option<Heartbeat>,
}

impl Lifecycle {
    /// Report an unclean previous run, mark this one as running, and start the
    /// heartbeat. Call before the telemetry reporter overwrites the snapshot.
    ///
    /// Refuses to start when another live agent owns `run-state` unless
    /// `allow_duplicate` is true.
    pub fn start(
        cfg: &AppConfig,
        alert_sink: &AlertSink,
        identity: Arc<Identity>,
        alert_writer: AlertWriterMetrics,
        probes: PipelineProbes,
        allow_duplicate: bool,
    ) -> anyhow::Result<Self> {
        let platform = host_platform();
        let marker = cfg.agent.directory.join(RUN_STATE_FILE_NAME);

        let previous = read_state(&marker);
        let live_owner = previous.as_deref().and_then(live_marker_owner);
        let marker = if let Some(owner_pid) = live_owner {
            if !allow_duplicate {
                warn!(
                    running_pid = owner_pid,
                    marker = %marker.display(),
                    "Another agent instance is already running; refusing to start without --allow-duplicate"
                );
                anyhow::bail!(
                    "Another Rustinel agent instance (PID {owner_pid}) is already running; \
                     pass --allow-duplicate to run a second instance"
                );
            }
            // Another agent owns the marker (a console run beside the service,
            // for example). Reporting or rewriting it would be wrong either way.
            warn!(
                running_pid = owner_pid,
                marker = %marker.display(),
                "Another agent instance is running; continuing because --allow-duplicate was set; \
                 this run does not track its stop"
            );
            None
        } else {
            if let Some((previous_pid, _)) = previous.as_deref().and_then(running_process) {
                let last_snapshot_at =
                    TelemetrySnapshot::read_from(&snapshot_path(&cfg.logging.directory))
                        .map(|snapshot| snapshot.captured_at);
                warn!(
                    previous_pid = (previous_pid != 0).then_some(previous_pid),
                    last_snapshot_at = last_snapshot_at.as_deref(),
                    "The previous run did not stop cleanly"
                );
                alert_sink.write_ecs(&EcsAlert::agent_lifecycle(
                    platform,
                    now(),
                    AgentLifecycle {
                        kind: LifecycleKind::UncleanShutdown,
                        pid: Some(u64::from(std::process::id())),
                        reason: "no_clean_stop_marker",
                        signal: None,
                        previous_pid: (previous_pid != 0).then(|| u64::from(previous_pid)),
                        last_snapshot_at,
                        stopped_by: None,
                        duplicate: None,
                    },
                ));
            }
            let pid = std::process::id();
            let state = match query_process_identity(pid).and_then(|identity| identity.start_time) {
                Some(start_time) => format!("{STATE_RUNNING} {pid} {start_time}"),
                None => format!("{STATE_RUNNING} {pid}"),
            };
            match write_state(&marker, &state) {
                Ok(()) => Some(marker),
                Err(err) => {
                    warn!(
                        path = %marker.display(),
                        error = %err,
                        "Cannot record the run state; an unclean shutdown will not be reported next start"
                    );
                    None
                }
            }
        };

        let heartbeat = start_heartbeat(cfg, alert_sink, identity, alert_writer, probes);

        Ok(Self {
            alert_sink: alert_sink.clone(),
            platform,
            marker,
            heartbeat,
        })
    }

    /// A lifecycle that does nothing, for tests.
    #[cfg(test)]
    pub fn disabled(alert_sink: &AlertSink) -> Self {
        Self {
            alert_sink: alert_sink.clone(),
            platform: host_platform(),
            marker: None,
            heartbeat: None,
        }
    }

    /// Write the `stopping` alert. Call after the sensors have drained and
    /// before the sink closes.
    pub fn stopping(&self, stop: StopDetails) {
        write_stopping(&self.alert_sink, self.platform, stop);
    }

    /// Record that this run ended and said why, so the next start does not
    /// report it again. Used by the exits that skip the drain: their
    /// `stopping` alert is the report.
    pub fn mark_stopped(&self) {
        if let Some(marker) = &self.marker {
            if let Err(err) = write_state(marker, STATE_STOPPED) {
                warn!(path = %marker.display(), error = %err, "Cannot record the stop");
            }
        }
    }

    /// Stop the heartbeat and record a clean stop. The last thing shutdown does.
    pub async fn finish(self) {
        if let Some(heartbeat) = &self.heartbeat {
            heartbeat.handle.abort();
        }
        if let Some(heartbeat) = self.heartbeat {
            let _ = heartbeat.handle.await;
        }
        if let Some(marker) = &self.marker {
            if let Err(err) = write_state(marker, STATE_STOPPED) {
                warn!(path = %marker.display(), error = %err, "Cannot record the clean stop");
            }
        }
    }
}

/// The `stopping` alert for a path that exits without draining.
pub fn write_stopping(alert_sink: &AlertSink, platform: Platform, stop: StopDetails) {
    alert_sink.write_ecs(&EcsAlert::agent_lifecycle(
        platform,
        now(),
        AgentLifecycle {
            kind: LifecycleKind::Stopping,
            pid: Some(u64::from(std::process::id())),
            reason: stop.reason.as_str(),
            signal: stop.signal,
            previous_pid: None,
            last_snapshot_at: None,
            stopped_by: stop.stopped_by,
            duplicate: None,
        },
    ));
}

/// Watches live `ProcessCreation` events and raises
/// `agent::lifecycle::duplicate_instance` when another Rustinel agent instance
/// starts alongside this one — even if it uses a different configuration file.
pub(crate) struct DuplicateInstanceHandler {
    alert_sink: AlertSink,
    platform: Platform,
    self_pid: u32,
    self_exe: Option<PathBuf>,
    seen: Mutex<VecDeque<(u32, Option<u64>)>>,
}

const DUPLICATE_SEEN_CAPACITY: usize = 256;

impl DuplicateInstanceHandler {
    pub(crate) fn new(alert_sink: AlertSink, platform: Platform) -> Self {
        Self::with_identity(
            alert_sink,
            platform,
            std::process::id(),
            std::env::current_exe().ok(),
        )
    }

    pub(crate) fn with_identity(
        alert_sink: AlertSink,
        platform: Platform,
        self_pid: u32,
        self_exe: Option<PathBuf>,
    ) -> Self {
        Self {
            alert_sink,
            platform,
            self_pid,
            self_exe,
            seen: Mutex::new(VecDeque::new()),
        }
    }

    fn record_once(&self, key: (u32, Option<u64>)) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|err| err.into_inner());
        if seen.contains(&key) {
            return false;
        }
        if seen.len() >= DUPLICATE_SEEN_CAPACITY {
            seen.pop_front();
        }
        seen.push_back(key);
        true
    }
}

impl CanonicalEventHandler for DuplicateInstanceHandler {
    fn handle_event(&self, event: &CanonicalEvent) {
        if event.action != SensorAction::Start {
            return;
        }
        let EventFields::ProcessCreation(fields) = &event.normalized().fields else {
            return;
        };
        let Some(pid) = fields
            .process_id
            .as_deref()
            .and_then(|value| value.parse::<u32>().ok())
            .filter(|pid| *pid != 0 && *pid != self.self_pid)
        else {
            return;
        };

        let image = fields.image.as_deref().or_else(|| {
            fields
                .exec
                .as_ref()
                .and_then(|exec| exec.exec_path.as_deref())
        });
        let Some(image) = image else {
            return;
        };
        if !is_rustinel_executable(image, self.self_exe.as_deref()) {
            return;
        }

        let tokens_owned: Vec<String>;
        let args: Vec<&str> =
            if let Some(argv) = fields.exec.as_ref().and_then(|exec| exec.argv.as_deref()) {
                argv.iter().map(String::as_str).collect()
            } else if let Some(cmdline) = fields.command_line.as_deref() {
                tokens_owned = split_command_line(cmdline);
                tokens_owned.iter().map(String::as_str).collect()
            } else {
                return;
            };

        let Some(parsed) = parse_agent_run_invocation(&args) else {
            return;
        };

        let start_time = event.process_start_key.map(|key| key.start_time);
        if !self.record_once((pid, start_time)) {
            return;
        }

        let duplicate = DuplicateInstanceInfo {
            pid: Some(u64::from(pid)),
            executable: Some(image.to_string()),
            config_path: parsed.config_path,
            user: fields.user.clone(),
            command_line: fields.command_line.clone(),
        };
        warn!(
            duplicate_pid = pid,
            duplicate_executable = %image,
            duplicate_config_path = duplicate.config_path.as_deref(),
            duplicate_user = duplicate.user.as_deref(),
            "Another Rustinel agent instance started while this instance is running"
        );
        self.alert_sink.write_ecs(&EcsAlert::agent_lifecycle(
            self.platform,
            now(),
            AgentLifecycle {
                kind: LifecycleKind::DuplicateInstance,
                pid: None,
                reason: "another_instance_started",
                signal: None,
                previous_pid: None,
                last_snapshot_at: None,
                stopped_by: None,
                duplicate: Some(duplicate),
            },
        ));
    }
}

struct AgentRunInvocation {
    config_path: Option<String>,
}

fn is_rustinel_executable(image: &str, self_exe: Option<&Path>) -> bool {
    if let Some(own) = self_exe {
        if Path::new(image) == own {
            return true;
        }
    }
    let basename = image.rsplit(['/', '\\']).next().unwrap_or(image);
    basename.eq_ignore_ascii_case("rustinel") || basename.eq_ignore_ascii_case("rustinel.exe")
}

/// Returns `Some` when `argv` invokes Rustinel as a live detection agent
/// (`rustinel run ...` or bare `rustinel ...`), excluding informational flags
/// (`--help`, `--version`) and non-agent subcommands (`doctor`, `service`, etc.).
fn parse_agent_run_invocation(argv: &[&str]) -> Option<AgentRunInvocation> {
    if argv.is_empty() {
        return None;
    }
    let mut config_path: Option<String> = None;
    let mut subcommand: Option<&str> = None;
    let mut i = 1;
    while i < argv.len() {
        let arg = argv[i];
        match arg {
            "-h" | "--help" | "-V" | "--version" => return None,
            "--config" => {
                if let Some(value) = argv.get(i + 1) {
                    config_path = Some((*value).to_string());
                    i += 2;
                    continue;
                }
                return None;
            }
            "--log-level" => {
                i += 2;
                continue;
            }
            "--console" | "--no-console" | "--allow-duplicate" => {
                i += 1;
                continue;
            }
            _ if arg.starts_with("--config=") => {
                let value = &arg["--config=".len()..];
                if !value.is_empty() {
                    config_path = Some(value.to_string());
                }
                i += 1;
                continue;
            }
            _ if arg.starts_with("--log-level=") => {
                i += 1;
                continue;
            }
            _ if arg.starts_with('-') => {
                i += 1;
                continue;
            }
            _ => {
                if subcommand.is_none() {
                    subcommand = Some(arg);
                    if arg != "run" {
                        return None;
                    }
                }
                i += 1;
            }
        }
    }

    match subcommand {
        None | Some("run") => Some(AgentRunInvocation { config_path }),
        Some(_) => None,
    }
}

fn split_command_line(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some('"') if ch == '\\' => {
                if let Some(next) = chars.peek().copied() {
                    if next == '"' || next == '\\' {
                        current.push(chars.next().unwrap());
                        continue;
                    }
                }
                current.push(ch);
            }
            Some(_) => current.push(ch),
            None => match ch {
                '\'' | '"' => quote = Some(ch),
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                _ => current.push(ch),
            },
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn start_heartbeat(
    cfg: &AppConfig,
    alert_sink: &AlertSink,
    identity: Arc<Identity>,
    alert_writer: AlertWriterMetrics,
    probes: PipelineProbes,
) -> Option<Heartbeat> {
    let appender = match open_daily_appender(
        "heartbeat",
        &cfg.logging.directory,
        HEARTBEAT_FILE_NAME,
        cfg.security.log_group(),
    ) {
        Ok(appender) => appender,
        Err(err) => {
            warn!(error = %format!("{err:#}"), "Heartbeat unavailable");
            return None;
        }
    };
    // Its own writer thread: the heartbeat never waits behind alert output.
    let (mut writer, guard) = tracing_appender::non_blocking(appender);
    let interval =
        Duration::from_secs(cfg.telemetry.snapshot_interval_secs).max(Duration::from_secs(1));
    let webhooks = cfg
        .heartbeat
        .webhooks
        .then(|| alert_sink.webhooks().cloned())
        .flatten();

    info!(
        interval_secs = interval.as_secs(),
        webhooks = webhooks.is_some(),
        "Writing heartbeat"
    );
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // The first tick is immediate, so a start is visible at once.
            ticker.tick().await;
            let snapshot = TelemetrySnapshot::capture_with_alert_writer(&alert_writer, &probes);
            let Some(mut line) = heartbeat_line(Some(&identity), &snapshot) else {
                continue;
            };
            if let Some(webhooks) = &webhooks {
                webhooks.dispatch(line.as_bytes());
            }
            line.push('\n');
            if let Err(err) = writer.write_all(line.as_bytes()) {
                debug!(error = %err, "Failed to write heartbeat");
            }
        }
    });
    Some(Heartbeat {
        handle,
        _guard: guard,
    })
}

/// Accept markers written before process birth times were recorded as well.
fn running_process(state: &str) -> Option<(u32, Option<u64>)> {
    let mut fields = state.split_whitespace();
    if fields.next()? != STATE_RUNNING {
        return None;
    }
    let pid = fields
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let start_time = fields.next().and_then(|value| value.parse().ok());
    Some((pid, start_time))
}

fn live_marker_owner(state: &str) -> Option<u32> {
    let (pid, start_time) = running_process(state)?;
    if pid == 0 || pid == std::process::id() {
        return None;
    }
    let current = query_process_identity(pid)?;
    let alive = match start_time {
        Some(expected) => current.start_time == Some(expected),
        // An old marker has no birth time. Only preserve it if its PID still
        // names this executable, rather than any process that reused the PID.
        None => {
            query_process_identity(std::process::id()).is_some_and(|own| own.image == current.image)
        }
    };
    alive.then_some(pid)
}

fn read_state(path: &Path) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|state| state.trim().to_string())
}

fn write_state(path: &Path, state: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, format!("{state}\n"))?;
    let _ = crate::utils::fs::restrict_file_permissions(path);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[derive(Clone)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn alerts_written(f: impl FnOnce(&AlertSink)) -> Vec<serde_json::Value> {
        let output = SharedWriter(Arc::new(Mutex::new(Vec::new())));
        let (writer, guard) = tracing_appender::non_blocking::NonBlockingBuilder::default()
            .lossy(false)
            .finish(output.clone());
        let sink = AlertSink::new(writer);
        f(&sink);
        drop(sink);
        drop(guard);
        let text = String::from_utf8(output.0.lock().unwrap().clone()).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    #[test]
    fn stop_reasons_map_from_the_shutdown_signal() {
        assert_eq!(
            StopReason::from_signal("service stop"),
            StopReason::ServiceStop
        );
        assert_eq!(StopReason::from_signal("SIGTERM"), StopReason::Signal);
        assert_eq!(StopReason::from_signal("Ctrl+C"), StopReason::Signal);
    }

    #[test]
    fn stopping_alert_carries_reason_pid_actor_and_severity() {
        let alerts = alerts_written(|sink| {
            write_stopping(
                sink,
                Platform::Linux,
                StopDetails {
                    reason: StopReason::Signal,
                    signal: Some("SIGTERM".to_string()),
                    stopped_by: Some(LifecycleActor {
                        pid: Some(4242),
                        executable: Some("/usr/bin/kill".to_string()),
                        user: Some("root".to_string()),
                        uid: Some("0".to_string()),
                        logon_id: Some("1000".to_string()),
                    }),
                },
            );
            write_stopping(
                sink,
                Platform::Linux,
                StopDetails::from_reason(StopReason::SensorFailure),
            );
        });
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0]["rule.name"], "agent::lifecycle::stopping");
        assert_eq!(alerts[0]["edr.rule.engine"], "Agent");
        assert_eq!(alerts[0]["event.dataset"], "edr.agent");
        assert_eq!(alerts[0]["process.pid"], u64::from(std::process::id()));
        assert_eq!(alerts[0]["edr.agent.lifecycle.reason"], "signal");
        assert_eq!(alerts[0]["edr.agent.lifecycle.signal"], "SIGTERM");
        assert_eq!(alerts[0]["edr.agent.lifecycle.stopped_by.pid"], 4242);
        assert_eq!(
            alerts[0]["edr.agent.lifecycle.stopped_by.executable"],
            "/usr/bin/kill"
        );
        assert_eq!(alerts[0]["edr.agent.lifecycle.stopped_by.user"], "root");
        assert_eq!(alerts[0]["edr.agent.lifecycle.stopped_by.uid"], "0");
        assert_eq!(alerts[0]["edr.agent.lifecycle.stopped_by.logon_id"], "1000");
        assert_eq!(alerts[0]["user.name"], "root");
        assert_eq!(alerts[0]["user.id"], "0");
        assert_eq!(alerts[0]["edr.rule.severity"], "Low");
        assert_eq!(alerts[1]["process.pid"], u64::from(std::process::id()));
        assert_eq!(alerts[1]["edr.agent.lifecycle.reason"], "sensor_failure");
        assert_eq!(alerts[1]["edr.rule.severity"], "High");
        assert!(alerts[1]
            .get("edr.agent.lifecycle.stopped_by.pid")
            .is_none());
    }

    #[tokio::test]
    async fn unclean_shutdown_is_reported_only_when_the_marker_says_running() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default();
        cfg.agent.directory = temp.path().join("state");
        cfg.logging.directory = temp.path().join("logs");
        cfg.telemetry.enabled = false;
        let identity = Arc::new(Identity::resolve(&cfg.agent.directory));
        let probes = PipelineProbes::default();

        let run = |expect_alerts: usize| {
            let alerts = alerts_written(|sink| {
                let lifecycle = Lifecycle::start(
                    &cfg,
                    sink,
                    identity.clone(),
                    sink.writer_metrics(),
                    probes.clone(),
                    false,
                )
                .unwrap();
                drop(lifecycle);
            });
            assert_eq!(alerts.len(), expect_alerts, "{alerts:?}");
            alerts
        };

        // First ever run: no marker, nothing to report.
        run(0);
        // Killed: the marker still says running.
        let alerts = run(1);
        assert_eq!(alerts[0]["rule.name"], "agent::lifecycle::unclean_shutdown");
        assert_eq!(alerts[0]["edr.rule.severity"], "High");
        assert_eq!(alerts[0]["process.pid"], u64::from(std::process::id()));
        assert_eq!(
            alerts[0]["edr.agent.lifecycle.previous_pid"],
            u64::from(std::process::id())
        );

        // A clean stop clears it.
        let marker = cfg.agent.directory.join(RUN_STATE_FILE_NAME);
        let mut finished = None;
        alerts_written(|sink| {
            finished = Some(
                Lifecycle::start(
                    &cfg,
                    sink,
                    identity.clone(),
                    sink.writer_metrics(),
                    probes.clone(),
                    false,
                )
                .unwrap(),
            );
        });
        assert!(read_state(&marker).unwrap().starts_with(STATE_RUNNING));
        finished.unwrap().finish().await;
        assert_eq!(read_state(&marker).as_deref(), Some(STATE_STOPPED));
        run(0);
    }

    #[test]
    fn marker_owner_child() {
        if std::env::var_os("RUSTINEL_MARKER_OWNER_CHILD").is_some() {
            // Hold this process lifetime until the parent closes its stdin.
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut Vec::new()).unwrap();
        }
    }

    fn spawn_marker_owner() -> std::process::Child {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "runtime::lifecycle::tests::marker_owner_child"])
            .env("RUSTINEL_MARKER_OWNER_CHILD", "1")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap()
    }

    #[tokio::test]
    async fn a_live_foreign_marker_is_neither_reported_nor_overwritten() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default();
        cfg.agent.directory = temp.path().join("state");
        cfg.logging.directory = temp.path().join("logs");
        let identity = Arc::new(Identity::resolve(&cfg.agent.directory));
        let marker = cfg.agent.directory.join(RUN_STATE_FILE_NAME);
        let mut child = spawn_marker_owner();
        let pid = child.id();
        let start_time = query_process_identity(pid).unwrap().start_time.unwrap();
        // Both a new marker and a legacy marker preserve the live agent:
        // default startup refuses to start, and --allow-duplicate proceeds
        // without overwriting the marker or emitting a duplicate alert.
        for state in [
            format!("running {pid} {start_time}"),
            format!("running {pid}"),
        ] {
            write_state(&marker, &state).unwrap();
            let alerts = alerts_written(|sink| {
                let err = Lifecycle::start(
                    &cfg,
                    sink,
                    identity.clone(),
                    sink.writer_metrics(),
                    PipelineProbes::default(),
                    false,
                )
                .err()
                .expect("second instance without --allow-duplicate must fail");
                assert!(err.to_string().contains("--allow-duplicate"), "{err:#}");
            });
            assert!(alerts.is_empty(), "{alerts:?}");
            assert_eq!(read_state(&marker).as_deref(), Some(state.as_str()));

            let alerts = alerts_written(|sink| {
                let lifecycle = Lifecycle::start(
                    &cfg,
                    sink,
                    identity.clone(),
                    sink.writer_metrics(),
                    PipelineProbes::default(),
                    true,
                )
                .expect("second instance with --allow-duplicate should start");
                assert!(lifecycle.marker.is_none());
            });
            assert!(alerts.is_empty(), "{alerts:?}");
            assert_eq!(read_state(&marker).as_deref(), Some(state.as_str()));
        }
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }

    #[tokio::test]
    async fn reused_live_pid_and_old_markers_are_reported_and_rewritten() {
        let mut child = spawn_marker_owner();
        let pid = child.id();
        let start_time = query_process_identity(pid).unwrap().start_time.unwrap();
        for state in [
            format!("running {pid} {}", start_time + 1),
            format!("running {}", u32::MAX),
            "running".to_string(),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let mut cfg = AppConfig::default();
            cfg.agent.directory = temp.path().join("state");
            cfg.logging.directory = temp.path().join("logs");
            let identity = Arc::new(Identity::resolve(&cfg.agent.directory));
            let marker = cfg.agent.directory.join(RUN_STATE_FILE_NAME);
            write_state(&marker, &state).unwrap();

            let alerts = alerts_written(|sink| {
                let lifecycle = Lifecycle::start(
                    &cfg,
                    sink,
                    identity.clone(),
                    sink.writer_metrics(),
                    PipelineProbes::default(),
                    false,
                )
                .unwrap();
                assert!(lifecycle.marker.is_some());
            });
            assert_eq!(alerts.len(), 1, "{state}: {alerts:?}");
            assert_eq!(alerts[0]["rule.name"], "agent::lifecycle::unclean_shutdown");
            let rewritten = read_state(&marker).unwrap();
            let (owner, birth) = running_process(&rewritten).unwrap();
            assert_eq!(owner, std::process::id());
            assert_eq!(birth, query_process_identity(owner).unwrap().start_time);
            // A clean stop prevents a second unclean-shutdown report.
            write_state(&marker, STATE_STOPPED).unwrap();
            let alerts = alerts_written(|sink| {
                Lifecycle::start(
                    &cfg,
                    sink,
                    identity.clone(),
                    sink.writer_metrics(),
                    PipelineProbes::default(),
                    false,
                )
                .unwrap()
                .mark_stopped();
            });
            assert!(alerts.is_empty());
        }
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
    }

    #[test]
    fn running_marker_parser_accepts_legacy_and_birth_time_formats() {
        assert_eq!(running_process("running 42 1234"), Some((42, Some(1234))));
        assert_eq!(running_process("running 42"), Some((42, None)));
        assert_eq!(running_process("running"), Some((0, None)));
        assert_eq!(running_process("runningaway 42"), None);
        assert_eq!(running_process("stopped"), None);
    }

    #[tokio::test]
    async fn an_exit_that_reported_itself_is_not_reported_again() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = AppConfig::default();
        cfg.agent.directory = temp.path().join("state");
        cfg.logging.directory = temp.path().join("logs");
        let identity = Arc::new(Identity::resolve(&cfg.agent.directory));
        let start = |sink: &AlertSink| {
            Lifecycle::start(
                &cfg,
                sink,
                identity.clone(),
                sink.writer_metrics(),
                PipelineProbes::default(),
                false,
            )
            .unwrap()
        };
        alerts_written(|sink| start(sink).mark_stopped());
        let alerts = alerts_written(|sink| drop(start(sink)));
        assert!(alerts.is_empty(), "{alerts:?}");
    }

    #[test]
    fn heartbeat_line_has_identity_and_snapshot() {
        let identity = Identity {
            host_id: None,
            host_name: Some("host-a".into()),
            agent_id: None,
            agent_type: "rustinel",
            agent_version: "9.9.9",
        };
        let snapshot = TelemetrySnapshot::capture(&PipelineProbes::default());
        let line = heartbeat_line(Some(&identity), &snapshot).unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert!(!line.contains('\n'));
        assert_eq!(value["host.name"], "host-a");
        assert_eq!(value["agent.version"], "9.9.9");
        assert!(value["@timestamp"].is_string());
        assert!(value["uptime_secs"].is_u64());
        assert!(value["dropped_total"].is_u64());
        assert!(value.get("telemetry").is_none(), "{line}");
        assert!(line.len() < 400, "{line}");
    }

    #[test]
    fn duplicate_instance_handler_alerts_once_for_second_agent_and_ignores_other_commands() {
        use crate::models::{EventCategory, NormalizedEvent, ProcessCreationFields};
        use crate::vocab::ProcessStartKey;

        let make_exec = |pid: u32, image: &str, cmd: &str, argv: Option<Vec<&str>>, user: &str| {
            let mut fields = ProcessCreationFields {
                hashes: None,
                imphash: None,
                container: Default::default(),
                linux_identity: Default::default(),
                cgroup_id: None,
                exec: None,
                parent_process_id_derived: false,
                windows: None,
                image: Some(image.to_string()),
                image_source: None,
                image_truncated: None,
                command_line: Some(cmd.to_string()),
                process_id: Some(pid.to_string()),
                process_start_time: None,
                parent_process_id: None,
                parent_image: None,
                parent_command_line: None,
                ancestry: None,
                parent_user: None,
                current_directory: None,
                integrity_level: None,
                logon_id: None,
                user: Some(user.to_string()),
                original_file_name: None,
                product: None,
                description: None,
                company: None,
                file_version: None,
                target_image: None,
            };
            if let Some(argv) = argv {
                fields.exec = Some(Box::new(crate::models::ExecMetadata {
                    argv: Some(argv.into_iter().map(str::to_string).collect()),
                    ..Default::default()
                }));
            }
            CanonicalEvent::new(
                NormalizedEvent {
                    timestamp: now(),
                    source_seq: None,
                    ingest_seq: 1,
                    platform: Platform::Linux,
                    provider: "ebpf".to_string(),
                    category: EventCategory::Process,
                    event_id: 1,
                    event_id_string: "1".to_string(),
                    opcode: 1,
                    fields: EventFields::ProcessCreation(fields),
                    provenance: Default::default(),
                    process_name: Some("rustinel".to_string()),
                    process_context: None,
                },
                SensorAction::Start,
                Some(pid),
                Some(ProcessStartKey {
                    pid,
                    start_time: 99,
                }),
                None,
            )
        };

        let alerts = alerts_written(|sink| {
            let handler = DuplicateInstanceHandler::with_identity(
                sink.clone(),
                Platform::Linux,
                1000,
                Some(PathBuf::from("/usr/local/bin/rustinel")),
            );

            // Own PID is ignored.
            handler.handle_event(&make_exec(
                1000,
                "/usr/local/bin/rustinel",
                "/usr/local/bin/rustinel run",
                None,
                "root",
            ));
            // Non-agent subcommands and help/version are ignored.
            handler.handle_event(&make_exec(
                1001,
                "/usr/local/bin/rustinel",
                "/usr/local/bin/rustinel doctor --json",
                None,
                "root",
            ));
            handler.handle_event(&make_exec(
                1002,
                "/usr/local/bin/rustinel",
                "/usr/local/bin/rustinel service status",
                None,
                "root",
            ));
            handler.handle_event(&make_exec(
                1003,
                "/usr/local/bin/rustinel",
                "/usr/local/bin/rustinel run --help",
                None,
                "root",
            ));
            // Unrelated binary is ignored.
            handler.handle_event(&make_exec(
                1004,
                "/usr/bin/bash",
                "/usr/bin/bash -c rustinel",
                None,
                "root",
            ));
            // Second agent instance with a custom config alerts once even if
            // routed twice (e.g., deferred artifact pass).
            let duplicate = make_exec(
                2000,
                "/tmp/rustinel",
                "/tmp/rustinel run --config /tmp/alt.toml",
                Some(vec!["/tmp/rustinel", "run", "--config", "/tmp/alt.toml"]),
                "root",
            );
            handler.handle_event(&duplicate);
            handler.handle_event(&duplicate);
        });

        assert_eq!(alerts.len(), 1, "{alerts:?}");
        assert_eq!(
            alerts[0]["rule.name"],
            "agent::lifecycle::duplicate_instance"
        );
        assert_eq!(alerts[0]["edr.rule.engine"], "Agent");
        assert_eq!(alerts[0]["edr.rule.severity"], "Medium");
        assert_eq!(alerts[0]["event.action"], "agent-duplicate-instance");
        assert_eq!(
            alerts[0]["edr.agent.lifecycle.reason"],
            "another_instance_started"
        );
        assert_eq!(alerts[0]["edr.agent.lifecycle.duplicate.pid"], 2000);
        assert_eq!(
            alerts[0]["edr.agent.lifecycle.duplicate.executable"],
            "/tmp/rustinel"
        );
        assert_eq!(
            alerts[0]["edr.agent.lifecycle.duplicate.config_path"],
            "/tmp/alt.toml"
        );
        assert_eq!(alerts[0]["edr.agent.lifecycle.duplicate.user"], "root");
        assert_eq!(alerts[0]["process.pid"], 2000);
        assert_eq!(alerts[0]["process.executable"], "/tmp/rustinel");
        assert_eq!(alerts[0]["user.name"], "root");
    }

    #[test]
    fn agent_run_invocation_parser_extracts_config_and_rejects_other_subcommands() {
        let parsed = parse_agent_run_invocation(&["rustinel", "run"]).unwrap();
        assert_eq!(parsed.config_path, None);

        let parsed =
            parse_agent_run_invocation(&["rustinel", "--config", "/etc/r.toml", "run"]).unwrap();
        assert_eq!(parsed.config_path.as_deref(), Some("/etc/r.toml"));

        let parsed =
            parse_agent_run_invocation(&["rustinel", "run", "--config=/tmp/evil.toml"]).unwrap();
        assert_eq!(parsed.config_path.as_deref(), Some("/tmp/evil.toml"));

        let parsed = parse_agent_run_invocation(&["rustinel"]).unwrap();
        assert_eq!(parsed.config_path, None);

        assert!(parse_agent_run_invocation(&["rustinel", "doctor"]).is_none());
        assert!(parse_agent_run_invocation(&["rustinel", "capture"]).is_none());
        assert!(parse_agent_run_invocation(&["rustinel", "--version"]).is_none());
        assert!(parse_agent_run_invocation(&["rustinel", "run", "--help"]).is_none());
    }
}
