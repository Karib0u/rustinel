//! Shared configuration overrides, logging, and startup reporting.

use std::path::PathBuf;
use std::sync::Arc;

use tokio::task::JoinHandle;
use tracing::info;
use tracing_appender::non_blocking::WorkerGuard;

use crate::alerts::dedup::{spawn_flush_worker, Deduplicator};
use crate::alerts::{AlertSink, WebhookDispatcher};
use crate::config;
use crate::runtime::lifecycle::Lifecycle;
use crate::runtime::logging::{init_logging, log_startup_banner, TARGET_CONSOLE};
use crate::runtime::telemetry::{SensorLossAlerter, TelemetryReporter};

pub(super) fn load_config(
    console_output_override: Option<bool>,
    log_level_override: Option<String>,
    config_path: Option<PathBuf>,
) -> anyhow::Result<(config::AppConfig, Option<PathBuf>)> {
    let resolved_config_path = config::AppConfig::resolve_config_path(config_path.clone());
    let mut cfg = match config::AppConfig::from_config_path(config_path) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Failed to load configuration: {}", err);
            eprintln!("Hint: run rustinel doctor --config <path> to inspect configuration and runtime prerequisites.");
            let context = if cfg!(windows) {
                "Failed to load configuration"
            } else {
                "configuration error"
            };
            return Err(anyhow::anyhow!("{}: {}", context, err));
        }
    };
    if let Some(console_output) = console_output_override {
        cfg.logging.console_output = console_output;
    }
    if let Some(level) = log_level_override {
        if !level.trim().is_empty() {
            cfg.logging.level = level;
        }
    }

    Ok((cfg, resolved_config_path))
}

pub(super) struct RuntimeLogging {
    pub alert_sink: AlertSink,
    pub dedup_worker_handle: Option<JoinHandle<()>>,
    pub telemetry_reporter: Option<TelemetryReporter>,
    pub loss_alerter: Option<SensorLossAlerter>,
    pub lifecycle: Lifecycle,
    /// Where the pipeline attaches the stores the telemetry snapshot reads.
    pub probes: crate::telemetry::PipelineProbes,
    // Kept in the platform runtime until its final shutdown messages are written.
    pub _guards: (WorkerGuard, WorkerGuard),
}

impl RuntimeLogging {
    pub fn start(
        cfg: &config::AppConfig,
        runtime_label: &str,
        config_path: Option<&std::path::Path>,
        allow_duplicate: bool,
    ) -> anyhow::Result<Self> {
        let probes = crate::telemetry::PipelineProbes::default();
        let (app_guard, alert_guard, mut alert_sink) = init_logging(cfg)?;
        let _guards = (app_guard, alert_guard);

        // 2.0 Host and agent identity, resolved once for every alert.
        let identity = Arc::new(crate::identity::Identity::resolve(&cfg.agent.directory));
        alert_sink = alert_sink.with_identity(Arc::clone(&identity));

        // 2a. Webhook destinations, attached before the dedup worker takes its
        // copy of the sink so rollups are delivered as well.
        if !cfg.alerts.webhook.is_empty() {
            let webhooks = WebhookDispatcher::start(&cfg.alerts.webhook)?;
            probes.attach_webhooks(&webhooks.counters());
            alert_sink = alert_sink.with_webhooks(Arc::new(webhooks));
        }

        // 2b. Alert deduplication
        let dedup_worker_handle = if cfg.dedup.enabled {
            let dedup = Arc::new(Deduplicator::new(
                cfg.dedup.window_secs,
                cfg.dedup.max_entries,
            ));
            let tick = std::time::Duration::from_secs(cfg.dedup.window_secs.max(1));
            let handle = spawn_flush_worker(Arc::clone(&dedup), alert_sink.clone(), tick);
            alert_sink = alert_sink.with_deduplicator(dedup);
            Some(handle)
        } else {
            None
        };

        log_startup_banner(runtime_label);
        match config_path {
            Some(path) => info!(target: TARGET_CONSOLE, "Config: {}", path.display()),
            None => info!(target: TARGET_CONSOLE, "Config: built-in defaults"),
        }
        info!(target: TARGET_CONSOLE, "Logs: {}", cfg.logging.directory.display());
        info!(target: TARGET_CONSOLE, "Alerts: {}", cfg.alerts.directory.display());

        // 2c. Unclean-shutdown alert, run marker and heartbeat. Before the
        // reporter below, which overwrites the snapshot the alert cites.
        let lifecycle = Lifecycle::start(
            cfg,
            &alert_sink,
            identity,
            alert_sink.writer_metrics(),
            probes.clone(),
            allow_duplicate,
        )?;

        // 2d. Pipeline drop counters, published for `rustinel doctor`
        let telemetry_reporter = TelemetryReporter::start(cfg, &alert_sink, probes.clone());

        // 2e. Operational alert when sensor events were dropped
        let loss_alerter = SensorLossAlerter::start(cfg, &alert_sink, probes.clone());

        Ok(Self {
            alert_sink,
            dedup_worker_handle,
            telemetry_reporter,
            loss_alerter,
            lifecycle,
            probes,
            _guards,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_fails_when_alert_file_cannot_be_opened() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = config::AppConfig::default();
        cfg.logging.directory = temp.path().join("logs");
        cfg.alerts.directory = temp.path().join("alerts");
        std::fs::create_dir(&cfg.alerts.directory).unwrap();
        let today = chrono::Utc::now().date_naive();
        std::fs::create_dir(
            cfg.alerts
                .directory
                .join(format!("{}.{today}", cfg.alerts.filename)),
        )
        .unwrap();

        let error = RuntimeLogging::start(&cfg, "test", None, false)
            .err()
            .unwrap();
        assert!(error.to_string().contains("failed to open alerts log file"));
    }
}
