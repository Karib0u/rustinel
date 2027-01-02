//! Offline detection over a behavioral recording.
//!
//! Replay is the detection-development loop: capture a behavior once, then edit
//! rules or configuration and evaluate the same event stream again and again,
//! without re-running the sample and without an endpoint. It needs no sensor, no
//! elevated privileges, and no particular operating system — a Windows recording
//! replays on Linux and the other way round, because the events it holds are
//! already normalized.
//!
//! What replay is not is a second detection implementation. It loads the
//! configured detectors and hands each recorded event to the same
//! [`EventDetectors`] service the live pipeline uses, in the recorded order and
//! as fast as the host will read the file. What it deliberately leaves out is
//! everything a recording cannot support or a lab must not do:
//!
//! - YARA and hash IOC checks, which need the file behind the event. A recording
//!   holds events, not artifacts, so these are reported as skipped rather than
//!   attempted against paths that may not exist on the replay host.
//! - `Hashes` and `Imphash`, for the same reason. Rules that select on them
//!   are still evaluated once per event, exactly as the live deferred pass
//!   evaluates an event whose artifact could not be resolved.
//! - Active response, unconditionally, whatever the supplied configuration says.
//!   Replaying a recording must never act on the machine doing the replaying.
//! - Alert deduplication, so every match is reported. Suppressing repeats is
//!   right for an operator watching alerts and wrong for someone counting what a
//!   rule matched.
//! - Hot reload. The detector set is loaded once, because a finite replay that
//!   changed rules halfway through would not be reproducible.
//! - Alert-only process-context enrichment, which needs the live process cache.
//!
//! A `pcap` or `pcapng` file replays the same way. [`crate::netinspect`] turns
//! its TLS and SSH handshakes, HTTP hosts, and DNS messages into events, and
//! nothing else in it is evaluated.
//!
//! Results never reach the live alert log; see [`output`].

mod capture_file;
pub mod crypto_report;
mod output;
mod recording;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context};

use crate::config::AppConfig;
use crate::engine::{Engine, EventDetectors};
use crate::ioc::IocEngine;
use crate::models::ecs::ReplayProvenance;
use crate::models::{CanonicalEvent, DetectionEngine};
use crate::utils::fs::{
    create_new_output_file, path_is_occupied, restrict_file_permissions, same_file,
};
use crate::vocab::Platform;

use capture_file::CaptureFile;
pub use output::Format;
pub use recording::Recording;

/// Arguments accepted by `rustinel replay`.
#[derive(Debug, Clone, Default)]
pub struct ReplayOptions {
    /// Recording payload to replay, whose manifest sidecar is found next to it,
    /// or a `pcap` or `pcapng` file.
    pub recording: PathBuf,
    /// Explicit configuration file path, selecting a detector set to compare
    /// against the configured one.
    pub config_path: Option<PathBuf>,
    /// Write ECS NDJSON here instead of a console alert list.
    pub output: Option<PathBuf>,
    /// Override for `logging.level`.
    pub log_level: Option<String>,
}

/// What a replay found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayReport {
    /// Recorded events evaluated.
    pub events: u64,
    /// Alerts reported, with no deduplication applied.
    pub alerts: u64,
    /// Alerts from the Sigma engine.
    pub sigma_alerts: u64,
    /// Alerts from the inline IOC checks.
    pub ioc_alerts: u64,
    /// Alerts from the Suricata-lite engine.
    pub suricata_alerts: u64,
}

/// What a replay reads its events from.
enum Input {
    Recording(Box<Recording>),
    CaptureFile(CaptureFile),
}

impl Input {
    fn open(path: &Path) -> anyhow::Result<Self> {
        if CaptureFile::recognizes(path) {
            CaptureFile::open(path).map(Self::CaptureFile)
        } else {
            Recording::open(path).map(Box::new).map(Self::Recording)
        }
    }

    /// The files this input reads, which an output must not alias.
    fn paths(&self) -> Vec<&Path> {
        match self {
            Self::Recording(recording) => vec![recording.payload_path(), recording.manifest_path()],
            Self::CaptureFile(capture) => vec![capture.path()],
        }
    }
}

/// A prepared replay: a verified recording and the detectors to evaluate it
/// against, both fixed for the whole run.
pub struct Replay {
    input: Input,
    platform: Platform,
    detectors: EventDetectors,
    /// The effective detector configuration, reported so a result set can be
    /// attributed to the rules that produced it.
    configuration: Vec<String>,
}

impl Replay {
    /// Load the configuration and detectors for a recording, verifying the
    /// recording before anything expensive happens.
    pub fn prepare(options: &ReplayOptions) -> anyhow::Result<Self> {
        Self::prepare_with_config(options, load_config(options)?)
    }

    /// Prepare against an already-loaded configuration, so a caller that needed
    /// the configuration first — to set up logging, say — does not load it twice.
    pub fn prepare_with_config(options: &ReplayOptions, config: AppConfig) -> anyhow::Result<Self> {
        let input = Input::open(&options.recording)?;

        if let Some(output) = options.output.as_deref() {
            ensure_output_is_not_the_alert_log(&config, output)?;
            ensure_output_is_new(&input.paths(), output)?;
        }

        // The recording carries its own platform, so Sigma logsource routing
        // follows the endpoint that was recorded rather than the host replaying
        // it. This is what lets a Windows recording be replayed anywhere.
        // A capture file does not name one, so it takes this host's.
        let platform = match &input {
            Input::Recording(recording) => recording.manifest().platform,
            Input::CaptureFile(_) => capture_file::host_platform(),
        };
        let mut sigma =
            Engine::new_for_platform_with_match_debug(platform, config.alerts.match_debug)
                .with_sigma_match_mode(config.scanner.sigma_match_mode)
                .with_network_inspection(
                    config.network_inspection.enabled || matches!(input, Input::CaptureFile(_)),
                );

        let mut configuration = Vec::new();

        if config.scanner.sigma_enabled {
            sigma
                .load_rule_dirs_with_trust(
                    &config.scanner.sigma_rules_path,
                    &config.scanner.sigma_local_rules_paths,
                    config.security.rules(),
                )
                .with_context(|| {
                    format!(
                        "failed to load Sigma rules from {}",
                        config.scanner.sigma_rules_path.display()
                    )
                })?;
            let stats = sigma.stats();
            configuration.push(format!(
                "  sigma      {} rules for {} from {}",
                stats.total_rules,
                platform.as_str(),
                config.scanner.sigma_rules_path.display(),
            ));
            if !stats.unsupported_rules.is_empty() {
                configuration.push(format!(
                    "             {} rule documents were dropped as unresolved or untargeted",
                    stats.unsupported_rules.len()
                ));
            }
            if stats.deferred_pass_rules > 0 {
                configuration.push(format!(
                    "             {} rules select on Hashes or Imphash, which a recording does not carry; they match only through their other selections",
                    stats.deferred_pass_rules
                ));
            }
        } else {
            configuration.push("  sigma      disabled by configuration".to_string());
        }

        let ioc = IocEngine::load(&config.ioc);
        if config.ioc.enabled {
            let stats = ioc.stats();
            let inline =
                stats.ip + stats.cidr + stats.domain_exact + stats.domain_suffix + stats.path_regex;
            configuration.push(format!(
                "  ioc        {inline} inline indicators (IP, domain, and path)"
            ));
        } else {
            configuration.push("  ioc        disabled by configuration".to_string());
        }

        let suricata = if config.scanner.suricata_enabled {
            let engine = crate::suricata::load_rules(
                &config.scanner.suricata_rules_path,
                &config.scanner.suricata_home_net,
                true,
            )
            .with_context(|| {
                format!(
                    "failed to load Suricata rules from {}",
                    config.scanner.suricata_rules_path.display()
                )
            })?;
            let r = engine.report();
            configuration.push(format!(
                "  suricata   {} active / {} total rules from {}",
                r.active_rules,
                r.total_rules,
                config.scanner.suricata_rules_path.display(),
            ));
            engine
        } else {
            crate::suricata::SuricataEngine::disabled()
        };

        if matches!(input, Input::CaptureFile(_)) {
            configuration.push(
                "  events     TLS and SSH handshakes, HTTP/1.x hosts, and DNS over UDP; nothing else is read"
                    .to_string(),
            );
        }
        configuration.push(
            "  skipped    YARA and hash IOC checks; a recording holds events, not file artifacts"
                .to_string(),
        );
        configuration
            .push("  response   disabled; replay never acts on the host it runs on".to_string());
        configuration.push("  dedup      disabled; every detector match is reported".to_string());

        Ok(Self {
            input,
            platform,
            detectors: EventDetectors::new(Arc::new(sigma), Arc::new(ioc))
                .with_suricata(Arc::new(suricata)),
            configuration,
        })
    }

    /// The platform whose Sigma logsources apply.
    pub fn platform(&self) -> Platform {
        self.platform
    }

    /// The effective detector configuration, one report line per entry.
    pub fn configuration(&self) -> &[String] {
        &self.configuration
    }

    /// Evaluate the whole recording, writing results as they are found.
    ///
    /// Events are processed sequentially, in recorded order, with no wall-clock
    /// delay between them. Their original timestamps travel into the alerts
    /// unchanged.
    pub fn run(&self, format: Format, stream: &mut dyn Write) -> anyhow::Result<ReplayReport> {
        let mut writer = output::ReplayWriter::new(format, stream, self.provenance());
        writer.header(&self.header())?;

        let mut report = ReplayReport::default();
        let mut notes = Vec::new();
        match &self.input {
            Input::Recording(recording) => {
                for event in recording.events()? {
                    self.evaluate(&event?, &mut report, &mut writer)?;
                }
            }
            Input::CaptureFile(capture) => {
                notes = capture.replay(self.platform, |event| {
                    self.evaluate(&event, &mut report, &mut writer)
                })?;
            }
        }

        notes.extend(summary_lines(&report));
        writer.summary(&notes)?;
        writer.flush()?;
        Ok(report)
    }

    fn evaluate(
        &self,
        event: &CanonicalEvent,
        report: &mut ReplayReport,
        writer: &mut output::ReplayWriter<'_>,
    ) -> anyhow::Result<()> {
        report.events += 1;
        for alert in self.detectors.evaluate(event) {
            report.alerts += 1;
            match alert.engine {
                // Exhaustive on purpose: a detector added later has to decide
                // how a replay counts it. YARA cannot appear here, because
                // replay never runs it.
                DetectionEngine::Sigma | DetectionEngine::Yara => report.sigma_alerts += 1,
                DetectionEngine::Ioc => report.ioc_alerts += 1,
                DetectionEngine::Suricata => report.suricata_alerts += 1,
            }
            writer.alert(report.alerts as usize, &alert)?;
        }
        Ok(())
    }

    fn provenance(&self) -> ReplayProvenance {
        let (recording, recorded_at) = match &self.input {
            Input::Recording(recording) => {
                let manifest = recording.manifest();
                (manifest.payload.clone(), manifest.started_at.clone())
            }
            Input::CaptureFile(capture) => (capture.name(), capture.started_at().to_string()),
        };
        ReplayProvenance {
            recording,
            platform: self.platform.as_str().to_string(),
            recorded_at,
        }
    }

    fn header(&self) -> Vec<String> {
        let mut lines = match &self.input {
            Input::Recording(recording) => {
                let manifest = recording.manifest();
                vec![
                    format!("Replay of {}", recording.payload_path().display()),
                    format!(
                        "  recorded   {} events on {} at {} by Rustinel v{}",
                        manifest.events.written,
                        manifest.platform.as_str(),
                        manifest.started_at,
                        manifest.rustinel_version,
                    ),
                ]
            }
            Input::CaptureFile(capture) => vec![
                format!("Replay of {}", capture.path().display()),
                format!("  captured   packets from {}", capture.started_at()),
                format!(
                    "  platform   {}, this host's; a capture file does not name one",
                    self.platform.as_str()
                ),
            ],
        };
        lines.extend(self.configuration.iter().cloned());
        lines
    }
}

/// Load the configuration a replay will use, with the CLI log-level override
/// applied.
fn load_config(options: &ReplayOptions) -> anyhow::Result<AppConfig> {
    let mut config = AppConfig::from_config_path(options.config_path.clone())
        .map_err(|err| anyhow::anyhow!("configuration error: {err}"))?;
    if let Some(level) = options.log_level.clone() {
        if !level.trim().is_empty() {
            config.logging.level = level;
        }
    }
    Ok(config)
}

/// Run `rustinel replay` end to end.
pub fn run_cli(options: ReplayOptions) -> anyhow::Result<()> {
    let config = load_config(&options)?;
    // Before the detectors load, so a rule that fails to compile is reported
    // rather than swallowed. Diagnostics go to stderr; the report goes to stdout.
    crate::runtime::logging::init_replay_logging(&config);

    let replay = Replay::prepare_with_config(&options, config)?;

    match options.output.as_deref() {
        Some(path) => {
            // Exclusive creation also refuses a destination that appeared
            // after the earlier check.
            let mut file = create_new_output_file(path)
                .with_context(|| format!("failed to create {}", path.display()))?;
            // From here the file is ours, so a failed run removes it rather
            // than leaving a truncated report that looks complete.
            let written = (|| -> anyhow::Result<ReplayReport> {
                // Replay results describe endpoint activity in the same detail
                // as alerts, so they get the same owner-only permissions.
                restrict_file_permissions(path).with_context(|| {
                    format!("failed to restrict permissions on {}", path.display())
                })?;
                let report = replay.run(Format::Ecs, &mut file)?;
                file.flush()
                    .with_context(|| format!("failed to write {}", path.display()))?;
                Ok(report)
            })();
            let report = match written {
                Ok(report) => report,
                Err(err) => {
                    drop(file);
                    let _ = std::fs::remove_file(path);
                    return Err(err);
                }
            };

            for line in replay.header() {
                eprintln!("{line}");
            }
            eprintln!();
            for line in summary_lines(&report) {
                eprintln!("{line}");
            }
            eprintln!("Replay alerts written to {}", path.display());
        }
        None => {
            let stdout = std::io::stdout();
            let mut stream = stdout.lock();
            replay.run(Format::Console, &mut stream)?;
        }
    }

    // A replay that found nothing is a normal outcome, not a failure: the exit
    // code reports whether the replay ran, not whether it alerted.
    Ok(())
}

fn summary_lines(report: &ReplayReport) -> Vec<String> {
    let breakdown = if report.suricata_alerts > 0 {
        format!(
            "{} sigma, {} ioc, {} suricata",
            report.sigma_alerts, report.ioc_alerts, report.suricata_alerts
        )
    } else {
        format!("{} sigma, {} ioc", report.sigma_alerts, report.ioc_alerts)
    };
    vec![
        format!(
            "{} events replayed, {} alerts ({breakdown})",
            report.events, report.alerts
        ),
        "Replay results: not live detections, and not written to the alert log.".to_string(),
    ]
}

/// Refuse to write replay results into the live alert directory, where they
/// would be indistinguishable from what the endpoint actually detected once a
/// SIEM has shipped them.
fn ensure_output_is_not_the_alert_log(config: &AppConfig, output: &Path) -> anyhow::Result<()> {
    let alerts_directory = absolute(&config.alerts.directory);
    let output_directory = absolute(output.parent().unwrap_or_else(|| Path::new(".")));

    if alerts_directory == output_directory {
        bail!(
            "refusing to write replay results into the live alert directory {}; replay output is \
             not a record of what happened on this endpoint, so write it somewhere else",
            config.alerts.directory.display()
        );
    }

    Ok(())
}

/// Refuse an output that is, or aliases, the recording being replayed, or that
/// already exists. Replay never overwrites: results are evidence too.
fn ensure_output_is_new(inputs: &[&Path], output: &Path) -> anyhow::Result<()> {
    for input in inputs {
        if same_file(input, output) {
            bail!(
                "replay output {} is the same file as the recording input {}",
                output.display(),
                input.display()
            );
        }
    }
    if path_is_occupied(output)
        .with_context(|| format!("failed to inspect {}", output.display()))?
    {
        bail!(
            "refusing to overwrite existing file {}; choose a new --output path or remove it first",
            output.display()
        );
    }
    Ok(())
}

fn absolute(path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_summary_reports_events_and_alerts_by_engine() {
        let lines = summary_lines(&ReplayReport {
            events: 12,
            alerts: 3,
            sigma_alerts: 2,
            ioc_alerts: 1,
            suricata_alerts: 0,
        });

        assert_eq!(lines[0], "12 events replayed, 3 alerts (2 sigma, 1 ioc)");
        assert!(lines[1].contains("not live detections"));
    }

    #[test]
    fn writing_into_the_alert_directory_is_refused() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut config = AppConfig::default();
        config.alerts.directory = temp.path().to_path_buf();

        let err = ensure_output_is_not_the_alert_log(&config, &temp.path().join("replay.ndjson"))
            .expect_err("replay must not write into the alert directory");

        assert!(err.to_string().contains("live alert directory"), "{err}");
    }

    #[test]
    fn writing_elsewhere_is_allowed() {
        let temp = tempfile::tempdir().expect("tempdir");
        let mut config = AppConfig::default();
        config.alerts.directory = temp.path().join("alerts");

        ensure_output_is_not_the_alert_log(&config, &temp.path().join("replay.ndjson"))
            .expect("a path outside the alert directory is fine");
    }
}
