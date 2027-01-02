//! `rustinel suricata doctor` — inspects Suricata `.rules` compatibility with
//! Rustinel's Suricata-lite contract, reporting exact active vs. skipped rules
//! with no silent misses.

use std::path::PathBuf;

use anyhow::Result;

use crate::config::AppConfig;
use crate::suricata::{self, SuricataCompatibilityReport};

pub fn run_cli(
    config_path: Option<PathBuf>,
    rules_override: Option<PathBuf>,
    json: bool,
) -> Result<i32> {
    let cfg = AppConfig::from_config_path(config_path)
        .map_err(|err| anyhow::anyhow!("configuration error: {err}"))?;
    let path = rules_override.unwrap_or(cfg.scanner.suricata_rules_path);
    let engine = suricata::load_rules(&path, &cfg.scanner.suricata_home_net, true)?;
    let report = engine.report();

    if json {
        println!("{}", serde_json::to_string_pretty(report)?);
    } else {
        print!("{}", format_human(&path, report));
    }

    let exit_code = if report.parse_errors > 0 {
        2
    } else if report.skipped_protocol > 0 || report.skipped_keyword > 0 || report.skipped_pcre > 0 {
        1
    } else {
        0
    };
    Ok(exit_code)
}

fn format_human(path: &std::path::Path, report: &SuricataCompatibilityReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("Suricata rules doctor: {}\n", path.display()));
    out.push_str(&format!(
        "  files:            {}\n",
        report.rules_files_found
    ));
    out.push_str(&format!("  total rules:      {}\n", report.total_rules));
    out.push_str(&format!("  active rules:     {}\n", report.active_rules));
    out.push_str(&format!(
        "  skipped protocol: {}\n",
        report.skipped_protocol
    ));
    out.push_str(&format!("  skipped keyword:  {}\n", report.skipped_keyword));
    out.push_str(&format!("  skipped pcre:     {}\n", report.skipped_pcre));
    out.push_str(&format!("  parse errors:     {}\n", report.parse_errors));
    if !report.top_blocking_keywords.is_empty() {
        out.push_str("  top blocking keywords:\n");
        for (kw, count) in report.top_blocking_keywords.iter().take(10) {
            out.push_str(&format!("    {kw}: {count}\n"));
        }
    }
    out
}
