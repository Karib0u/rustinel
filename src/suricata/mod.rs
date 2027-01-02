//! Suricata-lite network detection engine.
//!
//! Parses `.rules` files, reports exact keyword/protocol compatibility with no
//! silent misses (`rustinel suricata doctor`), and evaluates active rules over
//! normalized TLS, SSH, DNS, and network events using SIMD Aho-Corasick and
//! lazily compiled linear-time `regex::bytes`.

pub mod matcher;
pub mod parser;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::Result;
use ipnetwork::IpNetwork;

pub use matcher::{SuricataCompatibilityReport, SuricataEngine};

/// Load all `.rules` files from `path` (file or directory) into a compiled
/// [`SuricataEngine`].
pub fn load_rules(path: &Path, home_net_cidrs: &[String], enabled: bool) -> Result<SuricataEngine> {
    load_rules_inner(path, home_net_cidrs, enabled)
}

/// Load all `.rules` files from `path` after verifying rule-input trust.
pub fn load_rules_with_trust(
    path: &Path,
    home_net_cidrs: &[String],
    enabled: bool,
    rule_trust: Option<&crate::utils::trust::RuleTrust>,
) -> Result<SuricataEngine> {
    if path.exists() {
        crate::utils::trust::verify_rule_input(path, rule_trust)?;
    }
    load_rules_inner(path, home_net_cidrs, enabled)
}

fn load_rules_inner(
    path: &Path,
    home_net_cidrs: &[String],
    enabled: bool,
) -> Result<SuricataEngine> {
    let home_net = parse_home_net(home_net_cidrs);
    if !path.exists() {
        return Ok(SuricataEngine::compile(Vec::new(), 0, 0, home_net, enabled));
    }
    let mut files = Vec::new();
    collect_rule_files(path, &mut files)?;
    files.sort();

    let mut all_rules = Vec::new();
    let mut parse_errors = 0usize;
    for file in &files {
        let text = fs::read_to_string(file)?;
        let (rules, errs) = parser::parse_rules(&text);
        all_rules.extend(rules);
        parse_errors += errs.len();
    }

    Ok(SuricataEngine::compile(
        all_rules,
        parse_errors,
        files.len(),
        home_net,
        enabled,
    ))
}

/// Compile rules directly from in-memory text (used in tests and doctor helpers).
pub fn from_rules_str(text: &str, home_net_cidrs: &[String], enabled: bool) -> SuricataEngine {
    let home_net = parse_home_net(home_net_cidrs);
    let (rules, errs) = parser::parse_rules(text);
    SuricataEngine::compile(rules, errs.len(), 1, home_net, enabled)
}

fn parse_home_net(cidrs: &[String]) -> Vec<IpNetwork> {
    let parsed: Vec<IpNetwork> = cidrs
        .iter()
        .filter_map(|s| s.trim().parse::<IpNetwork>().ok())
        .collect();
    if parsed.is_empty() {
        matcher::default_home_net()
    } else {
        parsed
    }
}

fn collect_rule_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    if path.is_file() {
        if path.extension().is_some_and(|ext| ext == "rules") {
            out.push(path.to_path_buf());
        }
        return Ok(());
    }
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_rule_files(&p, out)?;
        } else if p.extension().is_some_and(|ext| ext == "rules") {
            out.push(p);
        }
    }
    Ok(())
}
