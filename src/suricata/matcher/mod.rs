//! SIMD Aho-Corasick + lazy linear-time `regex::bytes` Suricata-lite matcher.
//!
//! Evaluates Suricata rules over Rustinel's normalized network, HTTP/1.x, DNS,
//! TLS, and SSH canonical events — sharing the exact same evaluation path
//! across live Linux eBPF, Windows PktMon, macOS BPF, and offline
//! `.pcap`/`.ndjson` replay.

mod compile;
mod eval;
mod types;

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use ipnetwork::IpNetwork;

use self::compile::{compile_rule, select_fast_pattern};
use self::types::CompiledRule;
use super::parser::{ParsedRule, RuleProtocol};

pub use self::types::{SkipReason, StickyBuffer, SuricataCompatibilityReport};

/// Compiled Suricata-lite detection engine.
pub struct SuricataEngine {
    pub(self) enabled: bool,
    pub(self) home_net: Vec<IpNetwork>,
    pub(self) rules: Vec<CompiledRule>,
    /// Rules indexed by sticky buffer fast-pattern via SIMD Aho-Corasick.
    pub(self) ac_by_buffer: HashMap<StickyBuffer, (AhoCorasick, Vec<usize>)>,
    /// Rules with no literal fast pattern (evaluated directly by protocol bucket).
    pub(self) fallback_by_proto: HashMap<RuleProtocol, Vec<usize>>,
    report: SuricataCompatibilityReport,
}

impl SuricataEngine {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            home_net: default_home_net(),
            rules: Vec::new(),
            ac_by_buffer: HashMap::new(),
            fallback_by_proto: HashMap::new(),
            report: SuricataCompatibilityReport::default(),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn report(&self) -> &SuricataCompatibilityReport {
        &self.report
    }

    pub(super) fn compile(
        parsed: Vec<ParsedRule>,
        parse_errors: usize,
        rules_files_found: usize,
        home_net: Vec<IpNetwork>,
        enabled: bool,
    ) -> Self {
        let mut report = SuricataCompatibilityReport {
            rules_files_found,
            total_rules: parsed.len(),
            parse_errors,
            ..Default::default()
        };
        let mut blocking: HashMap<String, usize> = HashMap::new();
        let mut rules = Vec::new();

        for rule in parsed {
            *report
                .by_protocol
                .entry(rule.protocol.as_str().to_string())
                .or_insert(0) += 1;
            match compile_rule(rule) {
                Ok(compiled) => rules.push(compiled),
                Err(SkipReason::NonAlertAction) => report.skipped_non_alert += 1,
                Err(SkipReason::UnsupportedProtocol(_)) => report.skipped_protocol += 1,
                Err(SkipReason::UnsupportedKeyword(kw)) => {
                    report.skipped_keyword += 1;
                    *blocking.entry(kw).or_insert(0) += 1;
                }
                Err(SkipReason::UnsupportedPcre(_)) => report.skipped_pcre += 1,
                Err(SkipReason::InvalidOption(_)) => report.parse_errors += 1,
            }
        }

        report.active_rules = rules.len();
        let mut top_blocking: Vec<(String, usize)> = blocking.into_iter().collect();
        top_blocking.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        top_blocking.truncate(20);
        report.top_blocking_keywords = top_blocking;

        // Build per-sticky-buffer SIMD Aho-Corasick fast-pattern tables.
        let mut patterns_by_buf: HashMap<StickyBuffer, (Vec<Vec<u8>>, Vec<usize>)> = HashMap::new();
        let mut fallback_by_proto: HashMap<RuleProtocol, Vec<usize>> = HashMap::new();

        for (rule_idx, rule) in rules.iter().enumerate() {
            if let Some(fp_content) = select_fast_pattern(&rule.buffer_steps) {
                let entry = patterns_by_buf.entry(fp_content.buffer).or_default();
                entry.0.push(fp_content.pattern.to_ascii_lowercase());
                entry.1.push(rule_idx);
            } else {
                fallback_by_proto
                    .entry(rule.protocol.clone())
                    .or_default()
                    .push(rule_idx);
            }
        }

        let mut ac_by_buffer = HashMap::new();
        for (buf, (patterns, rule_indices)) in patterns_by_buf {
            if let Ok(ac) = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .match_kind(MatchKind::Standard)
                .build(&patterns)
            {
                ac_by_buffer.insert(buf, (ac, rule_indices));
            } else {
                for rule_idx in rule_indices {
                    fallback_by_proto
                        .entry(rules[rule_idx].protocol.clone())
                        .or_default()
                        .push(rule_idx);
                }
            }
        }

        Self {
            enabled,
            home_net,
            rules,
            ac_by_buffer,
            fallback_by_proto,
            report,
        }
    }
}

pub fn default_home_net() -> Vec<IpNetwork> {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
        .iter()
        .filter_map(|cidr| cidr.parse().ok())
        .collect()
}
