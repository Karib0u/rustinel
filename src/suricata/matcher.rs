//! SIMD Aho-Corasick + lazy linear-time `regex::bytes` Suricata-lite matcher.
//!
//! Evaluates Suricata rules over Rustinel's normalized network, DNS, TLS, and
//! SSH canonical events — sharing the exact same evaluation path across live
//! Linux eBPF, Windows PktMon, macOS BPF, and offline `.pcap`/`.ndjson` replay.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use ipnetwork::IpNetwork;

use super::parser::{
    decode_content_bytes, unquote, Direction, IpMatcher, ParsedPcre, ParsedRule, PortMatcher,
    RuleAction, RuleProtocol,
};
use crate::models::{
    Alert, AlertSeverity, CanonicalEvent, DetectionEngine, EventFields, NormalizedEvent,
};

/// Sticky buffer a `content` or `pcre` matcher targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum StickyBuffer {
    TlsSni,
    TlsVersion,
    TlsCipher,
    TlsAlpn,
    TlsCertSubject,
    TlsCertIssuer,
    TlsCertSerial,
    TlsCertFingerprint,
    Ja3Hash,
    Ja3sHash,
    Ja4Hash,
    DnsQuery,
    SshProto,
    SshSoftware,
    Hassh,
    HttpHost,
}

/// Optional transforms applied to a sticky buffer before matching.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BufferTransforms {
    dotprefix: bool,
    to_lowercase: bool,
}

/// One `content` predicate on a sticky buffer.
#[derive(Debug, Clone)]
struct ContentMatch {
    buffer: StickyBuffer,
    transforms: BufferTransforms,
    pattern: Vec<u8>,
    negated: bool,
    nocase: bool,
    startswith: bool,
    endswith: bool,
    depth: Option<usize>,
    offset: Option<usize>,
    distance: Option<isize>,
    within: Option<usize>,
    bsize: Option<usize>,
    fast_pattern: bool,
}

/// One lazily compiled linear-time regex predicate on a sticky buffer.
#[derive(Debug)]
struct LazyPcre {
    buffer: StickyBuffer,
    transforms: BufferTransforms,
    parsed: ParsedPcre,
    compiled: OnceLock<Option<regex::bytes::Regex>>,
}

impl LazyPcre {
    fn new(buffer: StickyBuffer, transforms: BufferTransforms, parsed: ParsedPcre) -> Self {
        Self {
            buffer,
            transforms,
            parsed,
            compiled: OnceLock::new(),
        }
    }

    fn matches(&self, haystack: &[u8]) -> bool {
        let Some(re) = self
            .compiled
            .get_or_init(|| self.parsed.compile().ok())
            .as_ref()
        else {
            return false;
        };
        let found = re.is_match(haystack);
        if self.parsed.negated {
            !found
        } else {
            found
        }
    }
}

/// Compiled rule ready for evaluation.
#[derive(Debug)]
struct CompiledRule {
    sid: u64,
    msg: String,
    severity: AlertSeverity,
    protocol: RuleProtocol,
    src_ip: IpMatcher,
    src_port: PortMatcher,
    direction: Direction,
    dst_ip: IpMatcher,
    dst_port: PortMatcher,
    contents: Vec<ContentMatch>,
    pcres: Vec<LazyPcre>,
    tls_version_eq: Option<String>,
    fast_pattern_buffer: Option<StickyBuffer>,
}

/// Reason a parsed rule could not be activated by this engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    NonAlertAction,
    UnsupportedProtocol(String),
    UnsupportedKeyword(String),
    UnsupportedPcre(String),
    InvalidOption(String),
}

/// Classification summary returned by `load` and `rustinel suricata doctor`.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SuricataCompatibilityReport {
    pub rules_files_found: usize,
    pub total_rules: usize,
    pub active_rules: usize,
    pub skipped_non_alert: usize,
    pub skipped_protocol: usize,
    pub skipped_keyword: usize,
    pub skipped_pcre: usize,
    pub parse_errors: usize,
    pub by_protocol: BTreeMap<String, usize>,
    pub top_blocking_keywords: Vec<(String, usize)>,
}

/// Compiled Suricata-lite detection engine.
pub struct SuricataEngine {
    enabled: bool,
    home_net: Vec<IpNetwork>,
    rules: Vec<CompiledRule>,
    /// Rules indexed by sticky buffer fast-pattern via SIMD Aho-Corasick.
    ac_by_buffer: HashMap<StickyBuffer, (AhoCorasick, Vec<usize>)>,
    /// Rules with no literal fast pattern (evaluated directly by protocol bucket).
    fallback_by_proto: HashMap<RuleProtocol, Vec<usize>>,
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
            if let Some(fp_content) = select_fast_pattern(&rule.contents) {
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

    /// Evaluate all active Suricata rules against one canonical event.
    pub fn evaluate_event(&self, event: &CanonicalEvent) -> Vec<Alert> {
        if !self.enabled || self.rules.is_empty() {
            return Vec::new();
        }
        let Some(view) = EventView::from_event(event.normalized()) else {
            return Vec::new();
        };

        let mut candidates = Vec::new();

        // 1. SIMD Aho-Corasick pre-filter over every populated sticky buffer.
        for &(buf, raw_value) in &view.buffers {
            let Some((ac, rule_indices)) = self.ac_by_buffer.get(&buf) else {
                continue;
            };
            // Scan both raw value and dot-prefixed value so `dotprefix` rules match.
            for mat in ac.find_overlapping_iter(raw_value.as_bytes()) {
                candidates.push(rule_indices[mat.pattern().as_usize()]);
            }
            if !raw_value.starts_with('.') {
                let mut dotted = Vec::with_capacity(raw_value.len() + 1);
                dotted.push(b'.');
                dotted.extend_from_slice(raw_value.as_bytes());
                for mat in ac.find_overlapping_iter(&dotted) {
                    candidates.push(rule_indices[mat.pattern().as_usize()]);
                }
            }
        }

        // 2. Rules without literal fast patterns (e.g. header-only or tls.version-only).
        for proto in &view.protocols {
            if let Some(indices) = self.fallback_by_proto.get(proto) {
                candidates.extend_from_slice(indices);
            }
        }

        if candidates.is_empty() {
            return Vec::new();
        }
        candidates.sort_unstable();
        candidates.dedup();

        let mut alerts = Vec::new();
        for rule_idx in candidates {
            let rule = &self.rules[rule_idx];
            if !view.protocols.contains(&rule.protocol) {
                continue;
            }
            if self.rule_matches(rule, &view) {
                alerts.push(Alert {
                    severity: rule.severity,
                    rule_name: rule.msg.clone(),
                    rule_description: Some(format!("Suricata sid:{}", rule.sid)),
                    rule_id: Some(format!("sid:{}", rule.sid)),
                    sigma_metadata: None,
                    engine: DetectionEngine::Suricata,
                    event: event.normalized().clone(),
                    match_details: None,
                });
            }
        }
        alerts
    }

    fn rule_matches(&self, rule: &CompiledRule, view: &EventView<'_>) -> bool {
        if !header_matches(rule, view, &self.home_net) {
            return false;
        }
        if let Some(expected_ver) = &rule.tls_version_eq {
            let Some(actual) = view.buffer(StickyBuffer::TlsVersion) else {
                return false;
            };
            if !actual.eq_ignore_ascii_case(expected_ver) {
                return false;
            }
        }
        // Track cursor position per sticky buffer for `distance` / `within`.
        let mut cursors: HashMap<StickyBuffer, usize> = HashMap::new();
        for content in &rule.contents {
            let values: Vec<&str> = view.buffers_for(content.buffer).collect();
            if values.is_empty() {
                if content.negated {
                    continue;
                }
                return false;
            }
            let prev_end = cursors.get(&content.buffer).copied();
            let matched_end = values.iter().find_map(|raw| {
                let transformed = apply_transforms(raw.as_bytes(), content.transforms);
                match_content(&transformed, content, prev_end)
            });
            match (matched_end, content.negated) {
                (Some(end), false) => {
                    cursors.insert(content.buffer, end);
                }
                (None, true) => {}
                _ => return false,
            }
        }
        for pcre in &rule.pcres {
            let values: Vec<&str> = view.buffers_for(pcre.buffer).collect();
            if values.is_empty() {
                if pcre.parsed.negated {
                    continue;
                }
                return false;
            }
            let any_match = values.iter().any(|raw| {
                let transformed = apply_transforms(raw.as_bytes(), pcre.transforms);
                pcre.matches(&transformed)
            });
            if !any_match {
                return false;
            }
        }
        let _ = rule.fast_pattern_buffer;
        true
    }
}

/// Extracted view of one normalized event for Suricata evaluation.
struct EventView<'a> {
    protocols: Vec<RuleProtocol>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    buffers: Vec<(StickyBuffer, &'a str)>,
}

impl<'a> EventView<'a> {
    fn from_event(event: &'a NormalizedEvent) -> Option<Self> {
        let mut buffers = Vec::new();
        match &event.fields {
            EventFields::TlsHandshake(f) => {
                if let Some(sni) = f.server_name.as_deref() {
                    buffers.push((StickyBuffer::TlsSni, sni));
                }
                if let Some(ver) = f.version.as_deref() {
                    buffers.push((StickyBuffer::TlsVersion, ver));
                }
                if let Some(cipher) = f.cipher.as_deref() {
                    buffers.push((StickyBuffer::TlsCipher, cipher));
                }
                for alpn in &f.alpn {
                    buffers.push((StickyBuffer::TlsAlpn, alpn.as_str()));
                }
                if let Some(ja3) = f.ja3.as_deref() {
                    buffers.push((StickyBuffer::Ja3Hash, ja3));
                }
                if let Some(ja3s) = f.ja3s.as_deref() {
                    buffers.push((StickyBuffer::Ja3sHash, ja3s));
                }
                if let Some(ja4) = f.ja4.as_deref() {
                    buffers.push((StickyBuffer::Ja4Hash, ja4));
                }
                if let Some(cert) = f.certificate.as_deref() {
                    if !cert.subject.is_empty() {
                        buffers.push((StickyBuffer::TlsCertSubject, cert.subject.as_str()));
                    }
                    if !cert.issuer.is_empty() {
                        buffers.push((StickyBuffer::TlsCertIssuer, cert.issuer.as_str()));
                    }
                    if !cert.serial.is_empty() {
                        buffers.push((StickyBuffer::TlsCertSerial, cert.serial.as_str()));
                    }
                    if !cert.sha256.is_empty() {
                        buffers.push((StickyBuffer::TlsCertFingerprint, cert.sha256.as_str()));
                    }
                }
                Some(Self {
                    protocols: vec![RuleProtocol::Tls, RuleProtocol::Tcp, RuleProtocol::Ip],
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    buffers,
                })
            }
            EventFields::SshHandshake(f) => {
                if let Some(s) = f.client_software.as_deref() {
                    buffers.push((StickyBuffer::SshSoftware, s));
                }
                if let Some(s) = f.server_software.as_deref() {
                    buffers.push((StickyBuffer::SshSoftware, s));
                }
                if let Some(s) = f.client_protocol.as_deref() {
                    buffers.push((StickyBuffer::SshProto, s));
                }
                if let Some(s) = f.server_protocol.as_deref() {
                    buffers.push((StickyBuffer::SshProto, s));
                }
                if let Some(s) = f.hassh.as_deref() {
                    buffers.push((StickyBuffer::Hassh, s));
                }
                Some(Self {
                    protocols: vec![RuleProtocol::Ssh, RuleProtocol::Tcp, RuleProtocol::Ip],
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    buffers,
                })
            }
            EventFields::DnsQuery(f) => {
                if let Some(q) = f.query_name.as_deref() {
                    buffers.push((StickyBuffer::DnsQuery, q));
                }
                Some(Self {
                    protocols: vec![RuleProtocol::Dns, RuleProtocol::Udp, RuleProtocol::Ip],
                    src_ip: None,
                    src_port: None,
                    dst_ip: None,
                    dst_port: Some(53),
                    buffers,
                })
            }
            EventFields::NetworkConnection(f) => {
                let mut protocols = vec![RuleProtocol::Ip];
                match f.protocol.as_deref() {
                    Some("tcp") => protocols.push(RuleProtocol::Tcp),
                    Some("udp") => protocols.push(RuleProtocol::Udp),
                    _ => {}
                }
                if let Some(host) = f.destination_hostname.as_deref() {
                    protocols.push(RuleProtocol::Http);
                    buffers.push((StickyBuffer::HttpHost, host));
                }
                Some(Self {
                    protocols,
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    buffers,
                })
            }
            _ => None,
        }
    }

    fn buffer(&self, target: StickyBuffer) -> Option<&'a str> {
        self.buffers_for(target).next()
    }

    fn buffers_for(&self, target: StickyBuffer) -> impl Iterator<Item = &'a str> + '_ {
        self.buffers
            .iter()
            .filter_map(move |&(buf, val)| (buf == target).then_some(val))
    }
}

fn header_matches(rule: &CompiledRule, view: &EventView<'_>, home_net: &[IpNetwork]) -> bool {
    let forward = ip_opt_matches(&rule.src_ip, view.src_ip, home_net)
        && port_opt_matches(&rule.src_port, view.src_port)
        && ip_opt_matches(&rule.dst_ip, view.dst_ip, home_net)
        && port_opt_matches(&rule.dst_port, view.dst_port);
    if forward {
        return true;
    }
    if rule.direction == Direction::Bidirectional {
        return ip_opt_matches(&rule.src_ip, view.dst_ip, home_net)
            && port_opt_matches(&rule.src_port, view.dst_port)
            && ip_opt_matches(&rule.dst_ip, view.src_ip, home_net)
            && port_opt_matches(&rule.dst_port, view.src_port);
    }
    false
}

fn ip_opt_matches(matcher: &IpMatcher, value: Option<IpAddr>, home_net: &[IpNetwork]) -> bool {
    match (matcher, value) {
        (IpMatcher::Any, _) => true,
        (_, Some(ip)) => matcher.matches(ip, home_net),
        (_, None) => false,
    }
}

fn port_opt_matches(matcher: &PortMatcher, value: Option<u16>) -> bool {
    match (matcher, value) {
        (PortMatcher::Any, _) => true,
        (_, Some(port)) => matcher.matches(port),
        (_, None) => false,
    }
}

fn apply_transforms(input: &[u8], transforms: BufferTransforms) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + usize::from(transforms.dotprefix));
    if transforms.dotprefix && !input.starts_with(b".") {
        out.push(b'.');
    }
    if transforms.to_lowercase {
        out.extend(input.iter().map(u8::to_ascii_lowercase));
    } else {
        out.extend_from_slice(input);
    }
    out
}

fn match_content(
    haystack: &[u8],
    content: &ContentMatch,
    prev_end: Option<usize>,
) -> Option<usize> {
    if let Some(exact) = content.bsize {
        if haystack.len() != exact {
            return None;
        }
    }
    let pat = &content.pattern;
    if pat.is_empty() {
        return Some(prev_end.unwrap_or(0));
    }
    let mut start = content.offset.unwrap_or(0);
    if let (Some(dist), Some(prev)) = (content.distance, prev_end) {
        let shifted = (prev as isize).saturating_add(dist);
        if shifted < 0 {
            return None;
        }
        start = start.max(shifted as usize);
    }
    if start >= haystack.len() {
        return None;
    }
    let mut end = haystack.len();
    if let Some(depth) = content.depth {
        end = end.min(start.saturating_add(depth));
    }
    if let (Some(within), Some(prev)) = (content.within, prev_end) {
        let base = if let Some(dist) = content.distance {
            (prev as isize).saturating_add(dist).max(0) as usize
        } else {
            prev
        };
        end = end.min(base.saturating_add(within));
    }
    if end <= start || end - start < pat.len() {
        return None;
    }
    let window = &haystack[start..end];

    if content.startswith {
        return bytes_eq(&window[..pat.len()], pat, content.nocase).then_some(start + pat.len());
    }
    if content.endswith {
        let tail_start = window.len() - pat.len();
        return bytes_eq(&window[tail_start..], pat, content.nocase).then_some(end);
    }

    for pos in 0..=window.len() - pat.len() {
        if bytes_eq(&window[pos..pos + pat.len()], pat, content.nocase) {
            return Some(start + pos + pat.len());
        }
    }
    None
}

fn bytes_eq(a: &[u8], b: &[u8], nocase: bool) -> bool {
    if nocase {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn select_fast_pattern(contents: &[ContentMatch]) -> Option<&ContentMatch> {
    if let Some(explicit) = contents
        .iter()
        .find(|c| !c.negated && c.fast_pattern && !c.pattern.is_empty())
    {
        return Some(explicit);
    }
    contents
        .iter()
        .filter(|c| !c.negated && !c.pattern.is_empty())
        .max_by_key(|c| c.pattern.len())
}

fn default_sticky_buffer(proto: &RuleProtocol) -> Option<StickyBuffer> {
    match proto {
        RuleProtocol::Dns => Some(StickyBuffer::DnsQuery),
        RuleProtocol::Tls => Some(StickyBuffer::TlsSni),
        RuleProtocol::Ssh => Some(StickyBuffer::SshSoftware),
        RuleProtocol::Http => Some(StickyBuffer::HttpHost),
        _ => None,
    }
}

fn compile_rule(rule: ParsedRule) -> Result<CompiledRule, SkipReason> {
    if rule.action != RuleAction::Alert {
        return Err(SkipReason::NonAlertAction);
    }
    if !rule.protocol.is_supported() {
        return Err(SkipReason::UnsupportedProtocol(
            rule.protocol.as_str().to_string(),
        ));
    }

    let mut sid: Option<u64> = None;
    let mut msg = String::new();
    let mut severity: Option<AlertSeverity> = None;
    let mut classtype: Option<String> = None;
    let mut current_buffer = default_sticky_buffer(&rule.protocol);
    let mut current_transforms = BufferTransforms::default();
    let mut contents: Vec<ContentMatch> = Vec::new();
    let mut pcres: Vec<LazyPcre> = Vec::new();
    let mut tls_version_eq: Option<String> = None;

    for opt in rule.options {
        match opt.key.as_str() {
            // Metadata & harmless flow/bookkeeping options
            "msg" => {
                if let Some(v) = opt.value {
                    msg = unquote(&v);
                }
            }
            "sid" => {
                sid = opt.value.as_deref().and_then(|v| v.trim().parse().ok());
            }
            "priority" => {
                severity = match opt
                    .value
                    .as_deref()
                    .and_then(|v| v.trim().parse::<u8>().ok())
                {
                    Some(1) => Some(AlertSeverity::Critical),
                    Some(2) => Some(AlertSeverity::High),
                    Some(3) => Some(AlertSeverity::Medium),
                    Some(4) => Some(AlertSeverity::Low),
                    _ => None,
                };
            }
            "classtype" => classtype = opt.value.map(|v| v.trim().to_ascii_lowercase()),
            "rev" | "gid" | "reference" | "metadata" | "flow" | "threshold"
            | "detection_filter" | "target" | "noalert" => {}

            // Sticky buffers supported by Rustinel's live & replay event fields
            "tls.sni" | "tls_sni" => {
                current_buffer = Some(StickyBuffer::TlsSni);
                current_transforms = BufferTransforms::default();
            }
            "tls.version" => {
                if let Some(v) = opt.value {
                    tls_version_eq = Some(normalize_tls_version(&v));
                } else {
                    current_buffer = Some(StickyBuffer::TlsVersion);
                    current_transforms = BufferTransforms::default();
                }
            }
            "tls.cipher" => {
                current_buffer = Some(StickyBuffer::TlsCipher);
                current_transforms = BufferTransforms::default();
            }
            "tls.alpn" => {
                current_buffer = Some(StickyBuffer::TlsAlpn);
                current_transforms = BufferTransforms::default();
            }
            "tls.cert_subject" => {
                current_buffer = Some(StickyBuffer::TlsCertSubject);
                current_transforms = BufferTransforms::default();
            }
            "tls.cert_issuer" => {
                current_buffer = Some(StickyBuffer::TlsCertIssuer);
                current_transforms = BufferTransforms::default();
            }
            "tls.cert_serial" => {
                current_buffer = Some(StickyBuffer::TlsCertSerial);
                current_transforms = BufferTransforms::default();
            }
            "tls.cert_fingerprint" => {
                current_buffer = Some(StickyBuffer::TlsCertFingerprint);
                current_transforms = BufferTransforms::default();
            }
            "ja3.hash" | "ja3_hash" => {
                current_buffer = Some(StickyBuffer::Ja3Hash);
                current_transforms = BufferTransforms::default();
            }
            "ja3s.hash" | "ja3s_hash" => {
                current_buffer = Some(StickyBuffer::Ja3sHash);
                current_transforms = BufferTransforms::default();
            }
            "ja4.hash" => {
                current_buffer = Some(StickyBuffer::Ja4Hash);
                current_transforms = BufferTransforms::default();
            }
            "dns.query" | "dns_query" => {
                current_buffer = Some(StickyBuffer::DnsQuery);
                current_transforms = BufferTransforms::default();
            }
            "ssh.proto" => {
                current_buffer = Some(StickyBuffer::SshProto);
                current_transforms = BufferTransforms::default();
            }
            "ssh.software" => {
                current_buffer = Some(StickyBuffer::SshSoftware);
                current_transforms = BufferTransforms::default();
            }
            "ssh.hassh" | "hassh" => {
                current_buffer = Some(StickyBuffer::Hassh);
                current_transforms = BufferTransforms::default();
            }
            "http.host" => {
                current_buffer = Some(StickyBuffer::HttpHost);
                current_transforms = BufferTransforms::default();
            }

            // Transforms
            "dotprefix" => current_transforms.dotprefix = true,
            "to_lowercase" => current_transforms.to_lowercase = true,

            // Content & modifiers
            "content" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("content missing value".into()))?;
                let buffer = current_buffer.ok_or_else(|| {
                    SkipReason::UnsupportedKeyword("raw_payload_content".to_string())
                })?;
                let (negated, pattern) =
                    decode_content_bytes(&raw).map_err(SkipReason::InvalidOption)?;
                contents.push(ContentMatch {
                    buffer,
                    transforms: current_transforms,
                    pattern,
                    negated,
                    nocase: false,
                    startswith: false,
                    endswith: false,
                    depth: None,
                    offset: None,
                    distance: None,
                    within: None,
                    bsize: None,
                    fast_pattern: false,
                });
            }
            "nocase" => {
                if let Some(last) = contents.last_mut() {
                    last.nocase = true;
                }
            }
            "startswith" => {
                if let Some(last) = contents.last_mut() {
                    last.startswith = true;
                }
            }
            "endswith" => {
                if let Some(last) = contents.last_mut() {
                    last.endswith = true;
                }
            }
            "fast_pattern" => {
                if let Some(last) = contents.last_mut() {
                    last.fast_pattern = true;
                }
            }
            "depth" => {
                if let Some(last) = contents.last_mut() {
                    last.depth = opt.value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "offset" => {
                if let Some(last) = contents.last_mut() {
                    last.offset = opt.value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "distance" => {
                if let Some(last) = contents.last_mut() {
                    last.distance = opt.value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "within" => {
                if let Some(last) = contents.last_mut() {
                    last.within = opt.value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "bsize" => {
                if let Some(last) = contents.last_mut() {
                    last.bsize = opt.value.as_deref().and_then(|v| v.trim().parse().ok());
                }
            }
            "pcre" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("pcre missing value".into()))?;
                let buffer = current_buffer.ok_or_else(|| {
                    SkipReason::UnsupportedKeyword("raw_payload_pcre".to_string())
                })?;
                let parsed = ParsedPcre::parse(&raw).map_err(SkipReason::UnsupportedPcre)?;
                pcres.push(LazyPcre::new(buffer, current_transforms, parsed));
            }

            // Explicit unsupported keywords — never silently ignored.
            other => return Err(SkipReason::UnsupportedKeyword(other.to_string())),
        }
    }

    let sid = sid.ok_or_else(|| SkipReason::InvalidOption("rule missing sid".into()))?;
    if msg.is_empty() {
        msg = format!("Suricata rule {sid}");
    }
    let severity = severity.unwrap_or_else(|| severity_from_classtype(classtype.as_deref()));
    let fast_pattern_buffer = select_fast_pattern(&contents).map(|c| c.buffer);

    Ok(CompiledRule {
        sid,
        msg,
        severity,
        protocol: rule.protocol,
        src_ip: rule.src_ip,
        src_port: rule.src_port,
        direction: rule.direction,
        dst_ip: rule.dst_ip,
        dst_port: rule.dst_port,
        contents,
        pcres,
        tls_version_eq,
        fast_pattern_buffer,
    })
}

fn normalize_tls_version(raw: &str) -> String {
    match raw.trim().trim_matches('"').to_ascii_lowercase().as_str() {
        "1.0" | "tls1.0" | "tls 1.0" => "TLS 1.0".to_string(),
        "1.1" | "tls1.1" | "tls 1.1" => "TLS 1.1".to_string(),
        "1.2" | "tls1.2" | "tls 1.2" => "TLS 1.2".to_string(),
        "1.3" | "tls1.3" | "tls 1.3" => "TLS 1.3".to_string(),
        "ssl3.0" | "sslv3" | "ssl 3.0" => "SSL 3.0".to_string(),
        other => other.to_string(),
    }
}

fn severity_from_classtype(classtype: Option<&str>) -> AlertSeverity {
    match classtype {
        Some(
            "trojan-activity"
            | "attempted-admin"
            | "successful-admin"
            | "command-and-control"
            | "exploit-kit"
            | "shellcode-detect",
        ) => AlertSeverity::High,
        Some(
            "attempted-recon"
            | "attempted-user"
            | "web-application-attack"
            | "bad-unknown"
            | "credential-theft",
        ) => AlertSeverity::Medium,
        Some("policy-violation" | "not-suspicious" | "misc-activity") => AlertSeverity::Low,
        _ => AlertSeverity::Medium,
    }
}

pub fn default_home_net() -> Vec<IpNetwork> {
    ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
        .iter()
        .filter_map(|cidr| cidr.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{DnsQueryFields, EventCategory, SshHandshakeFields, TlsHandshakeFields};
    use crate::suricata::parser::parse_rules;
    use crate::vocab::{Platform, SensorAction};

    fn canonical(category: EventCategory, fields: EventFields) -> CanonicalEvent {
        CanonicalEvent::new(
            NormalizedEvent {
                timestamp: "2027-01-02T10:00:00Z".to_string(),
                source_seq: None,
                ingest_seq: 1,
                platform: Platform::Linux,
                provider: "ebpf".to_string(),
                category,
                event_id: 0,
                event_id_string: "0".to_string(),
                opcode: 0,
                fields,
                provenance: Default::default(),
                process_name: None,
                process_context: None,
            },
            SensorAction::Access,
            Some(1234),
            None,
            None,
        )
    }

    #[test]
    fn matches_tls_sni_version_ja4_ssh_and_dns_rules() {
        let text = r#"
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"Deprecated TLS 1.0"; tls.version:1.0; sid:900001; rev:1; priority:2;)
alert tls any any -> any 443 (msg:"Evil SNI"; tls.sni; dotprefix; content:".evil.example"; nocase; endswith; sid:900002; rev:1; priority:1;)
alert tls any any -> any any (msg:"Known C2 JA4"; ja4.hash; content:"t13d1516h2_8daaf6152771_e5627efa2ab1"; bsize:36; sid:900003; rev:1;)
alert ssh any any -> any any (msg:"Legacy OpenSSH 7"; ssh.software; content:"OpenSSH_7."; startswith; sid:900004; rev:1;)
alert dns any any -> any 53 (msg:"Suspicious DGA DNS"; dns.query; dotprefix; content:".bad.test"; endswith; pcre:"/^\.[a-f0-9]{12,}\./i"; sid:900005; rev:1;)
alert smb any any -> any 445 (msg:"Unsupported SMB skipped"; content:"SMB"; sid:900006; rev:1;)
"#;
        let (parsed, errs) = parse_rules(text);
        assert!(errs.is_empty());
        let engine = SuricataEngine::compile(parsed, 0, 1, default_home_net(), true);
        assert_eq!(engine.rule_count(), 5);
        assert_eq!(engine.report().skipped_protocol, 1);

        let tls_ev = canonical(
            EventCategory::TlsHandshake,
            EventFields::TlsHandshake(TlsHandshakeFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("51234".into()),
                destination_ip: Some("198.51.100.7".into()),
                destination_port: Some("443".into()),
                server_name: Some("c2.evil.example".into()),
                version: Some("TLS 1.0".into()),
                ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()),
                ..Default::default()
            }),
        );
        let alerts = engine.evaluate_event(&tls_ev);
        let sids: Vec<_> = alerts.iter().filter_map(|a| a.rule_id.as_deref()).collect();
        assert_eq!(sids, vec!["sid:900001", "sid:900002", "sid:900003"]);
        assert_eq!(alerts[0].engine, DetectionEngine::Suricata);

        let ssh_ev = canonical(
            EventCategory::SshHandshake,
            EventFields::SshHandshake(SshHandshakeFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("50000".into()),
                destination_ip: Some("198.51.100.9".into()),
                destination_port: Some("22".into()),
                server_software: Some("OpenSSH_7.4".into()),
                ..Default::default()
            }),
        );
        let alerts = engine.evaluate_event(&ssh_ev);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id.as_deref(), Some("sid:900004"));

        let dns_ev = canonical(
            EventCategory::Dns,
            EventFields::DnsQuery(DnsQueryFields {
                user: None,
                query_name: Some("deadbeef01234567.bad.test".into()),
                query_results: None,
                record_type: None,
                query_status: None,
                query_truncated: None,
                process_id: None,
                image: None,
            }),
        );
        let alerts = engine.evaluate_event(&dns_ev);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id.as_deref(), Some("sid:900005"));
    }
}
