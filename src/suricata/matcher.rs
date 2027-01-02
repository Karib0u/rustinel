//! SIMD Aho-Corasick + lazy linear-time `regex::bytes` Suricata-lite matcher.
//!
//! Evaluates Suricata rules over Rustinel's normalized network, HTTP/1.x, DNS,
//! TLS, and SSH canonical events — sharing the exact same evaluation path
//! across live Linux eBPF, Windows PktMon, macOS BPF, and offline
//! `.pcap`/`.ndjson` replay.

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
    SigmaRuleMetadata,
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
    TlsCerts,
    Ja3Hash,
    Ja3sHash,
    Ja4Hash,
    DnsQuery,
    SshProto,
    SshSoftware,
    Hassh,
    HasshServer,
    HttpMethod,
    HttpUri,
    HttpHost,
    HttpUserAgent,
    HttpStatCode,
    HttpStatMsg,
    HttpRequestLine,
    HttpResponseLine,
    HttpProtocol,
    HttpHeader,
    HttpHeaderNames,
    HttpContentType,
    HttpCookie,
    HttpReferer,
}

/// Optional transforms applied to a sticky buffer before matching.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BufferTransforms {
    dotprefix: bool,
    to_lowercase: bool,
    url_decode: bool,
}

/// Parsed `urilen` length predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UriLenCheck {
    Eq(usize),
    Gt(usize),
    Ge(usize),
    Lt(usize),
    Le(usize),
    Range(usize, usize),
}

impl UriLenCheck {
    fn parse(raw: &str) -> Result<Self, String> {
        let spec = raw.split(',').next().unwrap_or(raw).trim();
        if let Some((a, b)) = spec.split_once("<>") {
            let low = a
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid urilen range start '{a}'"))?;
            let high = b
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid urilen range end '{b}'"))?;
            return Ok(Self::Range(low, high));
        }
        if let Some(rest) = spec.strip_prefix(">=") {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Ge)
                .map_err(|_| format!("invalid urilen '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix("<=") {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Le)
                .map_err(|_| format!("invalid urilen '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix('>') {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Gt)
                .map_err(|_| format!("invalid urilen '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix('<') {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Lt)
                .map_err(|_| format!("invalid urilen '{spec}'"));
        }
        spec.parse::<usize>()
            .map(Self::Eq)
            .map_err(|_| format!("invalid urilen '{spec}'"))
    }

    fn matches(self, len: usize) -> bool {
        match self {
            Self::Eq(n) => len == n,
            Self::Gt(n) => len > n,
            Self::Ge(n) => len >= n,
            Self::Lt(n) => len < n,
            Self::Le(n) => len <= n,
            Self::Range(low, high) => len > low && len < high,
        }
    }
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
    /// True when the rule used a raw `content:` before a legacy modifier
    /// (`http_method`, `http_uri`, etc.) re-targeted its buffer.
    provisional_buffer: bool,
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
    metadata: Option<SigmaRuleMetadata>,
    protocol: RuleProtocol,
    src_ip: IpMatcher,
    src_port: PortMatcher,
    direction: Direction,
    dst_ip: IpMatcher,
    dst_port: PortMatcher,
    contents: Vec<ContentMatch>,
    pcres: Vec<LazyPcre>,
    tls_version_eq: Option<String>,
    urilen: Option<UriLenCheck>,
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
        for &(buf, raw_bytes) in &view.buffers {
            let Some((ac, rule_indices)) = self.ac_by_buffer.get(&buf) else {
                continue;
            };
            // Scan both raw bytes and dot-prefixed bytes for host/domain buffers
            // so `dotprefix` rules match.
            for mat in ac.find_overlapping_iter(raw_bytes) {
                candidates.push(rule_indices[mat.pattern().as_usize()]);
            }
            if matches!(
                buf,
                StickyBuffer::TlsSni | StickyBuffer::DnsQuery | StickyBuffer::HttpHost
            ) && !raw_bytes.starts_with(b".")
            {
                let mut dotted = Vec::with_capacity(raw_bytes.len() + 1);
                dotted.push(b'.');
                dotted.extend_from_slice(raw_bytes);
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
                    rule_id: Some(format!("suricata::{}", rule.sid)),
                    sigma_metadata: rule.metadata.clone(),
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
            if !actual.eq_ignore_ascii_case(expected_ver.as_bytes()) {
                return false;
            }
        }
        if let Some(urilen) = rule.urilen {
            let Some(uri) = view.buffer(StickyBuffer::HttpUri) else {
                return false;
            };
            if !urilen.matches(uri.len()) {
                return false;
            }
        }
        // Track cursor position per sticky buffer for `distance` / `within`.
        let mut cursors: HashMap<StickyBuffer, usize> = HashMap::new();
        for content in &rule.contents {
            let values: Vec<&[u8]> = view.buffers_for(content.buffer).collect();
            if values.is_empty() {
                if content.negated {
                    continue;
                }
                return false;
            }
            let prev_end = cursors.get(&content.buffer).copied();
            let matched_end = values.iter().find_map(|raw| {
                let transformed = apply_transforms(raw, content.transforms);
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
            let values: Vec<&[u8]> = view.buffers_for(pcre.buffer).collect();
            if values.is_empty() {
                if pcre.parsed.negated {
                    continue;
                }
                return false;
            }
            let any_match = values.iter().any(|raw| {
                let transformed = apply_transforms(raw, pcre.transforms);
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
    buffers: Vec<(StickyBuffer, &'a [u8])>,
    /// Owned string representations (such as HTTP status code digits) backed by
    /// the view so `buffers` can borrow slices uniformly.
    _owned_stat_code: Option<String>,
}

impl<'a> EventView<'a> {
    fn from_event(event: &'a NormalizedEvent) -> Option<Self> {
        let mut buffers: Vec<(StickyBuffer, &'a [u8])> = Vec::new();
        match &event.fields {
            EventFields::TlsHandshake(f) => {
                if let Some(sni) = f.server_name.as_deref() {
                    buffers.push((StickyBuffer::TlsSni, sni.as_bytes()));
                }
                if let Some(ver) = f.version.as_deref() {
                    buffers.push((StickyBuffer::TlsVersion, ver.as_bytes()));
                }
                if let Some(cipher) = f.cipher.as_deref() {
                    buffers.push((StickyBuffer::TlsCipher, cipher.as_bytes()));
                }
                for alpn in &f.alpn {
                    buffers.push((StickyBuffer::TlsAlpn, alpn.as_bytes()));
                }
                if let Some(ja3) = f.ja3.as_deref() {
                    buffers.push((StickyBuffer::Ja3Hash, ja3.as_bytes()));
                }
                if let Some(ja3s) = f.ja3s.as_deref() {
                    buffers.push((StickyBuffer::Ja3sHash, ja3s.as_bytes()));
                }
                if let Some(ja4) = f.ja4.as_deref() {
                    buffers.push((StickyBuffer::Ja4Hash, ja4.as_bytes()));
                }
                if let Some(cert) = f.certificate.as_deref() {
                    if !cert.subject.is_empty() {
                        buffers.push((StickyBuffer::TlsCertSubject, cert.subject.as_bytes()));
                    }
                    if !cert.issuer.is_empty() {
                        buffers.push((StickyBuffer::TlsCertIssuer, cert.issuer.as_bytes()));
                    }
                    if !cert.serial.is_empty() {
                        buffers.push((StickyBuffer::TlsCertSerial, cert.serial.as_bytes()));
                    }
                    if !cert.sha256.is_empty() {
                        buffers.push((StickyBuffer::TlsCertFingerprint, cert.sha256.as_bytes()));
                    }
                    if !cert.raw_der.is_empty() {
                        buffers.push((StickyBuffer::TlsCerts, cert.raw_der.as_slice()));
                    }
                }
                Some(Self {
                    protocols: vec![RuleProtocol::Tls, RuleProtocol::Tcp, RuleProtocol::Ip],
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    buffers,
                    _owned_stat_code: None,
                })
            }
            EventFields::SshHandshake(f) => {
                if let Some(s) = f.client_software.as_deref() {
                    buffers.push((StickyBuffer::SshSoftware, s.as_bytes()));
                }
                if let Some(s) = f.server_software.as_deref() {
                    buffers.push((StickyBuffer::SshSoftware, s.as_bytes()));
                }
                if let Some(s) = f.client_protocol.as_deref() {
                    buffers.push((StickyBuffer::SshProto, s.as_bytes()));
                }
                if let Some(s) = f.server_protocol.as_deref() {
                    buffers.push((StickyBuffer::SshProto, s.as_bytes()));
                }
                if let Some(s) = f.hassh.as_deref() {
                    buffers.push((StickyBuffer::Hassh, s.as_bytes()));
                }
                if let Some(s) = f.hassh_server.as_deref() {
                    buffers.push((StickyBuffer::HasshServer, s.as_bytes()));
                }
                Some(Self {
                    protocols: vec![RuleProtocol::Ssh, RuleProtocol::Tcp, RuleProtocol::Ip],
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    buffers,
                    _owned_stat_code: None,
                })
            }
            EventFields::DnsQuery(f) => {
                if let Some(q) = f.query_name.as_deref() {
                    buffers.push((StickyBuffer::DnsQuery, q.as_bytes()));
                }
                Some(Self {
                    protocols: vec![RuleProtocol::Dns, RuleProtocol::Udp, RuleProtocol::Ip],
                    src_ip: None,
                    src_port: None,
                    dst_ip: None,
                    dst_port: Some(53),
                    buffers,
                    _owned_stat_code: None,
                })
            }
            EventFields::NetworkConnection(f) => {
                let mut protocols = vec![RuleProtocol::Ip];
                match f.protocol.as_deref() {
                    Some("tcp") => protocols.push(RuleProtocol::Tcp),
                    Some("udp") => protocols.push(RuleProtocol::Udp),
                    _ => {}
                }
                let mut owned_stat_code = None;
                let mut is_http = false;
                if let Some(host) = f.destination_hostname.as_deref() {
                    is_http = true;
                    buffers.push((StickyBuffer::HttpHost, host.as_bytes()));
                }
                if let Some(http) = f.http.as_deref() {
                    is_http = true;
                    if let Some(m) = http.method.as_deref() {
                        buffers.push((StickyBuffer::HttpMethod, m.as_bytes()));
                    }
                    if let Some(u) = http.uri.as_deref() {
                        buffers.push((StickyBuffer::HttpUri, u.as_bytes()));
                    }
                    if let Some(h) = http.host.as_deref() {
                        if Some(h) != f.destination_hostname.as_deref() {
                            buffers.push((StickyBuffer::HttpHost, h.as_bytes()));
                        }
                    }
                    if let Some(ua) = http.user_agent.as_deref() {
                        buffers.push((StickyBuffer::HttpUserAgent, ua.as_bytes()));
                    }
                    if let Some(rl) = http.request_line.as_deref() {
                        buffers.push((StickyBuffer::HttpRequestLine, rl.as_bytes()));
                    }
                    if let Some(ver) = http.version.as_deref() {
                        buffers.push((StickyBuffer::HttpProtocol, ver.as_bytes()));
                    }
                    if let Some(msg) = http.status_msg.as_deref() {
                        buffers.push((StickyBuffer::HttpStatMsg, msg.as_bytes()));
                    }
                    if let Some(hdrs) = http.headers.as_deref() {
                        buffers.push((StickyBuffer::HttpHeader, hdrs.as_bytes()));
                    }
                    if let Some(resp_hdrs) = http.response_headers.as_deref() {
                        buffers.push((StickyBuffer::HttpHeader, resp_hdrs.as_bytes()));
                    }
                    if let Some(names) = http.header_names.as_deref() {
                        buffers.push((StickyBuffer::HttpHeaderNames, names.as_bytes()));
                    }
                    if let Some(rl) = http.response_line.as_deref() {
                        buffers.push((StickyBuffer::HttpResponseLine, rl.as_bytes()));
                    }
                    if let Some(ct) = http.content_type.as_deref() {
                        buffers.push((StickyBuffer::HttpContentType, ct.as_bytes()));
                    }
                    if let Some(cookie) = http.cookie.as_deref() {
                        buffers.push((StickyBuffer::HttpCookie, cookie.as_bytes()));
                    }
                    if let Some(referer) = http.referer.as_deref() {
                        buffers.push((StickyBuffer::HttpReferer, referer.as_bytes()));
                    }
                    if let Some(code) = http.status_code {
                        owned_stat_code = Some(code.to_string());
                    }
                }
                if is_http {
                    protocols.push(RuleProtocol::Http);
                }
                Some(Self {
                    protocols,
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    buffers,
                    _owned_stat_code: owned_stat_code,
                })
            }
            _ => None,
        }
    }

    fn buffer(&self, target: StickyBuffer) -> Option<&[u8]> {
        self.buffers_for(target).next()
    }

    fn buffers_for<'b>(&'b self, target: StickyBuffer) -> impl Iterator<Item = &'b [u8]> + 'b {
        let stat = (target == StickyBuffer::HttpStatCode)
            .then(|| self._owned_stat_code.as_deref().map(str::as_bytes))
            .flatten();
        self.buffers
            .iter()
            .filter_map(move |&(buf, val)| (buf == target).then_some(val))
            .chain(stat)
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
    let decoded;
    let src = if transforms.url_decode {
        decoded = percent_decode(input);
        decoded.as_slice()
    } else {
        input
    };
    let mut out = Vec::with_capacity(src.len() + usize::from(transforms.dotprefix));
    if transforms.dotprefix && !src.starts_with(b".") {
        out.push(b'.');
    }
    if transforms.to_lowercase {
        out.extend(src.iter().map(u8::to_ascii_lowercase));
    } else {
        out.extend_from_slice(src);
    }
    out
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let hex_val = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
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
        _ => None,
    }
}

fn parse_reference(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"');
    let (scheme, value) = trimmed.split_once(',')?;
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    match scheme.trim().to_ascii_lowercase().as_str() {
        "url" => {
            if value.starts_with("http://") || value.starts_with("https://") {
                Some(value.to_string())
            } else {
                Some(format!("https://{value}"))
            }
        }
        "cve" => {
            let cve = value.trim_start_matches("CVE-").trim_start_matches("cve-");
            Some(format!("https://nvd.nist.gov/vuln/detail/CVE-{cve}"))
        }
        "md5" => Some(format!("https://www.virustotal.com/gui/file/{value}")),
        _ => None,
    }
}

fn parse_metadata_tags(raw: &str, tags: &mut Vec<String>) {
    for entry in raw.split(',') {
        let mut parts = entry.split_whitespace();
        let Some(key) = parts.next() else {
            continue;
        };
        let value: String = parts.collect::<Vec<_>>().join(" ");
        if value.is_empty() {
            continue;
        }
        match key.to_ascii_lowercase().as_str() {
            "mitre_technique_id" => {
                // ET Open uses `T1071_001` -> Sigma/ECS uses `attack.t1071.001`.
                let normalized = value.to_ascii_lowercase().replace('_', ".");
                if normalized.starts_with('t') {
                    push_unique(tags, format!("attack.{normalized}"));
                }
            }
            "mitre_tactic_name" => {
                let normalized = value.to_ascii_lowercase().replace([' ', '-'], "_");
                if !normalized.is_empty() {
                    push_unique(tags, format!("attack.{normalized}"));
                }
            }
            _ => {}
        }
    }
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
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
    let mut references: Vec<String> = Vec::new();
    let mut tags: Vec<String> = Vec::new();
    let mut current_buffer = default_sticky_buffer(&rule.protocol);
    let mut current_transforms = BufferTransforms::default();
    let mut contents: Vec<ContentMatch> = Vec::new();
    let mut pcres: Vec<LazyPcre> = Vec::new();
    let mut tls_version_eq: Option<String> = None;
    let mut urilen: Option<UriLenCheck> = None;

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
                severity = opt
                    .value
                    .as_deref()
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .and_then(severity_from_priority);
            }
            "classtype" => {
                if let Some(v) = opt.value {
                    let ct = v.trim().to_ascii_lowercase();
                    if !ct.is_empty() {
                        push_unique(&mut tags, format!("suricata.{ct}"));
                        classtype = Some(ct);
                    }
                }
            }
            "reference" => {
                if let Some(v) = opt.value.as_deref().and_then(parse_reference) {
                    if references.len() < 32 {
                        push_unique(&mut references, v);
                    }
                }
            }
            "metadata" => {
                if let Some(v) = opt.value.as_deref() {
                    parse_metadata_tags(v, &mut tags);
                }
            }
            "rev" | "gid" | "flow" | "threshold" | "detection_filter" | "target" | "noalert"
            | "app-layer-protocol" => {}

            // Sticky buffers: TLS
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
            "tls.certs" => {
                current_buffer = Some(StickyBuffer::TlsCerts);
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

            // Sticky buffers: DNS
            "dns.query" | "dns_query" => {
                current_buffer = Some(StickyBuffer::DnsQuery);
                current_transforms = BufferTransforms::default();
            }

            // Sticky buffers: SSH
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
            "ssh.hassh.server" | "hassh.server" => {
                current_buffer = Some(StickyBuffer::HasshServer);
                current_transforms = BufferTransforms::default();
            }

            // Sticky buffers: HTTP/1.x
            "http.method" => {
                current_buffer = Some(StickyBuffer::HttpMethod);
                current_transforms = BufferTransforms::default();
            }
            "http.uri" | "http.uri.raw" => {
                current_buffer = Some(StickyBuffer::HttpUri);
                current_transforms = BufferTransforms::default();
            }
            "http.host" | "http.host.raw" => {
                current_buffer = Some(StickyBuffer::HttpHost);
                current_transforms = BufferTransforms::default();
            }
            "http.user_agent" => {
                current_buffer = Some(StickyBuffer::HttpUserAgent);
                current_transforms = BufferTransforms::default();
            }
            "http.stat_code" => {
                current_buffer = Some(StickyBuffer::HttpStatCode);
                current_transforms = BufferTransforms::default();
            }
            "http.stat_msg" => {
                current_buffer = Some(StickyBuffer::HttpStatMsg);
                current_transforms = BufferTransforms::default();
            }
            "http.request_line" => {
                current_buffer = Some(StickyBuffer::HttpRequestLine);
                current_transforms = BufferTransforms::default();
            }
            "http.response_line" => {
                current_buffer = Some(StickyBuffer::HttpResponseLine);
                current_transforms = BufferTransforms::default();
            }
            "http.protocol" => {
                current_buffer = Some(StickyBuffer::HttpProtocol);
                current_transforms = BufferTransforms::default();
            }
            "http.header" | "http.header.raw" => {
                current_buffer = Some(StickyBuffer::HttpHeader);
                current_transforms = BufferTransforms::default();
            }
            "http.header_names" => {
                current_buffer = Some(StickyBuffer::HttpHeaderNames);
                current_transforms = BufferTransforms::default();
            }
            "http.content_type" => {
                current_buffer = Some(StickyBuffer::HttpContentType);
                current_transforms = BufferTransforms::default();
            }
            "http.cookie" => {
                current_buffer = Some(StickyBuffer::HttpCookie);
                current_transforms = BufferTransforms::default();
            }
            "http.referer" => {
                current_buffer = Some(StickyBuffer::HttpReferer);
                current_transforms = BufferTransforms::default();
            }
            "urilen" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("urilen missing value".into()))?;
                urilen = Some(UriLenCheck::parse(&raw).map_err(SkipReason::InvalidOption)?);
            }

            // Legacy Snort/Suricata HTTP content modifiers (follow `content:`)
            "http_method" => retarget_last(&mut contents, StickyBuffer::HttpMethod)?,
            "http_uri" | "http_raw_uri" => retarget_last(&mut contents, StickyBuffer::HttpUri)?,
            "http_host" | "http_raw_host" => retarget_last(&mut contents, StickyBuffer::HttpHost)?,
            "http_user_agent" => retarget_last(&mut contents, StickyBuffer::HttpUserAgent)?,
            "http_stat_code" => retarget_last(&mut contents, StickyBuffer::HttpStatCode)?,
            "http_stat_msg" => retarget_last(&mut contents, StickyBuffer::HttpStatMsg)?,
            "http_request_line" => retarget_last(&mut contents, StickyBuffer::HttpRequestLine)?,
            "http_protocol" => retarget_last(&mut contents, StickyBuffer::HttpProtocol)?,
            "http_header" | "http_raw_header" => {
                retarget_last(&mut contents, StickyBuffer::HttpHeader)?
            }
            "http_cookie" => retarget_last(&mut contents, StickyBuffer::HttpCookie)?,
            "uricontent" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("uricontent missing value".into()))?;
                let (negated, pattern) =
                    decode_content_bytes(&raw).map_err(SkipReason::InvalidOption)?;
                contents.push(ContentMatch {
                    buffer: StickyBuffer::HttpUri,
                    transforms: BufferTransforms::default(),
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
                    provisional_buffer: false,
                });
            }

            // Transforms
            "dotprefix" => current_transforms.dotprefix = true,
            "to_lowercase" => current_transforms.to_lowercase = true,
            "url_decode" => current_transforms.url_decode = true,

            // Content & modifiers
            "content" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("content missing value".into()))?;
                let (negated, pattern) =
                    decode_content_bytes(&raw).map_err(SkipReason::InvalidOption)?;
                // On `http` rules without a sticky buffer yet, a `content:` may
                // be followed by a legacy modifier like `http_uri;` or
                // `http_header;`. Mark it provisional and reject below if no
                // modifier ever claims it.
                let (buffer, provisional_buffer) = match current_buffer {
                    Some(buf) => (buf, false),
                    None if rule.protocol == RuleProtocol::Http => (StickyBuffer::HttpHeader, true),
                    None => {
                        return Err(SkipReason::UnsupportedKeyword(
                            "raw_payload_content".to_string(),
                        ))
                    }
                };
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
                    provisional_buffer,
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

    if contents.iter().any(|c| c.provisional_buffer) {
        return Err(SkipReason::UnsupportedKeyword(
            "raw_payload_content".to_string(),
        ));
    }

    let sid = sid.ok_or_else(|| SkipReason::InvalidOption("rule missing sid".into()))?;
    if msg.is_empty() {
        msg = format!("Suricata rule {sid}");
    }
    let severity = severity.unwrap_or_else(|| severity_from_classtype(classtype.as_deref()));
    let fast_pattern_buffer = select_fast_pattern(&contents).map(|c| c.buffer);
    let metadata = if tags.is_empty() && references.is_empty() {
        None
    } else {
        Some(SigmaRuleMetadata {
            tags,
            references,
            ..Default::default()
        })
    };

    Ok(CompiledRule {
        sid,
        msg,
        severity,
        metadata,
        protocol: rule.protocol,
        src_ip: rule.src_ip,
        src_port: rule.src_port,
        direction: rule.direction,
        dst_ip: rule.dst_ip,
        dst_port: rule.dst_port,
        contents,
        pcres,
        tls_version_eq,
        urilen,
        fast_pattern_buffer,
    })
}

fn retarget_last(contents: &mut [ContentMatch], buffer: StickyBuffer) -> Result<(), SkipReason> {
    let Some(last) = contents.last_mut() else {
        return Err(SkipReason::InvalidOption(
            "HTTP modifier without preceding content".into(),
        ));
    };
    last.buffer = buffer;
    last.provisional_buffer = false;
    Ok(())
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

/// Priority 1 is Suricata's most severe level. It maps to `high`, never to
/// `critical`, so a third-party ruleset cannot reach the default
/// `response.min_severity` on its own.
fn severity_from_priority(priority: u32) -> Option<AlertSeverity> {
    match priority {
        0 => None,
        1 => Some(AlertSeverity::High),
        2 => Some(AlertSeverity::Medium),
        3 => Some(AlertSeverity::Low),
        _ => Some(AlertSeverity::Informational),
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
    use crate::models::{
        DnsQueryFields, EventCategory, HttpTransactionFields, NetworkConnectionFields,
        SshHandshakeFields, TlsCertificateFields, TlsHandshakeFields,
    };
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
    fn severity_follows_priority_then_classtype() {
        for (options, expected) in [
            ("priority:1;", AlertSeverity::High),
            ("priority:2;", AlertSeverity::Medium),
            ("priority:3;", AlertSeverity::Low),
            ("priority:4;", AlertSeverity::Informational),
            ("priority:255;", AlertSeverity::Informational),
            ("priority:300;", AlertSeverity::Informational),
            // `priority` wins over `classtype`, whichever comes first.
            ("classtype:trojan-activity; priority:3;", AlertSeverity::Low),
            ("priority:3; classtype:trojan-activity;", AlertSeverity::Low),
            // An unusable priority falls back to `classtype`.
            (
                "priority:0; classtype:trojan-activity;",
                AlertSeverity::High,
            ),
            (
                "priority:x; classtype:policy-violation;",
                AlertSeverity::Low,
            ),
            ("", AlertSeverity::Medium),
        ] {
            let text = format!(
                "alert tcp any any -> any any (msg:\"Severity\"; {options} sid:900200; rev:1;)\n"
            );
            let (parsed, errs) = parse_rules(&text);
            assert!(errs.is_empty(), "{options}: {errs:?}");
            let engine = SuricataEngine::compile(parsed, 0, 1, default_home_net(), true);
            assert_eq!(engine.rules.len(), 1, "{options}");
            assert_eq!(engine.rules[0].severity, expected, "{options}");
        }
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
        assert_eq!(
            sids,
            vec!["suricata::900001", "suricata::900002", "suricata::900003"]
        );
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
        assert_eq!(alerts[0].rule_id.as_deref(), Some("suricata::900004"));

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
        assert_eq!(alerts[0].rule_id.as_deref(), Some("suricata::900005"));
    }

    #[test]
    fn matches_http_buffers_urilen_tls_certs_and_extracts_mitre_metadata() {
        let text = r#"
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET MALWARE Test HTTP Checkin"; urilen:14; http.method; content:"POST"; http.uri; content:"/gate.php?id=1"; startswith; http.user_agent; content:"EvilBot/1.0"; reference:url,example.test/report; reference:cve,2026-1234; classtype:trojan-activity; metadata:mitre_technique_id T1071_001, mitre_tactic_name Command_And_Control; sid:900101; rev:1;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"Legacy HTTP modifier form"; content:"POST"; http_method; content:"/gate.php"; http_uri; sid:900102; rev:1;)
alert tls any any -> any any (msg:"Havoc DER cert pattern"; tls.certs; content:"|de ad be ef|"; sid:900103; rev:1;)
"#;
        let (parsed, errs) = parse_rules(text);
        assert!(errs.is_empty(), "{errs:?}");
        let engine = SuricataEngine::compile(parsed, 0, 1, default_home_net(), true);
        assert_eq!(engine.rule_count(), 3);

        let http_ev = canonical(
            EventCategory::Network,
            EventFields::NetworkConnection(NetworkConnectionFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("52000".into()),
                destination_ip: Some("198.51.100.12".into()),
                destination_port: Some("80".into()),
                destination_hostname: Some("c2.example.test".into()),
                protocol: Some("tcp".into()),
                http: Some(Box::new(HttpTransactionFields {
                    method: Some("POST".into()),
                    uri: Some("/gate.php?id=1".into()),
                    version: Some("HTTP/1.1".into()),
                    request_line: Some("POST /gate.php?id=1 HTTP/1.1".into()),
                    host: Some("c2.example.test".into()),
                    user_agent: Some("EvilBot/1.0".into()),
                    status_code: Some(200),
                    status_msg: Some("OK".into()),
                    headers: Some("Host: c2.example.test\r\nUser-Agent: EvilBot/1.0\r\n".into()),
                    header_names: Some("\r\nHost\r\nUser-Agent\r\n".into()),
                    response_headers: None,
                    response_line: None,
                    content_type: None,
                    cookie: None,
                    referer: None,
                })),
                ..Default::default()
            }),
        );
        let alerts = engine.evaluate_event(&http_ev);
        assert_eq!(alerts.len(), 2);
        let meta = alerts[0].sigma_metadata.as_ref().expect("MITRE metadata");
        assert!(meta.tags.contains(&"attack.t1071.001".to_string()));
        assert!(meta
            .tags
            .contains(&"attack.command_and_control".to_string()));
        assert!(meta
            .references
            .contains(&"https://example.test/report".to_string()));
        assert!(meta
            .references
            .contains(&"https://nvd.nist.gov/vuln/detail/CVE-2026-1234".to_string()));

        let cert_ev = canonical(
            EventCategory::TlsHandshake,
            EventFields::TlsHandshake(TlsHandshakeFields {
                certificate: Some(Box::new(TlsCertificateFields {
                    subject: "CN=havoc".into(),
                    issuer: "CN=havoc".into(),
                    serial: "01".into(),
                    sha256: "AA".into(),
                    key_algorithm: "RSA".into(),
                    signature_algorithm: "SHA256-RSA".into(),
                    not_before: "2026-01-01T00:00:00Z".into(),
                    not_after: "2027-01-01T00:00:00Z".into(),
                    key_curve: None,
                    key_bits: Some(2048),
                    expired: false,
                    self_signed: true,
                    raw_der: vec![0x30, 0x82, 0xde, 0xad, 0xbe, 0xef, 0x00],
                })),
                ..Default::default()
            }),
        );
        let cert_alerts = engine.evaluate_event(&cert_ev);
        assert_eq!(cert_alerts.len(), 1);
        assert_eq!(cert_alerts[0].rule_id.as_deref(), Some("suricata::900103"));
    }
}
