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
    decode_content_bytes, unquote, Direction, IpMatcher, ParsedPcre, ParsedRule,
    PcreBufferOverride, PortMatcher, RuleAction, RuleProtocol,
};
use crate::models::{
    Alert, AlertSeverity, CanonicalEvent, DetectionEngine, EventFields, NormalizedEvent,
    SigmaRuleMetadata,
};

/// Upper bound on match occurrences explored per `content` term during
/// relative (`distance`/`within`/`/R`) backtracking.
const MAX_MATCH_POSITIONS: usize = 64;
/// Upper bound on recursive evaluation steps per sticky buffer value.
const MAX_EVAL_BUDGET: usize = 256;

/// Sticky buffer a `content`, `pcre`, or `bsize` matcher targets.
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

impl StickyBuffer {
    fn from_pcre_override(ov: PcreBufferOverride) -> Self {
        match ov {
            PcreBufferOverride::HttpUri => Self::HttpUri,
            PcreBufferOverride::HttpHeader => Self::HttpHeader,
            PcreBufferOverride::HttpMethod => Self::HttpMethod,
            PcreBufferOverride::HttpCookie => Self::HttpCookie,
            PcreBufferOverride::HttpStatCode => Self::HttpStatCode,
            PcreBufferOverride::HttpStatMsg => Self::HttpStatMsg,
            PcreBufferOverride::HttpUserAgent => Self::HttpUserAgent,
            PcreBufferOverride::HttpHost => Self::HttpHost,
        }
    }

    fn protocol(self) -> RuleProtocol {
        match self {
            Self::TlsSni
            | Self::TlsVersion
            | Self::TlsCipher
            | Self::TlsAlpn
            | Self::TlsCertSubject
            | Self::TlsCertIssuer
            | Self::TlsCertSerial
            | Self::TlsCertFingerprint
            | Self::TlsCerts
            | Self::Ja3Hash
            | Self::Ja3sHash
            | Self::Ja4Hash => RuleProtocol::Tls,
            Self::DnsQuery => RuleProtocol::Dns,
            Self::SshProto | Self::SshSoftware | Self::Hassh | Self::HasshServer => {
                RuleProtocol::Ssh
            }
            Self::HttpMethod
            | Self::HttpUri
            | Self::HttpHost
            | Self::HttpUserAgent
            | Self::HttpStatCode
            | Self::HttpStatMsg
            | Self::HttpRequestLine
            | Self::HttpResponseLine
            | Self::HttpProtocol
            | Self::HttpHeader
            | Self::HttpHeaderNames
            | Self::HttpContentType
            | Self::HttpCookie
            | Self::HttpReferer => RuleProtocol::Http,
        }
    }

    fn is_server_response_only(self) -> bool {
        matches!(
            self,
            Self::HttpStatCode
                | Self::HttpStatMsg
                | Self::HttpResponseLine
                | Self::TlsCertSubject
                | Self::TlsCertIssuer
                | Self::TlsCertSerial
                | Self::TlsCertFingerprint
                | Self::TlsCerts
                | Self::Ja3sHash
                | Self::HasshServer
        )
    }
}

/// Optional transforms applied to a sticky buffer before matching.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct BufferTransforms {
    dotprefix: bool,
    to_lowercase: bool,
    url_decode: bool,
}

/// Parsed `urilen` or `bsize` length predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SizeCheck {
    Eq(usize),
    Ne(usize),
    Gt(usize),
    Ge(usize),
    Lt(usize),
    Le(usize),
    Range(usize, usize),
}

impl SizeCheck {
    fn parse(raw: &str, keyword: &str) -> Result<Self, String> {
        let spec = raw.split(',').next().unwrap_or(raw).trim();
        if let Some((a, b)) = spec.split_once("<>") {
            let low = a
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid {keyword} range start '{a}'"))?;
            let high = b
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid {keyword} range end '{b}'"))?;
            return Ok(Self::Range(low, high));
        }
        if let Some(rest) = spec.strip_prefix("!=") {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Ne)
                .map_err(|_| format!("invalid {keyword} '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix(">=") {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Ge)
                .map_err(|_| format!("invalid {keyword} '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix("<=") {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Le)
                .map_err(|_| format!("invalid {keyword} '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix('>') {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Gt)
                .map_err(|_| format!("invalid {keyword} '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix('<') {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Lt)
                .map_err(|_| format!("invalid {keyword} '{spec}'"));
        }
        if let Some(rest) = spec.strip_prefix('=') {
            return rest
                .trim()
                .parse::<usize>()
                .map(Self::Eq)
                .map_err(|_| format!("invalid {keyword} '{spec}'"));
        }
        spec.parse::<usize>()
            .map(Self::Eq)
            .map_err(|_| format!("invalid {keyword} '{spec}'"))
    }

    fn matches(self, len: usize) -> bool {
        match self {
            Self::Eq(n) => len == n,
            Self::Ne(n) => len != n,
            Self::Gt(n) => len > n,
            Self::Ge(n) => len >= n,
            Self::Lt(n) => len < n,
            Self::Le(n) => len <= n,
            Self::Range(low, high) => len > low && len < high,
        }
    }
}

/// Direction constraint parsed from Suricata's `flow:` keyword.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum FlowDirection {
    #[default]
    Any,
    ToServer,
    ToClient,
}

/// Parsed `app-layer-protocol` predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppLayerCheck {
    negated: bool,
    protocol: RuleProtocol,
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

    fn find_end(&self, haystack: &[u8]) -> Option<usize> {
        let re = self
            .compiled
            .get_or_init(|| self.parsed.compile().ok())
            .as_ref()?;
        re.find(haystack).map(|m| m.end())
    }

    fn matches(&self, haystack: &[u8]) -> bool {
        let found = self.find_end(haystack).is_some();
        if self.parsed.negated {
            !found
        } else {
            found
        }
    }
}

/// Ordered predicate step evaluated against one sticky buffer.
#[derive(Debug)]
enum BufferStep {
    Content(ContentMatch),
    Pcre(LazyPcre),
    Bsize {
        transforms: BufferTransforms,
        check: SizeCheck,
    },
}

/// Flat step collected during option parsing before grouping by sticky buffer.
enum RawStep {
    Content(ContentMatch),
    Pcre(LazyPcre),
    Bsize {
        buffer: StickyBuffer,
        transforms: BufferTransforms,
        check: SizeCheck,
    },
}

impl RawStep {
    fn buffer(&self) -> StickyBuffer {
        match self {
            Self::Content(c) => c.buffer,
            Self::Pcre(p) => p.buffer,
            Self::Bsize { buffer, .. } => *buffer,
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
    flow_direction: FlowDirection,
    server_response_only: bool,
    dst_ip: IpMatcher,
    dst_port: PortMatcher,
    buffer_steps: Vec<(StickyBuffer, Vec<BufferStep>)>,
    tls_version_eq: Option<String>,
    urilen: Option<SizeCheck>,
    app_layer_checks: Vec<AppLayerCheck>,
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
        let mut scan_buffer = |buf: StickyBuffer, raw_bytes: &[u8]| {
            let Some((ac, rule_indices)) = self.ac_by_buffer.get(&buf) else {
                return;
            };
            for mat in ac.find_overlapping_iter(raw_bytes) {
                candidates.push(rule_indices[mat.pattern().as_usize()]);
            }
            let decoded_opt = raw_bytes.contains(&b'%').then(|| percent_decode(raw_bytes));
            if let Some(decoded) = decoded_opt.as_deref() {
                for mat in ac.find_overlapping_iter(decoded) {
                    candidates.push(rule_indices[mat.pattern().as_usize()]);
                }
            }
            if matches!(
                buf,
                StickyBuffer::TlsSni | StickyBuffer::DnsQuery | StickyBuffer::HttpHost
            ) {
                if !raw_bytes.starts_with(b".") {
                    let mut dotted = Vec::with_capacity(raw_bytes.len() + 1);
                    dotted.push(b'.');
                    dotted.extend_from_slice(raw_bytes);
                    for mat in ac.find_overlapping_iter(&dotted) {
                        candidates.push(rule_indices[mat.pattern().as_usize()]);
                    }
                }
                if let Some(decoded) = decoded_opt.as_deref() {
                    if !decoded.starts_with(b".") {
                        let mut dotted = Vec::with_capacity(decoded.len() + 1);
                        dotted.push(b'.');
                        dotted.extend_from_slice(decoded);
                        for mat in ac.find_overlapping_iter(&dotted) {
                            candidates.push(rule_indices[mat.pattern().as_usize()]);
                        }
                    }
                }
            }
        };

        for &(buf, raw_bytes) in &view.buffers {
            scan_buffer(buf, raw_bytes);
        }
        if let Some(stat_code) = view.owned_stat_code.as_deref() {
            scan_buffer(StickyBuffer::HttpStatCode, stat_code.as_bytes());
        }

        // 2. Rules without literal fast patterns (e.g. header-only, bsize-only, or tls.version-only).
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
        for check in &rule.app_layer_checks {
            let present = view.protocols.contains(&check.protocol);
            if check.negated == present {
                return false;
            }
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
        for (buf, steps) in &rule.buffer_steps {
            let values: Vec<&[u8]> = view.buffers_for(*buf).collect();
            if values.is_empty() {
                return false;
            }
            let matched = values.iter().any(|raw| {
                let mut budget = MAX_EVAL_BUDGET;
                eval_steps_on_value(raw, steps, 0, None, &mut budget)
            });
            if !matched {
                return false;
            }
        }
        true
    }
}

/// Recursively evaluate ordered `BufferStep`s on one sticky-buffer value,
/// backtracking across multiple occurrences of positive `content:` matches so
/// `distance`, `within`, and `/R` PCREs behave like Suricata.
fn eval_steps_on_value(
    raw: &[u8],
    steps: &[BufferStep],
    idx: usize,
    prev_end: Option<usize>,
    budget: &mut usize,
) -> bool {
    if idx == steps.len() {
        return true;
    }
    if *budget == 0 {
        return false;
    }
    *budget -= 1;

    match &steps[idx] {
        BufferStep::Bsize { transforms, check } => {
            let transformed = apply_transforms(raw, *transforms);
            check.matches(transformed.len())
                && eval_steps_on_value(raw, steps, idx + 1, prev_end, budget)
        }
        BufferStep::Content(content) => {
            let transformed = apply_transforms(raw, content.transforms);
            let positions = find_content_matches(&transformed, content, prev_end);
            if content.negated {
                positions.is_empty() && eval_steps_on_value(raw, steps, idx + 1, prev_end, budget)
            } else {
                positions
                    .into_iter()
                    .any(|end| eval_steps_on_value(raw, steps, idx + 1, Some(end), budget))
            }
        }
        BufferStep::Pcre(pcre) => {
            let transformed = apply_transforms(raw, pcre.transforms);
            if pcre.parsed.relative {
                let Some(start) = prev_end else {
                    return false;
                };
                if start > transformed.len() {
                    return false;
                }
                let slice = &transformed[start..];
                if pcre.parsed.negated {
                    pcre.find_end(slice).is_none()
                        && eval_steps_on_value(raw, steps, idx + 1, prev_end, budget)
                } else {
                    match pcre.find_end(slice) {
                        Some(rel_end) => {
                            eval_steps_on_value(raw, steps, idx + 1, Some(start + rel_end), budget)
                        }
                        None => false,
                    }
                }
            } else {
                pcre.matches(&transformed)
                    && eval_steps_on_value(raw, steps, idx + 1, prev_end, budget)
            }
        }
    }
}

/// Extracted view of one normalized event for Suricata evaluation.
struct EventView<'a> {
    protocols: Vec<RuleProtocol>,
    src_ip: Option<IpAddr>,
    src_port: Option<u16>,
    dst_ip: Option<IpAddr>,
    dst_port: Option<u16>,
    /// True when the event originates from the monitored endpoint itself
    /// without a source IP address (e.g. local DNS queries).
    src_is_local_host: bool,
    buffers: Vec<(StickyBuffer, &'a [u8])>,
    /// Owned string representations (such as HTTP status code digits) backed by
    /// the view so `buffers_for` and Aho-Corasick prefiltering see them uniformly.
    owned_stat_code: Option<String>,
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
                // Only advertise `RuleProtocol::Tls`: header-only `tcp`/`ip` rules
                // match the companion `NetworkConnection` event so they never alert twice.
                Some(Self {
                    protocols: vec![RuleProtocol::Tls],
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    src_is_local_host: false,
                    buffers,
                    owned_stat_code: None,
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
                    protocols: vec![RuleProtocol::Ssh],
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    src_is_local_host: false,
                    buffers,
                    owned_stat_code: None,
                })
            }
            EventFields::DnsQuery(f) => {
                if let Some(q) = f.query_name.as_deref() {
                    buffers.push((StickyBuffer::DnsQuery, q.as_bytes()));
                }
                Some(Self {
                    protocols: vec![RuleProtocol::Dns],
                    src_ip: None,
                    src_port: None,
                    dst_ip: None,
                    dst_port: Some(53),
                    src_is_local_host: true,
                    buffers,
                    owned_stat_code: None,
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
                // Only treat the connection as HTTP when cleartext HTTP/1.x headers
                // were actually parsed — never from DNS-cached `destination_hostname`
                // on TLS/443 or arbitrary TCP flows.
                if let Some(http) = f.http.as_deref() {
                    protocols.push(RuleProtocol::Http);
                    if let Some(m) = http.method.as_deref() {
                        buffers.push((StickyBuffer::HttpMethod, m.as_bytes()));
                    }
                    if let Some(u) = http.uri.as_deref() {
                        buffers.push((StickyBuffer::HttpUri, u.as_bytes()));
                    }
                    if let Some(h) = http.host.as_deref() {
                        buffers.push((StickyBuffer::HttpHost, h.as_bytes()));
                    } else if let Some(host) = f.destination_hostname.as_deref() {
                        buffers.push((StickyBuffer::HttpHost, host.as_bytes()));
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
                Some(Self {
                    protocols,
                    src_ip: f.source_ip.as_deref().and_then(|s| s.parse().ok()),
                    src_port: f.source_port.as_deref().and_then(|s| s.parse().ok()),
                    dst_ip: f.destination_ip.as_deref().and_then(|s| s.parse().ok()),
                    dst_port: f.destination_port.as_deref().and_then(|s| s.parse().ok()),
                    src_is_local_host: false,
                    buffers,
                    owned_stat_code,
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
            .then(|| self.owned_stat_code.as_deref().map(str::as_bytes))
            .flatten();
        self.buffers
            .iter()
            .filter_map(move |&(buf, val)| (buf == target).then_some(val))
            .chain(stat)
    }
}

fn header_matches(rule: &CompiledRule, view: &EventView<'_>, home_net: &[IpNetwork]) -> bool {
    let forward = || {
        ip_opt_matches(&rule.src_ip, view.src_ip, home_net, view.src_is_local_host)
            && port_opt_matches(&rule.src_port, view.src_port)
            && ip_opt_matches(&rule.dst_ip, view.dst_ip, home_net, false)
            && port_opt_matches(&rule.dst_port, view.dst_port)
    };
    let reversed = || {
        ip_opt_matches(&rule.src_ip, view.dst_ip, home_net, false)
            && port_opt_matches(&rule.src_port, view.dst_port)
            && ip_opt_matches(&rule.dst_ip, view.src_ip, home_net, view.src_is_local_host)
            && port_opt_matches(&rule.dst_port, view.src_port)
    };

    match rule.flow_direction {
        FlowDirection::ToServer => forward(),
        FlowDirection::ToClient => reversed(),
        FlowDirection::Any => {
            if forward() {
                return true;
            }
            if rule.direction == Direction::Bidirectional || rule.server_response_only {
                return reversed();
            }
            false
        }
    }
}

fn ip_opt_matches(
    matcher: &IpMatcher,
    value: Option<IpAddr>,
    home_net: &[IpNetwork],
    is_local_host: bool,
) -> bool {
    match (matcher, value) {
        (IpMatcher::Any, _) => true,
        (_, Some(ip)) => matcher.matches(ip, home_net),
        (_, None) if is_local_host => matcher.matches_local_host(),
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

/// Find matching end positions (up to [`MAX_MATCH_POSITIONS`]) for `content`
/// inside `haystack`, honoring `offset`, `depth`, `distance`, `within`,
/// `startswith`, and `endswith` (including both combined).
fn find_content_matches(
    haystack: &[u8],
    content: &ContentMatch,
    prev_end: Option<usize>,
) -> Vec<usize> {
    let pat = &content.pattern;
    if pat.is_empty() {
        return vec![prev_end.unwrap_or(0)];
    }
    let mut start = content.offset.unwrap_or(0);
    if let (Some(dist), Some(prev)) = (content.distance, prev_end) {
        let shifted = (prev as isize).saturating_add(dist);
        if shifted < 0 {
            return Vec::new();
        }
        start = start.max(shifted as usize);
    } else if content.distance.is_some() && prev_end.is_none() {
        return Vec::new();
    }
    if start >= haystack.len() {
        return Vec::new();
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
    } else if content.within.is_some() && prev_end.is_none() {
        return Vec::new();
    }
    if end <= start || end - start < pat.len() {
        return Vec::new();
    }
    let window = &haystack[start..end];

    if content.startswith && content.endswith {
        return if window.len() == pat.len() && bytes_eq(window, pat, content.nocase) {
            vec![end]
        } else {
            Vec::new()
        };
    }
    if content.startswith {
        return if bytes_eq(&window[..pat.len()], pat, content.nocase) {
            vec![start + pat.len()]
        } else {
            Vec::new()
        };
    }
    if content.endswith {
        let tail_start = window.len() - pat.len();
        return if bytes_eq(&window[tail_start..], pat, content.nocase) {
            vec![end]
        } else {
            Vec::new()
        };
    }

    let mut positions = Vec::new();
    for pos in 0..=window.len() - pat.len() {
        if bytes_eq(&window[pos..pos + pat.len()], pat, content.nocase) {
            positions.push(start + pos + pat.len());
            if positions.len() >= MAX_MATCH_POSITIONS {
                break;
            }
        }
    }
    positions
}

fn bytes_eq(a: &[u8], b: &[u8], nocase: bool) -> bool {
    if nocase {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn select_fast_pattern(buffer_steps: &[(StickyBuffer, Vec<BufferStep>)]) -> Option<&ContentMatch> {
    let mut best: Option<&ContentMatch> = None;
    for (_, steps) in buffer_steps {
        for step in steps {
            let BufferStep::Content(c) = step else {
                continue;
            };
            if c.negated || c.pattern.is_empty() {
                continue;
            }
            if c.fast_pattern {
                return Some(c);
            }
            if best.is_none_or(|prev| c.pattern.len() > prev.pattern.len()) {
                best = Some(c);
            }
        }
    }
    best
}

fn default_sticky_buffer(proto: &RuleProtocol) -> Option<StickyBuffer> {
    match proto {
        RuleProtocol::Dns => Some(StickyBuffer::DnsQuery),
        RuleProtocol::Tls => Some(StickyBuffer::TlsSni),
        RuleProtocol::Ssh => Some(StickyBuffer::SshSoftware),
        _ => None,
    }
}

fn parse_flow_direction(raw: &str) -> Result<FlowDirection, SkipReason> {
    let mut dir = FlowDirection::Any;
    for token in raw.split(',') {
        match token.trim().to_ascii_lowercase().as_str() {
            "" | "established" | "not_established" | "stateless" | "only_stream" | "no_stream" => {}
            "to_server" | "from_client" => {
                if dir == FlowDirection::ToClient {
                    return Err(SkipReason::InvalidOption(
                        "conflicting flow directions".into(),
                    ));
                }
                dir = FlowDirection::ToServer;
            }
            "to_client" | "from_server" => {
                if dir == FlowDirection::ToServer {
                    return Err(SkipReason::InvalidOption(
                        "conflicting flow directions".into(),
                    ));
                }
                dir = FlowDirection::ToClient;
            }
            other => return Err(SkipReason::UnsupportedKeyword(format!("flow:{other}"))),
        }
    }
    Ok(dir)
}

fn parse_app_layer_protocol(raw: &str) -> Result<AppLayerCheck, SkipReason> {
    let trimmed = raw.trim();
    let (negated, name) = match trimmed.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, trimmed),
    };
    let protocol = match name.to_ascii_lowercase().as_str() {
        "tls" => RuleProtocol::Tls,
        "ssh" => RuleProtocol::Ssh,
        "dns" => RuleProtocol::Dns,
        "http" | "http1" | "http2" => RuleProtocol::Http,
        _ => {
            return Err(SkipReason::UnsupportedKeyword(
                "app-layer-protocol".to_string(),
            ))
        }
    };
    Ok(AppLayerCheck { negated, protocol })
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

fn last_content_mut(steps: &mut [RawStep]) -> Result<&mut ContentMatch, SkipReason> {
    match steps.last_mut() {
        Some(RawStep::Content(c)) => Ok(c),
        _ => Err(SkipReason::InvalidOption(
            "content modifier without preceding content".into(),
        )),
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
    let mut flow_direction = FlowDirection::Any;
    let mut current_buffer = default_sticky_buffer(&rule.protocol);
    let mut current_transforms = BufferTransforms::default();
    let mut raw_steps: Vec<RawStep> = Vec::new();
    let mut tls_version_eq: Option<String> = None;
    let mut urilen: Option<SizeCheck> = None;
    let mut app_layer_checks: Vec<AppLayerCheck> = Vec::new();

    for opt in rule.options {
        match opt.key.as_str() {
            // Metadata & harmless bookkeeping options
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
            "flow" => {
                if let Some(v) = opt.value.as_deref() {
                    let parsed = parse_flow_direction(v)?;
                    if parsed != FlowDirection::Any {
                        if flow_direction != FlowDirection::Any && flow_direction != parsed {
                            return Err(SkipReason::InvalidOption(
                                "conflicting flow directions".into(),
                            ));
                        }
                        flow_direction = parsed;
                    }
                }
            }
            "app-layer-protocol" => {
                let raw = opt.value.ok_or_else(|| {
                    SkipReason::InvalidOption("app-layer-protocol missing value".into())
                })?;
                app_layer_checks.push(parse_app_layer_protocol(&raw)?);
            }
            "rev" | "gid" | "target" => {}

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
                urilen = Some(SizeCheck::parse(&raw, "urilen").map_err(SkipReason::InvalidOption)?);
            }

            // Legacy Snort/Suricata HTTP content modifiers (follow `content:`)
            "http_method" => retarget_last(&mut raw_steps, StickyBuffer::HttpMethod)?,
            "http_uri" | "http_raw_uri" => retarget_last(&mut raw_steps, StickyBuffer::HttpUri)?,
            "http_host" | "http_raw_host" => retarget_last(&mut raw_steps, StickyBuffer::HttpHost)?,
            "http_user_agent" => retarget_last(&mut raw_steps, StickyBuffer::HttpUserAgent)?,
            "http_stat_code" => retarget_last(&mut raw_steps, StickyBuffer::HttpStatCode)?,
            "http_stat_msg" => retarget_last(&mut raw_steps, StickyBuffer::HttpStatMsg)?,
            "http_request_line" => retarget_last(&mut raw_steps, StickyBuffer::HttpRequestLine)?,
            "http_protocol" => retarget_last(&mut raw_steps, StickyBuffer::HttpProtocol)?,
            "http_header" | "http_raw_header" => {
                retarget_last(&mut raw_steps, StickyBuffer::HttpHeader)?
            }
            "http_cookie" => retarget_last(&mut raw_steps, StickyBuffer::HttpCookie)?,
            "uricontent" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("uricontent missing value".into()))?;
                let (negated, pattern) =
                    decode_content_bytes(&raw).map_err(SkipReason::InvalidOption)?;
                raw_steps.push(RawStep::Content(ContentMatch {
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
                    fast_pattern: false,
                    provisional_buffer: false,
                }));
            }

            // Transforms
            "dotprefix" => current_transforms.dotprefix = true,
            "to_lowercase" => current_transforms.to_lowercase = true,
            "url_decode" => current_transforms.url_decode = true,

            // Sticky-buffer length check (valid before, after, or without `content:`)
            "bsize" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("bsize missing value".into()))?;
                let buffer = current_buffer.ok_or_else(|| {
                    SkipReason::UnsupportedKeyword("raw_payload_bsize".to_string())
                })?;
                let check = SizeCheck::parse(&raw, "bsize").map_err(SkipReason::InvalidOption)?;
                raw_steps.push(RawStep::Bsize {
                    buffer,
                    transforms: current_transforms,
                    check,
                });
            }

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
                raw_steps.push(RawStep::Content(ContentMatch {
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
                    fast_pattern: false,
                    provisional_buffer,
                }));
            }
            "nocase" => {
                last_content_mut(&mut raw_steps)?.nocase = true;
            }
            "startswith" => {
                last_content_mut(&mut raw_steps)?.startswith = true;
            }
            "endswith" => {
                last_content_mut(&mut raw_steps)?.endswith = true;
            }
            "fast_pattern" => {
                last_content_mut(&mut raw_steps)?.fast_pattern = true;
            }
            "depth" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("depth missing value".into()))?;
                let val = raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| SkipReason::InvalidOption(format!("invalid depth '{raw}'")))?;
                last_content_mut(&mut raw_steps)?.depth = Some(val);
            }
            "offset" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("offset missing value".into()))?;
                let val = raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| SkipReason::InvalidOption(format!("invalid offset '{raw}'")))?;
                last_content_mut(&mut raw_steps)?.offset = Some(val);
            }
            "distance" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("distance missing value".into()))?;
                let val = raw
                    .trim()
                    .parse::<isize>()
                    .map_err(|_| SkipReason::InvalidOption(format!("invalid distance '{raw}'")))?;
                last_content_mut(&mut raw_steps)?.distance = Some(val);
            }
            "within" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("within missing value".into()))?;
                let val = raw
                    .trim()
                    .parse::<usize>()
                    .map_err(|_| SkipReason::InvalidOption(format!("invalid within '{raw}'")))?;
                last_content_mut(&mut raw_steps)?.within = Some(val);
            }
            "pcre" => {
                let raw = opt
                    .value
                    .ok_or_else(|| SkipReason::InvalidOption("pcre missing value".into()))?;
                let parsed = ParsedPcre::parse(&raw).map_err(SkipReason::UnsupportedPcre)?;
                let (buffer, transforms) = match parsed.buffer_override {
                    Some(ov) => (
                        StickyBuffer::from_pcre_override(ov),
                        BufferTransforms::default(),
                    ),
                    None => (
                        current_buffer.ok_or_else(|| {
                            SkipReason::UnsupportedKeyword("raw_payload_pcre".to_string())
                        })?,
                        current_transforms,
                    ),
                };
                raw_steps.push(RawStep::Pcre(LazyPcre::new(buffer, transforms, parsed)));
            }

            // Explicit unsupported keywords (`noalert`, `threshold`,
            // `detection_filter`, `flowbits`, `http.request_body`, `file.data`,
            // `dsize`, etc.) — never silently ignored.
            other => return Err(SkipReason::UnsupportedKeyword(other.to_string())),
        }
    }

    if raw_steps
        .iter()
        .any(|s| matches!(s, RawStep::Content(c) if c.provisional_buffer))
    {
        return Err(SkipReason::UnsupportedKeyword(
            "raw_payload_content".to_string(),
        ));
    }

    // Group steps by sticky buffer while preserving option order within each buffer.
    let mut buffer_order: Vec<StickyBuffer> = Vec::new();
    let mut grouped: HashMap<StickyBuffer, Vec<BufferStep>> = HashMap::new();
    for step in raw_steps {
        let buf = step.buffer();
        if !grouped.contains_key(&buf) {
            buffer_order.push(buf);
        }
        let bucket = grouped.entry(buf).or_default();
        match step {
            RawStep::Content(c) => bucket.push(BufferStep::Content(c)),
            RawStep::Pcre(p) => {
                if p.parsed.relative
                    && !bucket
                        .iter()
                        .any(|s| matches!(s, BufferStep::Content(c) if !c.negated))
                {
                    return Err(SkipReason::UnsupportedPcre(
                        "relative pcre (/R) without preceding content in same buffer".into(),
                    ));
                }
                bucket.push(BufferStep::Pcre(p));
            }
            RawStep::Bsize {
                transforms, check, ..
            } => bucket.push(BufferStep::Bsize { transforms, check }),
        }
    }
    let buffer_steps: Vec<(StickyBuffer, Vec<BufferStep>)> = buffer_order
        .into_iter()
        .filter_map(|buf| grouped.remove(&buf).map(|steps| (buf, steps)))
        .collect();

    // Infer effective L7 protocol when a `tcp`/`udp`/`ip` rule uses L7 sticky buffers
    // so L7 rules match their L7 event once, while pure header-only TCP/UDP/IP rules
    // match only `NetworkConnection` (never alerting twice on TLS/SSH/DNS).
    let mut inferred_l7: Option<RuleProtocol> = None;
    for &(buf, _) in &buffer_steps {
        let p = buf.protocol();
        if let Some(prev) = &inferred_l7 {
            if *prev != p {
                return Err(SkipReason::UnsupportedKeyword(
                    "mixed_protocol_buffers".to_string(),
                ));
            }
        } else {
            inferred_l7 = Some(p);
        }
    }
    if tls_version_eq.is_some() {
        if inferred_l7
            .as_ref()
            .is_some_and(|p| *p != RuleProtocol::Tls)
        {
            return Err(SkipReason::UnsupportedKeyword(
                "mixed_protocol_buffers".to_string(),
            ));
        }
        inferred_l7 = Some(RuleProtocol::Tls);
    }
    if urilen.is_some() {
        if inferred_l7
            .as_ref()
            .is_some_and(|p| *p != RuleProtocol::Http)
        {
            return Err(SkipReason::UnsupportedKeyword(
                "mixed_protocol_buffers".to_string(),
            ));
        }
        inferred_l7 = Some(RuleProtocol::Http);
    }
    let effective_protocol = match (&rule.protocol, inferred_l7) {
        (RuleProtocol::Tcp | RuleProtocol::Udp | RuleProtocol::Ip, Some(l7)) => l7,
        _ => rule.protocol,
    };

    let server_response_only = !buffer_steps.is_empty()
        && buffer_steps
            .iter()
            .all(|(buf, _)| buf.is_server_response_only());

    let sid = sid.ok_or_else(|| SkipReason::InvalidOption("rule missing sid".into()))?;
    if msg.is_empty() {
        msg = format!("Suricata rule {sid}");
    }
    let severity = severity.unwrap_or_else(|| severity_from_classtype(classtype.as_deref()));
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
        protocol: effective_protocol,
        src_ip: rule.src_ip,
        src_port: rule.src_port,
        direction: rule.direction,
        flow_direction,
        server_response_only,
        dst_ip: rule.dst_ip,
        dst_port: rule.dst_port,
        buffer_steps,
        tls_version_eq,
        urilen,
        app_layer_checks,
    })
}

fn retarget_last(steps: &mut [RawStep], buffer: StickyBuffer) -> Result<(), SkipReason> {
    let last = last_content_mut(steps)?;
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

    fn http_event(
        method: &str,
        uri: &str,
        host: &str,
        ua: &str,
        stat_code: Option<u16>,
    ) -> CanonicalEvent {
        canonical(
            EventCategory::Network,
            EventFields::NetworkConnection(NetworkConnectionFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("52000".into()),
                destination_ip: Some("198.51.100.12".into()),
                destination_port: Some("80".into()),
                destination_hostname: Some(host.into()),
                protocol: Some("tcp".into()),
                http: Some(Box::new(HttpTransactionFields {
                    method: Some(method.into()),
                    uri: Some(uri.into()),
                    version: Some("HTTP/1.1".into()),
                    request_line: Some(format!("{method} {uri} HTTP/1.1")),
                    host: Some(host.into()),
                    user_agent: Some(ua.into()),
                    status_code: stat_code,
                    status_msg: stat_code.map(|_| "OK".into()),
                    headers: Some(format!("Host: {host}\r\nUser-Agent: {ua}\r\n")),
                    header_names: Some("\r\nHost\r\nUser-Agent\r\n".into()),
                    response_headers: None,
                    response_line: stat_code.map(|c| format!("HTTP/1.1 {c} OK")),
                    content_type: None,
                    cookie: None,
                    referer: None,
                })),
                ..Default::default()
            }),
        )
    }

    #[test]
    fn matches_tls_sni_version_ja4_ssh_and_dns_rules() {
        let text = r#"
alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"Deprecated TLS 1.0"; tls.version:1.0; sid:900001; rev:1; priority:2;)
alert tls any any -> any 443 (msg:"Evil SNI"; tls.sni; dotprefix; content:".evil.example"; nocase; endswith; sid:900002; rev:1; priority:1;)
alert tls any any -> any any (msg:"Known C2 JA4"; ja4.hash; content:"t13d1516h2_8daaf6152771_e5627efa2ab1"; bsize:36; sid:900003; rev:1;)
alert ssh any any -> any any (msg:"Legacy OpenSSH 7"; ssh.software; content:"OpenSSH_7."; startswith; sid:900004; rev:1;)
alert dns $HOME_NET any -> any 53 (msg:"Suspicious DGA DNS"; dns.query; dotprefix; content:".bad.test"; endswith; pcre:"/^\.[a-f0-9]{12,}\./i"; sid:900005; rev:1;)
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

        let http_ev = http_event(
            "POST",
            "/gate.php?id=1",
            "c2.example.test",
            "EvilBot/1.0",
            Some(200),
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
        assert_eq!(cert_alerts[0].rule_id.as_deref(), Some("sid:900103"));
    }

    #[test]
    fn regression_dns_home_net_matches_local_queries_but_not_external() {
        let text = r#"
alert dns $HOME_NET any -> any 53 (msg:"Local DNS match"; dns.query; content:"evil.test"; sid:910001; rev:1;)
alert dns $EXTERNAL_NET any -> any 53 (msg:"External DNS should not match"; dns.query; content:"evil.test"; sid:910002; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        let dns_ev = canonical(
            EventCategory::Dns,
            EventFields::DnsQuery(DnsQueryFields {
                user: None,
                query_name: Some("a.evil.test".into()),
                query_results: None,
                record_type: None,
                query_status: None,
                query_truncated: None,
                process_id: None,
                image: None,
            }),
        );
        let alerts = engine.evaluate_event(&dns_ev);
        let sids: Vec<_> = alerts.iter().filter_map(|a| a.rule_id.as_deref()).collect();
        assert_eq!(sids, vec!["sid:910001"]);
    }

    #[test]
    fn regression_server_response_rules_honor_flow_to_client() {
        let text = r#"
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Server 418"; flow:established,to_client; http.stat_code; content:"418"; sid:910010; rev:1;)
alert tls $EXTERNAL_NET any -> $HOME_NET any (msg:"Server cert match"; flow:established,from_server; tls.cert_subject; content:"EvilCA"; sid:910011; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Wrong flow direction"; flow:established,to_server; http.stat_code; content:"418"; sid:910012; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        assert_eq!(engine.rule_count(), 3);

        let ev = http_event("GET", "/", "example.test", "curl/8.0", Some(418));
        let alerts = engine.evaluate_event(&ev);
        let sids: Vec<_> = alerts.iter().filter_map(|a| a.rule_id.as_deref()).collect();
        assert_eq!(sids, vec!["sid:910010"]);

        let tls_ev = canonical(
            EventCategory::TlsHandshake,
            EventFields::TlsHandshake(TlsHandshakeFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("51234".into()),
                destination_ip: Some("198.51.100.7".into()),
                destination_port: Some("443".into()),
                certificate: Some(Box::new(TlsCertificateFields {
                    subject: "CN=EvilCA".into(),
                    issuer: "CN=EvilCA".into(),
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
                    raw_der: Vec::new(),
                })),
                ..Default::default()
            }),
        );
        let tls_alerts = engine.evaluate_event(&tls_ev);
        assert_eq!(tls_alerts.len(), 1);
        assert_eq!(tls_alerts[0].rule_id.as_deref(), Some("sid:910011"));
    }

    #[test]
    fn regression_url_decode_prefilters_percent_encoded_content() {
        let text = r#"
alert http any any -> any any (msg:"URL decoded stager"; http.uri; url_decode; content:"/admin/cmd.exe"; sid:910020; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        let ev = http_event(
            "GET",
            "/%61dmin/cmd%2eexe",
            "example.test",
            "curl/8.0",
            None,
        );
        let alerts = engine.evaluate_event(&ev);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].rule_id.as_deref(), Some("sid:910020"));
    }

    #[test]
    fn regression_pcre_relative_and_legacy_uri_flag_and_unsupported_flags() {
        let text = r#"
alert http any any -> any any (msg:"Relative PCRE match"; http.uri; content:"id="; pcre:"/^[0-9]{4}$/R"; sid:910030; rev:1;)
alert http any any -> any any (msg:"Legacy /U PCRE"; pcre:"/^\/gate\.php$/U"; sid:910031; rev:1;)
alert http any any -> any any (msg:"Unsupported /P body flag skipped"; pcre:"/body/P"; sid:910032; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        assert_eq!(engine.rule_count(), 2);
        assert_eq!(engine.report().skipped_pcre, 1);

        // Matches /R only when 4 digits immediately follow `id=`.
        let hit = http_event("GET", "/x?id=1234", "example.test", "curl/8.0", None);
        assert_eq!(engine.evaluate_event(&hit).len(), 1);
        let miss = http_event("GET", "/x?id=abc&z=1234", "example.test", "curl/8.0", None);
        assert!(engine.evaluate_event(&miss).is_empty());

        // Legacy `/U` targets `http.uri` even without explicit `http.uri;` sticky buffer.
        let uri_hit = http_event("GET", "/gate.php", "example.test", "curl/8.0", None);
        let sids: Vec<_> = engine
            .evaluate_event(&uri_hit)
            .into_iter()
            .filter_map(|a| a.rule_id)
            .collect();
        assert_eq!(sids, vec!["sid:910031"]);
    }

    #[test]
    fn regression_distance_within_backtracks_across_multiple_occurrences() {
        let text = r#"
alert http any any -> any any (msg:"Second foo followed by baz"; http.uri; content:"foo"; content:"baz"; distance:0; within:5; sid:910040; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        let hit = http_event(
            "GET",
            "/foo-long-gap-foo-baz",
            "example.test",
            "curl/8.0",
            None,
        );
        assert_eq!(engine.evaluate_event(&hit).len(), 1);
        let miss = http_event("GET", "/foo-long-gap-baz", "example.test", "curl/8.0", None);
        assert!(engine.evaluate_event(&miss).is_empty());
    }

    #[test]
    fn regression_startswith_and_endswith_combined_require_exact_match() {
        let text = r#"
alert tls any any -> any any (msg:"Exact SNI"; tls.sni; content:"exact.test"; startswith; endswith; sid:910050; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        let make_tls = |sni: &str| {
            canonical(
                EventCategory::TlsHandshake,
                EventFields::TlsHandshake(TlsHandshakeFields {
                    server_name: Some(sni.into()),
                    ..Default::default()
                }),
            )
        };
        assert_eq!(engine.evaluate_event(&make_tls("exact.test")).len(), 1);
        assert!(engine
            .evaluate_event(&make_tls("exact.test.evil.com"))
            .is_empty());
        assert!(engine
            .evaluate_event(&make_tls("sub.exact.test"))
            .is_empty());
    }

    #[test]
    fn regression_bsize_supports_comparisons_and_before_content() {
        let text = r#"
alert tls any any -> any any (msg:"bsize before content"; tls.sni; bsize:<10; content:"abc"; sid:910060; rev:1;)
alert tls any any -> any any (msg:"bsize greater than"; tls.sni; bsize:>12; content:"abc"; sid:910061; rev:1;)
alert tls any any -> any any (msg:"bsize range"; tls.sni; bsize:4<>8; sid:910062; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        assert_eq!(engine.rule_count(), 3);
        let make_tls = |sni: &str| {
            canonical(
                EventCategory::TlsHandshake,
                EventFields::TlsHandshake(TlsHandshakeFields {
                    server_name: Some(sni.into()),
                    ..Default::default()
                }),
            )
        };
        // len 6 ("abc123"): matches <10 and 4<>8, NOT >12
        let sids: Vec<_> = engine
            .evaluate_event(&make_tls("abc123"))
            .into_iter()
            .filter_map(|a| a.rule_id)
            .collect();
        assert_eq!(sids, vec!["sid:910060", "sid:910062"]);
        // len 15 ("abc123456789012"): matches >12 only
        let sids2: Vec<_> = engine
            .evaluate_event(&make_tls("abc123456789012"))
            .into_iter()
            .filter_map(|a| a.rule_id)
            .collect();
        assert_eq!(sids2, vec!["sid:910061"]);
    }

    #[test]
    fn regression_noalert_threshold_and_detection_filter_are_skipped_explicitly() {
        let text = r#"
alert tls any any -> any any (msg:"Noalert"; tls.sni; content:"a"; noalert; sid:910070; rev:1;)
alert tls any any -> any any (msg:"Threshold"; tls.sni; content:"a"; threshold:type threshold, track by_src, count 5, seconds 60; sid:910071; rev:1;)
alert tls any any -> any any (msg:"Detection filter"; tls.sni; content:"a"; detection_filter:track by_src, count 5, seconds 60; sid:910072; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        assert_eq!(engine.rule_count(), 0);
        assert_eq!(engine.report().skipped_keyword, 3);
    }

    #[test]
    fn regression_http_rules_never_fire_on_plain_https_with_hostname() {
        let text = r#"
alert http any any -> any any (msg:"HTTP Host match"; http.host; content:"example.com"; sid:910080; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        // Plain TLS/443 NetworkConnection with DNS-resolved DestinationHostname (http = None)
        let https_conn = canonical(
            EventCategory::Network,
            EventFields::NetworkConnection(NetworkConnectionFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("52000".into()),
                destination_ip: Some("93.184.216.34".into()),
                destination_port: Some("443".into()),
                destination_hostname: Some("example.com".into()),
                protocol: Some("tcp".into()),
                http: None,
                ..Default::default()
            }),
        );
        assert!(engine.evaluate_event(&https_conn).is_empty());
    }

    #[test]
    fn regression_port_only_tcp_rule_fires_once_not_on_tls_handshake() {
        let text = r#"
alert tcp $HOME_NET any -> $EXTERNAL_NET 4444 (msg:"C2 port 4444"; sid:910090; rev:1;)
"#;
        let engine = crate::suricata::from_rules_str(text, &[], true);
        let tcp_conn = canonical(
            EventCategory::Network,
            EventFields::NetworkConnection(NetworkConnectionFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("52000".into()),
                destination_ip: Some("198.51.100.5".into()),
                destination_port: Some("4444".into()),
                protocol: Some("tcp".into()),
                ..Default::default()
            }),
        );
        let tls_ev = canonical(
            EventCategory::TlsHandshake,
            EventFields::TlsHandshake(TlsHandshakeFields {
                source_ip: Some("10.0.0.5".into()),
                source_port: Some("52000".into()),
                destination_ip: Some("198.51.100.5".into()),
                destination_port: Some("4444".into()),
                server_name: Some("c2.example".into()),
                ..Default::default()
            }),
        );
        assert_eq!(engine.evaluate_event(&tcp_conn).len(), 1);
        assert!(engine.evaluate_event(&tls_ev).is_empty());
    }
}
