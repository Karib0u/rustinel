//! Event projection, Aho-Corasick pre-filtering, and sticky-buffer step
//! evaluation for [`SuricataEngine`].

use std::net::IpAddr;

use ipnetwork::IpNetwork;

use super::super::parser::{Direction, IpMatcher, PortMatcher, RuleProtocol};
use super::types::{
    BufferStep, BufferTransforms, CompiledRule, ContentMatch, FlowDirection, StickyBuffer,
};
use super::SuricataEngine;
use crate::models::{Alert, CanonicalEvent, DetectionEngine, EventFields, NormalizedEvent};

/// Upper bound on match occurrences explored per `content` term during
/// relative (`distance`/`within`/`/R`) backtracking.
const MAX_MATCH_POSITIONS: usize = 64;
/// Upper bound on recursive evaluation steps per sticky buffer value.
const MAX_EVAL_BUDGET: usize = 256;

impl SuricataEngine {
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
