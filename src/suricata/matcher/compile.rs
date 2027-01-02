//! Compilation of parsed Suricata rules into indexed [`CompiledRule`] predicates.

use std::collections::HashMap;

use super::super::parser::{
    decode_content_bytes, unquote, ParsedPcre, ParsedRule, RuleAction, RuleProtocol,
};
use super::types::{
    AppLayerCheck, BufferStep, BufferTransforms, CompiledRule, ContentMatch, FlowDirection,
    LazyPcre, SizeCheck, SkipReason, StickyBuffer,
};
use crate::models::{AlertSeverity, SigmaRuleMetadata};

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

pub(super) fn select_fast_pattern(
    buffer_steps: &[(StickyBuffer, Vec<BufferStep>)],
) -> Option<&ContentMatch> {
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

pub(super) fn compile_rule(rule: ParsedRule) -> Result<CompiledRule, SkipReason> {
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
