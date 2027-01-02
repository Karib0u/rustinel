//! Panic-free, zero-`unsafe` parser for Suricata `.rules` files.
//!
//! Handles multi-line continuations (`\`), comments (`#`), CIDR/port lists,
//! `$HOME_NET` / `$EXTERNAL_NET`, direction (`->` / `<>`), quoted escapes,
//! `|hex|` content payloads, and PCRE `/pattern/flags` expressions.

use std::net::IpAddr;

use ipnetwork::IpNetwork;

/// Parsed Suricata rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Alert,
    Drop,
    Reject,
    Pass,
}

/// Protocol named in the rule header.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RuleProtocol {
    Tls,
    Ssh,
    Dns,
    Http,
    Tcp,
    Udp,
    Ip,
    Other(String),
}

impl RuleProtocol {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Tls => "tls",
            Self::Ssh => "ssh",
            Self::Dns => "dns",
            Self::Http => "http",
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Ip => "ip",
            Self::Other(other) => other,
        }
    }

    pub fn is_supported(&self) -> bool {
        !matches!(self, Self::Other(_))
    }
}

/// Direction operator in the rule header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    ToServer,
    Bidirectional,
}

/// One IP matcher item in a rule header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpMatcher {
    Any,
    HomeNet,
    ExternalNet,
    Network(IpNetwork),
    Negated(Box<IpMatcher>),
    List(Vec<IpMatcher>),
}

impl IpMatcher {
    pub fn matches(&self, ip: IpAddr, home_net: &[IpNetwork]) -> bool {
        match self {
            Self::Any => true,
            Self::HomeNet => home_net.iter().any(|net| net.contains(ip)),
            Self::ExternalNet => !home_net.iter().any(|net| net.contains(ip)),
            Self::Network(net) => net.contains(ip),
            Self::Negated(inner) => !inner.matches(ip, home_net),
            Self::List(items) => {
                let mut positive_exists = false;
                let mut positive_matched = false;
                for item in items {
                    if let Self::Negated(inner) = item {
                        if inner.matches(ip, home_net) {
                            return false;
                        }
                    } else {
                        positive_exists = true;
                        if item.matches(ip, home_net) {
                            positive_matched = true;
                        }
                    }
                }
                !positive_exists || positive_matched
            }
        }
    }

    /// Whether this matcher matches the monitored endpoint itself when an event
    /// (such as a local DNS query) carries no source IP address.
    pub fn matches_local_host(&self) -> bool {
        match self {
            Self::Any | Self::HomeNet => true,
            Self::ExternalNet | Self::Network(_) => false,
            Self::Negated(inner) => matches!(inner.as_ref(), Self::ExternalNet),
            Self::List(items) => {
                let mut positive_exists = false;
                let mut positive_matched = false;
                for item in items {
                    if let Self::Negated(inner) = item {
                        if matches!(inner.as_ref(), Self::HomeNet | Self::Any) {
                            return false;
                        }
                    } else {
                        positive_exists = true;
                        if item.matches_local_host() {
                            positive_matched = true;
                        }
                    }
                }
                !positive_exists || positive_matched
            }
        }
    }
}

/// One port matcher item in a rule header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortMatcher {
    Any,
    Exact(u16),
    Range(u16, u16),
    Negated(Box<PortMatcher>),
    List(Vec<PortMatcher>),
}

impl PortMatcher {
    pub fn matches(&self, port: u16) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(target) => port == *target,
            Self::Range(low, high) => port >= *low && port <= *high,
            Self::Negated(inner) => !inner.matches(port),
            Self::List(items) => {
                let mut positive_exists = false;
                let mut positive_matched = false;
                for item in items {
                    if let Self::Negated(inner) = item {
                        if inner.matches(port) {
                            return false;
                        }
                    } else {
                        positive_exists = true;
                        if item.matches(port) {
                            positive_matched = true;
                        }
                    }
                }
                !positive_exists || positive_matched
            }
        }
    }
}

/// One raw option `(key, Option<value>)` inside rule parentheses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleOption {
    pub key: String,
    pub value: Option<String>,
}

/// One parsed Suricata rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRule {
    pub line: usize,
    pub action: RuleAction,
    pub protocol: RuleProtocol,
    pub src_ip: IpMatcher,
    pub src_port: PortMatcher,
    pub direction: Direction,
    pub dst_ip: IpMatcher,
    pub dst_port: PortMatcher,
    pub options: Vec<RuleOption>,
}

/// Error parsing a rule line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

/// Join backslash-continued lines and parse every active rule in `text`.
pub fn parse_rules(text: &str) -> (Vec<ParsedRule>, Vec<ParseError>) {
    let mut rules = Vec::new();
    let mut errors = Vec::new();
    let mut logical = String::new();
    let mut start_line = 0usize;

    for (index, raw_line) in text.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw_line.trim();
        if logical.is_empty() {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = line_no;
        }
        if let Some(prefix) = trimmed.strip_suffix('\\') {
            logical.push_str(prefix);
            logical.push(' ');
            continue;
        }
        logical.push_str(trimmed);
        match parse_rule_line(&logical, start_line) {
            Ok(Some(rule)) => rules.push(rule),
            Ok(None) => {}
            Err(err) => errors.push(err),
        }
        logical.clear();
    }

    if !logical.is_empty() {
        match parse_rule_line(&logical, start_line) {
            Ok(Some(rule)) => rules.push(rule),
            Ok(None) => {}
            Err(err) => errors.push(err),
        }
    }

    (rules, errors)
}

/// Parse one logical Suricata rule line.
pub fn parse_rule_line(line: &str, line_no: usize) -> Result<Option<ParsedRule>, ParseError> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    let Some(open_paren) = find_options_open(trimmed) else {
        return Err(ParseError {
            line: line_no,
            message: "missing rule options '('".to_string(),
        });
    };
    let header_str = trimmed[..open_paren].trim();
    let rest = trimmed[open_paren + 1..].trim();
    let Some(body_str) = rest.strip_suffix(')') else {
        return Err(ParseError {
            line: line_no,
            message: "missing closing ')'".to_string(),
        });
    };

    let tokens = split_header_tokens(header_str);
    if tokens.len() != 7 {
        return Err(ParseError {
            line: line_no,
            message: format!("expected 7 header tokens, found {}", tokens.len()),
        });
    }

    let action = match tokens[0].to_ascii_lowercase().as_str() {
        "alert" => RuleAction::Alert,
        "drop" => RuleAction::Drop,
        "reject" | "rejectsrc" | "rejectdst" | "rejectboth" => RuleAction::Reject,
        "pass" => RuleAction::Pass,
        other => {
            return Err(ParseError {
                line: line_no,
                message: format!("unsupported rule action '{other}'"),
            });
        }
    };

    let protocol = match tokens[1].to_ascii_lowercase().as_str() {
        "tls" => RuleProtocol::Tls,
        "ssh" => RuleProtocol::Ssh,
        "dns" => RuleProtocol::Dns,
        "http" | "http1" | "http2" => RuleProtocol::Http,
        "tcp" | "tcp-pkt" | "tcp-stream" => RuleProtocol::Tcp,
        "udp" => RuleProtocol::Udp,
        "ip" | "pkthdr" => RuleProtocol::Ip,
        other => RuleProtocol::Other(other.to_string()),
    };

    let src_ip = parse_ip_matcher(tokens[2], line_no)?;
    let src_port = parse_port_matcher(tokens[3], line_no)?;
    let direction = match tokens[4] {
        "->" => Direction::ToServer,
        "<>" => Direction::Bidirectional,
        other => {
            return Err(ParseError {
                line: line_no,
                message: format!("invalid direction '{other}'"),
            });
        }
    };
    let dst_ip = parse_ip_matcher(tokens[5], line_no)?;
    let dst_port = parse_port_matcher(tokens[6], line_no)?;
    let options = parse_options(body_str, line_no)?;

    Ok(Some(ParsedRule {
        line: line_no,
        action,
        protocol,
        src_ip,
        src_port,
        direction,
        dst_ip,
        dst_port,
        options,
    }))
}

fn find_options_open(line: &str) -> Option<usize> {
    let mut bracket_depth = 0usize;
    for (idx, ch) in line.char_indices() {
        match ch {
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            '(' if bracket_depth == 0 => return Some(idx),
            _ => {}
        }
    }
    None
}

fn split_header_tokens(header: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    let mut start: Option<usize> = None;
    let mut bracket_depth = 0usize;
    for (idx, ch) in header.char_indices() {
        match ch {
            '[' => {
                if start.is_none() {
                    start = Some(idx);
                }
                bracket_depth += 1;
            }
            ']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
            }
            c if c.is_ascii_whitespace() && bracket_depth == 0 => {
                if let Some(s) = start.take() {
                    tokens.push(&header[s..idx]);
                }
            }
            _ => {
                if start.is_none() {
                    start = Some(idx);
                }
            }
        }
    }
    if let Some(s) = start {
        tokens.push(&header[s..]);
    }
    tokens
}

fn parse_ip_matcher(raw: &str, line_no: usize) -> Result<IpMatcher, ParseError> {
    parse_ip_matcher_depth(raw.trim(), line_no, 0)
}

fn parse_ip_matcher_depth(
    raw: &str,
    line_no: usize,
    depth: usize,
) -> Result<IpMatcher, ParseError> {
    if depth > 8 {
        return Err(ParseError {
            line: line_no,
            message: "IP group nesting too deep".to_string(),
        });
    }
    if let Some(rest) = raw.strip_prefix('!') {
        return Ok(IpMatcher::Negated(Box::new(parse_ip_matcher_depth(
            rest.trim(),
            line_no,
            depth + 1,
        )?)));
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let mut items = Vec::new();
        for part in split_top_level_commas(inner) {
            let part = part.trim();
            if !part.is_empty() {
                items.push(parse_ip_matcher_depth(part, line_no, depth + 1)?);
            }
        }
        return Ok(IpMatcher::List(items));
    }
    match raw {
        "any" | "$ANY" => Ok(IpMatcher::Any),
        "$HOME_NET" | "$HTTP_SERVERS" | "$SMTP_SERVERS" | "$SQL_SERVERS" | "$DNS_SERVERS"
        | "$SSH_SERVERS" | "$TELNET_SERVERS" | "$AIM_SERVERS" | "$DC_SERVERS" | "$DNP3_SERVER"
        | "$MODBUS_SERVER" | "$ENIP_SERVER" => Ok(IpMatcher::HomeNet),
        "$EXTERNAL_NET" => Ok(IpMatcher::ExternalNet),
        other if other.starts_with('$') => Ok(IpMatcher::Any),
        other => {
            if let Ok(net) = other.parse::<IpNetwork>() {
                Ok(IpMatcher::Network(net))
            } else if let Ok(ip) = other.parse::<IpAddr>() {
                Ok(IpMatcher::Network(IpNetwork::from(ip)))
            } else {
                Err(ParseError {
                    line: line_no,
                    message: format!("invalid IP specification '{other}'"),
                })
            }
        }
    }
}

fn parse_port_matcher(raw: &str, line_no: usize) -> Result<PortMatcher, ParseError> {
    parse_port_matcher_depth(raw.trim(), line_no, 0)
}

fn parse_port_matcher_depth(
    raw: &str,
    line_no: usize,
    depth: usize,
) -> Result<PortMatcher, ParseError> {
    if depth > 8 {
        return Err(ParseError {
            line: line_no,
            message: "port group nesting too deep".to_string(),
        });
    }
    if let Some(rest) = raw.strip_prefix('!') {
        return Ok(PortMatcher::Negated(Box::new(parse_port_matcher_depth(
            rest.trim(),
            line_no,
            depth + 1,
        )?)));
    }
    if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        let mut items = Vec::new();
        for part in split_top_level_commas(inner) {
            let part = part.trim();
            if !part.is_empty() {
                items.push(parse_port_matcher_depth(part, line_no, depth + 1)?);
            }
        }
        return Ok(PortMatcher::List(items));
    }
    match raw {
        "any" | "$ANY" => Ok(PortMatcher::Any),
        "$HTTP_PORTS" => Ok(PortMatcher::List(vec![
            PortMatcher::Exact(80),
            PortMatcher::Exact(8080),
            PortMatcher::Exact(8000),
            PortMatcher::Exact(8081),
            PortMatcher::Exact(8888),
        ])),
        "$HTTPS_PORTS" | "$TLS_PORTS" => Ok(PortMatcher::List(vec![
            PortMatcher::Exact(443),
            PortMatcher::Exact(8443),
        ])),
        "$SSH_PORTS" => Ok(PortMatcher::Exact(22)),
        "$DNS_PORTS" => Ok(PortMatcher::Exact(53)),
        other if other.starts_with('$') => Ok(PortMatcher::Any),
        other => {
            if let Some((a, b)) = other.split_once(':') {
                let low = if a.is_empty() {
                    0u16
                } else {
                    a.parse::<u16>().map_err(|_| ParseError {
                        line: line_no,
                        message: format!("invalid port range start '{a}'"),
                    })?
                };
                let high = if b.is_empty() {
                    u16::MAX
                } else {
                    b.parse::<u16>().map_err(|_| ParseError {
                        line: line_no,
                        message: format!("invalid port range end '{b}'"),
                    })?
                };
                Ok(PortMatcher::Range(low, high))
            } else {
                let port = other.parse::<u16>().map_err(|_| ParseError {
                    line: line_no,
                    message: format!("invalid port '{other}'"),
                })?;
                Ok(PortMatcher::Exact(port))
            }
        }
    }
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&input[start..]);
    parts
}

fn parse_options(body: &str, line_no: usize) -> Result<Vec<RuleOption>, ParseError> {
    let mut options = Vec::new();
    let bytes = body.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b':' && bytes[i] != b';' {
            i += 1;
        }
        let key = body[key_start..i].trim().to_ascii_lowercase();
        if i >= bytes.len() {
            if !key.is_empty() {
                options.push(RuleOption { key, value: None });
            }
            break;
        }
        if bytes[i] == b';' {
            i += 1;
            if !key.is_empty() {
                options.push(RuleOption { key, value: None });
            }
            continue;
        }
        // bytes[i] == b':'
        i += 1;
        let val_start = i;
        let mut in_quotes = false;
        let mut escaped = false;
        while i < bytes.len() {
            let b = bytes[i];
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if b == b'\\' && in_quotes {
                escaped = true;
                i += 1;
                continue;
            }
            if b == b'"' {
                if !in_quotes {
                    in_quotes = true;
                } else {
                    // Suricata option values end with `"` followed by optional
                    // whitespace and `;` (or `,` for multi-arg options, or end
                    // of the option body). An embedded unescaped `"` inside a
                    // quoted value (for example `pcre:"/^["']?post/Ri";` in ET
                    // Open SID 2029732) stays part of the value.
                    let mut look = i + 1;
                    while look < bytes.len() && bytes[look].is_ascii_whitespace() {
                        look += 1;
                    }
                    if look >= bytes.len() || bytes[look] == b';' || bytes[look] == b',' {
                        in_quotes = false;
                    }
                }
                i += 1;
                continue;
            }
            if b == b';' && !in_quotes {
                break;
            }
            i += 1;
        }
        if in_quotes {
            return Err(ParseError {
                line: line_no,
                message: format!("unterminated string in option '{key}'"),
            });
        }
        let value = body[val_start..i].trim().to_string();
        if i < bytes.len() && bytes[i] == b';' {
            i += 1;
        }
        if !key.is_empty() {
            options.push(RuleOption {
                key,
                value: Some(value),
            });
        }
    }

    Ok(options)
}

/// Decode a Suricata quoted string (stripping outer `"..."` and unescaping `\"`,
/// `\;`, `\\`) and `|de ad be ef|` hex byte blocks into raw bytes.
pub fn decode_content_bytes(raw: &str) -> Result<(bool, Vec<u8>), String> {
    let trimmed = raw.trim();
    let (negated, rest) = match trimmed.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, trimmed),
    };
    let inner = rest
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| format!("content value must be quoted: {raw}"))?;

    let mut out = Vec::with_capacity(inner.len());
    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                out.push(bytes[i + 1]);
                i += 2;
            }
            b'|' => {
                let Some(rel_end) = inner[i + 1..].find('|') else {
                    return Err("unterminated hex block in content".to_string());
                };
                let hex_str = &inner[i + 1..i + 1 + rel_end];
                let compact: String = hex_str
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                if !compact.len().is_multiple_of(2) {
                    return Err(format!("odd hex digit count in content: |{hex_str}|"));
                }
                let decoded = hex::decode(&compact)
                    .map_err(|_| format!("invalid hex in content: |{hex_str}|"))?;
                out.extend_from_slice(&decoded);
                i += 2 + rel_end;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok((negated, out))
}

/// Unquote a simple Suricata string option (such as `msg`).
pub fn unquote(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(next) = chars.next() {
                out.push(next);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Legacy Snort/Suricata PCRE single-letter HTTP sticky-buffer flags (`/U`,
/// `/H`, `/M`, `/C`, `/S`, `/Y`, `/V`, `/W`, `/I`, `/D`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PcreBufferOverride {
    HttpUri,
    HttpHeader,
    HttpMethod,
    HttpCookie,
    HttpStatCode,
    HttpStatMsg,
    HttpUserAgent,
    HttpHost,
}

/// Parse a Suricata `pcre:"/pattern/flags"` option and validate compilation
/// with Rust's linear-time `regex::bytes::RegexBuilder`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPcre {
    pub negated: bool,
    pub pattern: String,
    pub case_insensitive: bool,
    pub dot_matches_new_line: bool,
    pub multi_line: bool,
    pub ignore_whitespace: bool,
    pub relative: bool,
    pub buffer_override: Option<PcreBufferOverride>,
}

impl ParsedPcre {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (negated, rest) = match trimmed.strip_prefix('!') {
            Some(r) => (true, r.trim()),
            None => (false, trimmed),
        };
        let inner = rest
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(rest);
        let first = inner
            .chars()
            .next()
            .ok_or_else(|| "empty pcre".to_string())?;
        let delim = first;
        let body = &inner[delim.len_utf8()..];
        // Find the last unescaped delimiter.
        let mut end_pos = None;
        let mut escaped = false;
        for (idx, ch) in body.char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if ch == '\\' {
                escaped = true;
                continue;
            }
            if ch == delim {
                end_pos = Some(idx);
            }
        }
        let end_pos = end_pos.ok_or_else(|| "unterminated pcre delimiter".to_string())?;
        let pattern = body[..end_pos].to_string();
        let flags = &body[end_pos + delim.len_utf8()..];
        let mut case_insensitive = false;
        let mut dot_matches_new_line = false;
        let mut multi_line = false;
        let mut ignore_whitespace = false;
        let mut relative = false;
        let mut buffer_override: Option<PcreBufferOverride> = None;
        let mut set_override = |target: PcreBufferOverride| -> Result<(), String> {
            if buffer_override.is_some() {
                return Err("conflicting pcre buffer selector flags".to_string());
            }
            buffer_override = Some(target);
            Ok(())
        };
        for flag in flags.chars() {
            match flag {
                'i' => case_insensitive = true,
                's' => dot_matches_new_line = true,
                'm' => multi_line = true,
                'x' => ignore_whitespace = true,
                'R' => relative = true,
                // Override backtracking match limit — harmless under linear-time regex.
                'O' => {}
                // Legacy Snort/Suricata HTTP header/URI buffer selectors.
                'U' | 'I' => set_override(PcreBufferOverride::HttpUri)?,
                'H' | 'D' => set_override(PcreBufferOverride::HttpHeader)?,
                'M' => set_override(PcreBufferOverride::HttpMethod)?,
                'C' => set_override(PcreBufferOverride::HttpCookie)?,
                'S' => set_override(PcreBufferOverride::HttpStatCode)?,
                'Y' => set_override(PcreBufferOverride::HttpStatMsg)?,
                'V' => set_override(PcreBufferOverride::HttpUserAgent)?,
                'W' => set_override(PcreBufferOverride::HttpHost)?,
                // Unsupported flags (e.g. `P` HTTP body, `B` rawbytes, `A`, `E`, `G`, `K`, `Q`)
                // are rejected explicitly rather than silently ignored.
                other => return Err(format!("unsupported pcre flag '{other}'")),
            }
        }
        let parsed = Self {
            negated,
            pattern,
            case_insensitive,
            dot_matches_new_line,
            multi_line,
            ignore_whitespace,
            relative,
            buffer_override,
        };
        // Validate linear-time regex compatibility at load time.
        parsed.compile().map_err(|e| e.to_string())?;
        Ok(parsed)
    }

    pub fn compile(&self) -> Result<regex::bytes::Regex, regex::Error> {
        regex::bytes::RegexBuilder::new(&self.pattern)
            .unicode(false)
            .case_insensitive(self.case_insensitive)
            .dot_matches_new_line(self.dot_matches_new_line)
            .multi_line(self.multi_line)
            .ignore_whitespace(self.ignore_whitespace)
            .size_limit(2 * 1024 * 1024)
            .build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_suricata_tls_and_dns_rules() {
        let rules_text = r#"
# Comment line
alert tls $HOME_NET any -> $EXTERNAL_NET [443,8443] (msg:"Deprecated TLS 1.0"; tls.version:1.0; sid:900001; rev:1; priority:2;)
alert dns any any -> any 53 (msg:"Suspicious domain"; dns.query; dotprefix; content:".evil.example"; nocase; endswith; pcre:"/^[a-f0-9]{16,}\./i"; sid:900002; rev:1;)
alert tcp any any -> !10.0.0.0/8 1024:65535 (msg:"Hex test"; content:"|16 03 01|abc\"def"; sid:900003; rev:1;)
"#;
        let (rules, errors) = parse_rules(rules_text);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].protocol, RuleProtocol::Tls);
        assert_eq!(rules[1].protocol, RuleProtocol::Dns);
        let (neg, bytes) = decode_content_bytes(r#""|16 03 01|abc\"def""#).unwrap();
        assert!(!neg);
        assert_eq!(bytes, b"\x16\x03\x01abc\"def");
    }

    #[test]
    fn rejects_backtracking_lookaround_pcres_cleanly() {
        assert!(ParsedPcre::parse(r#""/^[a-z0-9]+$/i""#).is_ok());
        assert!(ParsedPcre::parse(r#""/(?!foo)bar/""#).is_err());
    }

    #[test]
    fn parses_pcre_with_embedded_quote_in_char_class() {
        let rule = r#"alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET PHISHING Common Unhidebody Function Observed in Phishing Landing"; flow:established,to_client; file.data; content:"function unhideBody()"; nocase; pcre:"/^["']?post/Ri"; sid:2029732; rev:2;)"#;
        let (rules, errors) = parse_rules(rule);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(rules.len(), 1);
        let pcre = rules[0]
            .options
            .iter()
            .find(|opt| opt.key == "pcre")
            .and_then(|opt| opt.value.as_deref());
        assert_eq!(pcre, Some(r#""/^["']?post/Ri""#));
    }
}
