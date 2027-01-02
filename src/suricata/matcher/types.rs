//! Core compiled-rule, sticky-buffer, predicate, and compatibility-report types
//! shared between Suricata rule compilation and event evaluation.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use super::super::parser::{
    Direction, IpMatcher, ParsedPcre, PcreBufferOverride, PortMatcher, RuleProtocol,
};
use crate::models::{AlertSeverity, SigmaRuleMetadata};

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
    pub(super) fn from_pcre_override(ov: PcreBufferOverride) -> Self {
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

    pub(super) fn protocol(self) -> RuleProtocol {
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

    pub(super) fn is_server_response_only(self) -> bool {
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
pub(super) struct BufferTransforms {
    pub(super) dotprefix: bool,
    pub(super) to_lowercase: bool,
    pub(super) url_decode: bool,
}

/// Parsed `urilen` or `bsize` length predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SizeCheck {
    Eq(usize),
    Ne(usize),
    Gt(usize),
    Ge(usize),
    Lt(usize),
    Le(usize),
    Range(usize, usize),
}

impl SizeCheck {
    pub(super) fn parse(raw: &str, keyword: &str) -> Result<Self, String> {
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

    pub(super) fn matches(self, len: usize) -> bool {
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
pub(super) enum FlowDirection {
    #[default]
    Any,
    ToServer,
    ToClient,
}

/// Parsed `app-layer-protocol` predicate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AppLayerCheck {
    pub(super) negated: bool,
    pub(super) protocol: RuleProtocol,
}

/// One `content` predicate on a sticky buffer.
#[derive(Debug, Clone)]
pub(super) struct ContentMatch {
    pub(super) buffer: StickyBuffer,
    pub(super) transforms: BufferTransforms,
    pub(super) pattern: Vec<u8>,
    pub(super) negated: bool,
    pub(super) nocase: bool,
    pub(super) startswith: bool,
    pub(super) endswith: bool,
    pub(super) depth: Option<usize>,
    pub(super) offset: Option<usize>,
    pub(super) distance: Option<isize>,
    pub(super) within: Option<usize>,
    pub(super) fast_pattern: bool,
    /// True when the rule used a raw `content:` before a legacy modifier
    /// (`http_method`, `http_uri`, etc.) re-targeted its buffer.
    pub(super) provisional_buffer: bool,
}

/// One lazily compiled linear-time regex predicate on a sticky buffer.
#[derive(Debug)]
pub(super) struct LazyPcre {
    pub(super) buffer: StickyBuffer,
    pub(super) transforms: BufferTransforms,
    pub(super) parsed: ParsedPcre,
    compiled: OnceLock<Option<regex::bytes::Regex>>,
}

impl LazyPcre {
    pub(super) fn new(
        buffer: StickyBuffer,
        transforms: BufferTransforms,
        parsed: ParsedPcre,
    ) -> Self {
        Self {
            buffer,
            transforms,
            parsed,
            compiled: OnceLock::new(),
        }
    }

    pub(super) fn find_end(&self, haystack: &[u8]) -> Option<usize> {
        let re = self
            .compiled
            .get_or_init(|| self.parsed.compile().ok())
            .as_ref()?;
        re.find(haystack).map(|m| m.end())
    }

    pub(super) fn matches(&self, haystack: &[u8]) -> bool {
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
pub(super) enum BufferStep {
    Content(ContentMatch),
    Pcre(LazyPcre),
    Bsize {
        transforms: BufferTransforms,
        check: SizeCheck,
    },
}

/// Compiled rule ready for evaluation.
#[derive(Debug)]
pub(super) struct CompiledRule {
    pub(super) sid: u64,
    pub(super) msg: String,
    pub(super) severity: AlertSeverity,
    pub(super) metadata: Option<SigmaRuleMetadata>,
    pub(super) protocol: RuleProtocol,
    pub(super) src_ip: IpMatcher,
    pub(super) src_port: PortMatcher,
    pub(super) direction: Direction,
    pub(super) flow_direction: FlowDirection,
    pub(super) server_response_only: bool,
    pub(super) dst_ip: IpMatcher,
    pub(super) dst_port: PortMatcher,
    pub(super) buffer_steps: Vec<(StickyBuffer, Vec<BufferStep>)>,
    pub(super) tls_version_eq: Option<String>,
    pub(super) urilen: Option<SizeCheck>,
    pub(super) app_layer_checks: Vec<AppLayerCheck>,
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
