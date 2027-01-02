//! Cryptographic posture and PQC readiness report over recordings and PCAPs.
//!
//! Powered by `rustinel crypto report <RECORDING_OR_PCAP> [--json]`.
//! Follows NIST cryptographic transition timelines accurately:
//! - Safe-prime finite-field DH >= 2,048 bits (`ffdhe2048+`, SSH `group14-sha256+`)
//!   remains acceptable through 2028 and is never flagged as disallowed today.
//! - TLS 1.3 encrypts server certificates, so certificate findings cover TLS 1.2
//!   and older handshakes only.
//! - Standalone `x25519` and SSH algorithm mappings reflect Rustinel's policy
//!   interpretation of sub-384-bit / PQC transition guidance.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use serde::Serialize;

use super::{capture_file, Input};
use crate::models::{CanonicalEvent, EventFields, SshHandshakeFields, TlsHandshakeFields};

/// NIST Disallowed Now finding counts.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DisallowedCounts {
    pub tls_legacy_version: u64,
    pub tls_weak_cipher: u64,
    pub tls_short_dh: u64,
    pub tls_legacy_cert: u64,
    pub ssh_legacy_crypto: u64,
}

impl DisallowedCounts {
    pub fn total(&self) -> u64 {
        self.tls_legacy_version
            + self.tls_weak_cipher
            + self.tls_short_dh
            + self.tls_legacy_cert
            + self.ssh_legacy_crypto
    }
}

/// Sub-384-bit transition tracking counts (NIST Dec-2026 / Dec-2027).
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct TransitionCounts {
    pub tls_sub384_group: u64,
    pub tls_sub384_cert_tls12: u64,
    pub tls_no_forward_secrecy: u64,
}

/// Aggregated cryptographic posture and PQC readiness report.
#[derive(Debug, Clone, Default, Serialize)]
pub struct CryptoReport {
    pub source: String,
    pub events_scanned: u64,
    pub tls_total: u64,
    pub tls_completed: u64,
    pub tls_pqc: u64,
    pub tls_classical: u64,
    pub tls_pqc_percent: f64,
    pub quic_initial_total: u64,
    pub ssh_total: u64,
    pub ssh_pqc: u64,
    pub ssh_classical: u64,
    pub ssh_pqc_percent: f64,
    pub nist_disallowed_now: DisallowedCounts,
    pub transition: TransitionCounts,
    pub tls_versions: BTreeMap<String, u64>,
    pub tls_groups: BTreeMap<String, u64>,
    pub ssh_kex: BTreeMap<String, u64>,
    /// Client processes (Image) sending TLS 1.3 ClientHellos without offering PQC.
    pub pqc_client_blockers: Vec<(String, u64)>,
    /// Servers (ServerName or DestinationIp) that declined client-offered PQC.
    pub pqc_server_blockers: Vec<(String, u64)>,
}

/// Generate a [`CryptoReport`] from a `.pcap`/`.pcapng` capture or `rustinel capture` recording.
pub fn analyze_path(path: &Path) -> anyhow::Result<CryptoReport> {
    let input = Input::open(path)?;
    let platform = match &input {
        Input::Recording(recording) => recording.manifest().platform,
        Input::CaptureFile(_) => capture_file::host_platform(),
    };

    let mut acc = Accumulator::new(path.display().to_string());
    match &input {
        Input::Recording(recording) => {
            for event in recording.events()? {
                acc.observe(&event?);
            }
        }
        Input::CaptureFile(capture) => {
            let _ = capture.replay(platform, |event| {
                acc.observe(&event);
                Ok(())
            })?;
        }
    }

    Ok(acc.finish())
}

/// Run `rustinel crypto report` from the CLI.
///
/// Exits 0 when no NIST Disallowed Now findings exist, or 1 when disallowed
/// cryptography was observed.
pub fn run_cli(path: &Path, json: bool) -> anyhow::Result<i32> {
    let report = analyze_path(path)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        print!("{}", format_human(&report));
    }
    Ok(if report.nist_disallowed_now.total() > 0 {
        1
    } else {
        0
    })
}

struct Accumulator {
    report: CryptoReport,
    client_blockers: HashMap<String, u64>,
    server_blockers: HashMap<String, u64>,
}

impl Accumulator {
    fn new(source: String) -> Self {
        Self {
            report: CryptoReport {
                source,
                ..Default::default()
            },
            client_blockers: HashMap::new(),
            server_blockers: HashMap::new(),
        }
    }

    fn observe(&mut self, event: &CanonicalEvent) {
        self.report.events_scanned += 1;
        match &event.normalized().fields {
            EventFields::TlsHandshake(f) => self.observe_tls(f),
            EventFields::SshHandshake(f) => self.observe_ssh(f),
            _ => {}
        }
    }

    fn observe_tls(&mut self, f: &TlsHandshakeFields) {
        self.report.tls_total += 1;
        if f.ja4.as_deref().is_some_and(|j| j.starts_with('q')) {
            self.report.quic_initial_total += 1;
        }
        if let Some(ver) = f.version.as_deref() {
            self.report.tls_completed += 1;
            *self.report.tls_versions.entry(ver.to_string()).or_insert(0) += 1;
            if matches!(ver, "SSL 3.0" | "TLS 1.0" | "TLS 1.1") {
                self.report.nist_disallowed_now.tls_legacy_version += 1;
            }
        }
        if let Some(cipher) = f.cipher.as_deref() {
            if is_weak_tls_cipher(cipher) {
                self.report.nist_disallowed_now.tls_weak_cipher += 1;
            }
            if cipher.starts_with("TLS_RSA_WITH_") {
                self.report.transition.tls_no_forward_secrecy += 1;
            }
        }
        if let Some(bits) = f.dh_bits {
            if bits < 2048 {
                self.report.nist_disallowed_now.tls_short_dh += 1;
            }
        }
        if let Some(group) = f.group.as_deref() {
            *self.report.tls_groups.entry(group.to_string()).or_insert(0) += 1;
            if matches!(
                group,
                "secp192r1" | "secp224r1" | "secp256k1" | "secp256r1" | "x25519"
            ) {
                self.report.transition.tls_sub384_group += 1;
            }
        }
        if let Some(cert) = f.certificate.as_deref() {
            let weak_sig = matches!(
                cert.signature_algorithm.as_str(),
                "MD2-RSA" | "MD5-RSA" | "SHA1-RSA" | "ECDSA-SHA1" | "DSA-SHA1"
            );
            let short_rsa = cert.key_algorithm == "RSA" && cert.key_bits.is_some_and(|b| b < 2048);
            let is_dsa = cert.key_algorithm == "DSA";
            if weak_sig || short_rsa || is_dsa {
                self.report.nist_disallowed_now.tls_legacy_cert += 1;
            }
            if cert
                .key_curve
                .as_deref()
                .is_some_and(|c| matches!(c, "P-192" | "P-224" | "P-256" | "secp256k1" | "Ed25519"))
            {
                self.report.transition.tls_sub384_cert_tls12 += 1;
            }
        }

        let offered_pqc = f
            .offered_groups
            .iter()
            .any(|g| g.contains("MLKEM") || g.contains("Kyber"));

        match f.post_quantum {
            Some(true) => self.report.tls_pqc += 1,
            Some(false) => {
                self.report.tls_classical += 1;
                if offered_pqc {
                    let target = f
                        .server_name
                        .clone()
                        .or_else(|| f.destination_ip.clone())
                        .unwrap_or_else(|| "(unknown)".to_string());
                    *self.server_blockers.entry(target).or_insert(0) += 1;
                } else if f.client_version.as_deref() == Some("TLS 1.3") {
                    let actor = f
                        .image
                        .clone()
                        .unwrap_or_else(|| "(unattributed/capture-file)".to_string());
                    *self.client_blockers.entry(actor).or_insert(0) += 1;
                }
            }
            None => {}
        }
    }

    fn observe_ssh(&mut self, f: &SshHandshakeFields) {
        self.report.ssh_total += 1;
        if let Some(kex) = f.kex.as_deref() {
            *self.report.ssh_kex.entry(kex.to_string()).or_insert(0) += 1;
        }
        match f.post_quantum {
            Some(true) => self.report.ssh_pqc += 1,
            Some(false) => self.report.ssh_classical += 1,
            None => {}
        }
        let legacy_kex = f.kex.as_deref().is_some_and(|k| {
            matches!(
                k,
                "diffie-hellman-group1-sha1"
                    | "diffie-hellman-group14-sha1"
                    | "diffie-hellman-group-exchange-sha1"
            )
        });
        let short_dh = f.dh_bits.is_some_and(|b| b < 2048);
        let legacy_hk = f
            .host_key
            .as_deref()
            .is_some_and(|h| matches!(h, "ssh-dss" | "ssh-rsa"));
        let legacy_cipher = f.cipher.as_deref().is_some_and(|c| {
            matches!(
                c,
                "3des-cbc"
                    | "arcfour"
                    | "arcfour128"
                    | "arcfour256"
                    | "blowfish-cbc"
                    | "cast128-cbc"
                    | "none"
            )
        });
        let legacy_mac = f.mac.as_deref().is_some_and(|m| {
            matches!(
                m,
                "hmac-md5" | "hmac-md5-96" | "hmac-sha1" | "hmac-sha1-96" | "none"
            )
        });
        if legacy_kex || short_dh || legacy_hk || legacy_cipher || legacy_mac {
            self.report.nist_disallowed_now.ssh_legacy_crypto += 1;
        }
    }

    fn finish(mut self) -> CryptoReport {
        let tls_denom = self.report.tls_pqc + self.report.tls_classical;
        self.report.tls_pqc_percent = if tls_denom > 0 {
            (self.report.tls_pqc as f64 * 100.0) / tls_denom as f64
        } else {
            0.0
        };
        let ssh_denom = self.report.ssh_pqc + self.report.ssh_classical;
        self.report.ssh_pqc_percent = if ssh_denom > 0 {
            (self.report.ssh_pqc as f64 * 100.0) / ssh_denom as f64
        } else {
            0.0
        };
        self.report.pqc_client_blockers = top_ten(self.client_blockers);
        self.report.pqc_server_blockers = top_ten(self.server_blockers);
        self.report
    }
}

fn is_weak_tls_cipher(cipher: &str) -> bool {
    [
        "RC4", "3DES", "DES_CBC", "DES40", "NULL", "EXPORT", "IDEA", "RC2", "_MD5",
    ]
    .iter()
    .any(|needle| cipher.contains(needle))
}

fn top_ten(map: HashMap<String, u64>) -> Vec<(String, u64)> {
    let mut items: Vec<(String, u64)> = map.into_iter().collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    items.truncate(10);
    items
}

pub fn format_human(r: &CryptoReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Rustinel Cryptographic & PQC Report: {}\n",
        r.source
    ));
    out.push_str(&format!("  events scanned:      {}\n", r.events_scanned));
    out.push_str(&format!(
        "  TLS handshakes:      {} total ({} completed, {} QUIC Initial)\n",
        r.tls_total, r.tls_completed, r.quic_initial_total
    ));
    out.push_str(&format!(
        "  TLS PQC readiness:   {}/{} ({:.1}%)\n",
        r.tls_pqc,
        r.tls_pqc + r.tls_classical,
        r.tls_pqc_percent
    ));
    out.push_str(&format!(
        "  SSH handshakes:      {} total ({}/{} PQC, {:.1}%)\n",
        r.ssh_total,
        r.ssh_pqc,
        r.ssh_pqc + r.ssh_classical,
        r.ssh_pqc_percent
    ));
    out.push_str("\nNIST Disallowed Now:\n");
    out.push_str(&format!(
        "  legacy TLS/SSL version:      {}\n",
        r.nist_disallowed_now.tls_legacy_version
    ));
    out.push_str(&format!(
        "  weak TLS cipher:             {}\n",
        r.nist_disallowed_now.tls_weak_cipher
    ));
    out.push_str(&format!(
        "  TLS DH < 2048 bits:          {}\n",
        r.nist_disallowed_now.tls_short_dh
    ));
    out.push_str(&format!(
        "  weak TLS 1.2 cert/RSA<2048:  {}\n",
        r.nist_disallowed_now.tls_legacy_cert
    ));
    out.push_str(&format!(
        "  legacy SSH crypto:           {}\n",
        r.nist_disallowed_now.ssh_legacy_crypto
    ));
    out.push_str("\nTransition & Hygiene (note: TLS 1.3 hides server certs; x25519/SSH are policy mappings):\n");
    out.push_str(&format!(
        "  static RSA (no PFS):         {}\n",
        r.transition.tls_no_forward_secrecy
    ));
    out.push_str(&format!(
        "  TLS sub-384 group:           {}\n",
        r.transition.tls_sub384_group
    ));
    out.push_str(&format!(
        "  TLS 1.2 sub-384 cert:        {}\n",
        r.transition.tls_sub384_cert_tls12
    ));
    if !r.pqc_server_blockers.is_empty() {
        out.push_str("\nTop PQC Server/Proxy Blockers (client offered PQC, server declined):\n");
        for (target, count) in &r.pqc_server_blockers {
            out.push_str(&format!("  {count:4}x  {target}\n"));
        }
    }
    if !r.pqc_client_blockers.is_empty() {
        out.push_str("\nTop PQC Client Blockers (TLS 1.3 client did not offer PQC):\n");
        for (actor, count) in &r.pqc_client_blockers {
            out.push_str(&format!("  {count:4}x  {actor}\n"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn analyzes_handshakes_pcap_fixture_accurately() {
        let pcap = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/netinspect/handshakes.pcap");
        let report = analyze_path(&pcap).expect("analyze handshakes.pcap");
        assert!(report.tls_total >= 14);
        assert!(report.tls_pqc >= 1);
        assert_eq!(report.nist_disallowed_now.tls_legacy_version, 1);
        assert_eq!(report.nist_disallowed_now.tls_short_dh, 1);
        assert_eq!(report.nist_disallowed_now.tls_legacy_cert, 1);
        assert_eq!(report.transition.tls_no_forward_secrecy, 1);
        assert!(!report.pqc_server_blockers.is_empty());
        let text = format_human(&report);
        assert!(text.contains("TLS PQC readiness:"));
        assert!(text.contains("Top PQC Server/Proxy Blockers"));
    }
}
