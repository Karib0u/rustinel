//! The facts of a server certificate that a rule can judge.

use sha2::{Digest, Sha256};
use x509_parser::oid_registry::Oid;
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};

use crate::netinspect::wire::bit_length;

/// The certificate a server presented for itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    pub subject: String,
    pub issuer: String,
    /// Upper case hexadecimal, as ECS asks for.
    pub serial: String,
    /// SHA-256 of the whole certificate, in the upper case ECS asks for.
    pub sha256: String,
    pub key_algorithm: String,
    pub key_curve: Option<String>,
    pub key_bits: Option<usize>,
    pub signature_algorithm: String,
    /// Seconds since the Unix epoch.
    pub not_before: i64,
    pub not_after: i64,
    pub self_signed: bool,
    /// Raw DER bytes of the leaf certificate (capped at 16 KiB) for `tls.certs` rules.
    pub raw_der: Vec<u8>,
}

impl Certificate {
    pub(super) fn parse(der: &[u8]) -> Option<Self> {
        let (_, certificate) = X509Certificate::from_der(der).ok()?;
        let key = certificate.public_key();
        let algorithm = &key.algorithm.algorithm;
        let curve = key
            .algorithm
            .parameters
            .as_ref()
            .and_then(|parameters| parameters.as_oid().ok())
            .map(|oid| oid.to_id_string());
        let (key_algorithm, key_curve, key_bits) = match algorithm.to_id_string().as_str() {
            "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => (
                "RSA".to_string(),
                None,
                rsa_bits(&key.subject_public_key.data),
            ),
            "1.2.840.10045.2.1" => {
                let (name, bits) = named_curve(curve.as_deref());
                ("ECDSA".to_string(), name, bits)
            }
            "1.3.101.112" => (
                "Ed25519".to_string(),
                Some("Ed25519".to_string()),
                Some(256),
            ),
            "1.3.101.113" => ("Ed448".to_string(), Some("Ed448".to_string()), Some(456)),
            "1.2.840.10040.4.1" => ("DSA".to_string(), None, None),
            _ => (algorithm_name(algorithm), None, None),
        };
        Some(Self {
            subject: name(certificate.subject()),
            issuer: name(certificate.issuer()),
            serial: serial(certificate.raw_serial()),
            sha256: hex::encode_upper(Sha256::digest(der)),
            key_algorithm,
            key_curve,
            key_bits,
            signature_algorithm: algorithm_name(&certificate.signature_algorithm.algorithm),
            not_before: certificate.validity().not_before.timestamp(),
            not_after: certificate.validity().not_after.timestamp(),
            self_signed: certificate.subject().as_raw() == certificate.issuer().as_raw(),
            raw_der: der[..der.len().min(16_384)].to_vec(),
        })
    }
}

/// A distinguished name in certificate order. Its text is chosen by whoever
/// made the certificate, so control characters are escaped.
fn name(name: &X509Name<'_>) -> String {
    let mut out = String::new();
    for character in name.to_string().chars() {
        if character.is_control() {
            out.extend(character.escape_default());
        } else {
            out.push(character);
        }
    }
    out
}

/// DER puts a zero before a serial whose first bit is set.
fn serial(bytes: &[u8]) -> String {
    match bytes {
        [0, rest @ ..] if !rest.is_empty() => hex::encode_upper(rest),
        bytes => hex::encode_upper(bytes),
    }
}

/// The modulus size of a DER `RSAPublicKey`.
fn rsa_bits(key: &[u8]) -> Option<usize> {
    let (_, key) = x509_parser::public_key::RSAPublicKey::from_der(key).ok()?;
    bit_length(key.modulus)
}

fn named_curve(oid: Option<&str>) -> (Option<String>, Option<usize>) {
    let (name, bits) = match oid {
        Some("1.2.840.10045.3.1.1") => ("P-192", 192),
        Some("1.3.132.0.33") => ("P-224", 224),
        Some("1.2.840.10045.3.1.7") => ("P-256", 256),
        Some("1.3.132.0.34") => ("P-384", 384),
        Some("1.3.132.0.35") => ("P-521", 521),
        Some("1.3.132.0.10") => ("secp256k1", 256),
        Some("1.3.36.3.3.2.8.1.1.7") => ("brainpoolP256r1", 256),
        Some("1.3.36.3.3.2.8.1.1.11") => ("brainpoolP384r1", 384),
        Some("1.3.36.3.3.2.8.1.1.13") => ("brainpoolP512r1", 512),
        other => return (other.map(str::to_string), None),
    };
    (Some(name.to_string()), Some(bits))
}

/// An algorithm name, or the object identifier when it has none here.
fn algorithm_name(oid: &Oid<'_>) -> String {
    let id = oid.to_id_string();
    let name = match id.as_str() {
        "1.2.840.113549.1.1.2" => "MD2-RSA",
        "1.2.840.113549.1.1.4" => "MD5-RSA",
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => "SHA1-RSA",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "SHA256-RSA",
        "1.2.840.113549.1.1.12" => "SHA384-RSA",
        "1.2.840.113549.1.1.13" => "SHA512-RSA",
        "1.2.840.10045.4.1" => "ECDSA-SHA1",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        "1.2.840.10040.4.3" => "DSA-SHA1",
        "2.16.840.1.101.3.4.3.2" => "DSA-SHA256",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => return id,
    };
    name.to_string()
}
