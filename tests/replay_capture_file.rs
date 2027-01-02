//! Replaying a `pcap` file: real conversations in, Sigma and IOC alerts out.
//!
//! `tests/fixtures/netinspect/handshakes.pcap` holds connections between real
//! clients and servers. The expected values are what those tools printed when
//! the fixture was made, not what this parser first returned: the TLS ones are
//! below, the certificate and SSH ones in `handshakes.json`.
//! `tests/fixtures/netinspect/generate.py` makes a new one.

use std::path::{Path, PathBuf};

use rustinel::models::{
    EventFields, NormalizedEvent, SshHandshakeFields, TlsCertificateFields, TlsHandshakeFields,
};
use rustinel::netinspect::capture_file::CaptureReader;
use rustinel::netinspect::event::capture_file_event;
use rustinel::netinspect::flow::{FlowTable, Limits, Stats};
use rustinel::replay::{Format, Replay, ReplayOptions, ReplayReport};
use rustinel::sensor::Platform;

const LINKTYPE_ETHERNET: u32 = 1;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/netinspect/handshakes.pcap")
}

/// Every event of the fixture, with each frame cut to `snap_length`.
fn events(snap_length: usize) -> (Vec<NormalizedEvent>, Stats) {
    let file = std::fs::read(fixture()).expect("read fixture");
    let mut table = FlowTable::new(Limits::default());
    let mut out = Vec::new();
    for packet in CaptureReader::new(file.as_slice()).expect("header") {
        let packet = packet.expect("packet");
        assert_eq!(packet.link_type, LINKTYPE_ETHERNET);
        let kept = packet.data.len().min(snap_length);
        table.push_frame(
            packet.time_ns,
            packet.link_type,
            &packet.data[..kept],
            packet.wire_len,
            &mut out,
        );
    }
    table.finish(&mut out);
    let events = out
        .iter()
        .map(|conversation| capture_file_event(conversation, Platform::Linux, 1))
        .collect();
    (events, table.stats())
}

fn tls_handshakes(events: &[NormalizedEvent]) -> Vec<TlsHandshakeFields> {
    events
        .iter()
        .filter_map(|event| match &event.fields {
            EventFields::TlsHandshake(fields) => Some(fields.clone()),
            _ => None,
        })
        .collect()
}

fn truth(section: &str) -> serde_json::Map<String, serde_json::Value> {
    let text = std::fs::read_to_string(fixture().with_extension("json")).expect("read truth");
    let mut truth: serde_json::Value = serde_json::from_str(&text).expect("truth is JSON");
    match truth[section].take() {
        serde_json::Value::Object(cases) => cases,
        other => panic!("{section}: {other}"),
    }
}

fn named<'a>(fields: &'a [TlsHandshakeFields], name: &str) -> &'a TlsHandshakeFields {
    let host = format!("{name}.example.test");
    fields
        .iter()
        .find(|fields| fields.server_name.as_deref() == Some(&host))
        .unwrap_or_else(|| panic!("no handshake for {host}"))
}

#[test]
fn negotiated_values_match_what_each_client_reported() {
    let (events, stats) = events(usize::MAX);
    let fields = tls_handshakes(&events);
    assert_eq!((stats.tls, stats.ssh, stats.http, stats.dns), (15, 4, 1, 2));
    assert_eq!(events.len(), 22);
    assert_eq!(
        (stats.incomplete, stats.evicted, stats.cut_packets),
        (0, 0, 0)
    );

    // Name, version, cipher, group, prime size, post-quantum.
    let expected = [
        (
            "tls13-hybrid",
            "TLS 1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("X25519MLKEM768"),
            None,
            true,
        ),
        (
            "tls13-p256",
            "TLS 1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("secp256r1"),
            None,
            false,
        ),
        (
            "tls13-ffdhe2048",
            "TLS 1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("ffdhe2048"),
            None,
            false,
        ),
        (
            "tls13-retry",
            "TLS 1.3",
            "TLS_AES_256_GCM_SHA384",
            Some("secp384r1"),
            None,
            false,
        ),
        (
            "tls12-ecdhe-p256",
            "TLS 1.2",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            Some("secp256r1"),
            None,
            false,
        ),
        (
            "tls12-dhe-2048",
            "TLS 1.2",
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            None,
            Some(2048),
            false,
        ),
        (
            "tls12-dhe-1024",
            "TLS 1.2",
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            None,
            Some(1024),
            false,
        ),
        (
            "tls12-rsa",
            "TLS 1.2",
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            None,
            None,
            false,
        ),
        (
            "tls10",
            "TLS 1.0",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            Some("x25519"),
            None,
            false,
        ),
    ];
    for (name, version, cipher, group, dh_bits, post_quantum) in expected {
        let fields = named(&fields, name);
        assert_eq!(fields.version.as_deref(), Some(version), "{name}");
        assert_eq!(fields.cipher.as_deref(), Some(cipher), "{name}");
        assert_eq!(fields.group.as_deref(), group, "{name}");
        assert_eq!(fields.dh_bits, dh_bits, "{name}");
        assert_eq!(fields.post_quantum, Some(post_quantum), "{name}");
        assert_eq!(fields.destination_port.as_deref(), Some("443"), "{name}");
        assert_eq!(fields.alpn, ["h2", "http/1.1"], "{name}");
    }

    let refused = named(&fields, "refused");
    assert_eq!(refused.client_version.as_deref(), Some("TLS 1.2"));
    assert_eq!((&refused.version, &refused.post_quantum), (&None, &None));

    // Another TLS library, so not only OpenSSL's layout is covered.
    let curl = named(&fields, "curl");
    assert_eq!(curl.version.as_deref(), Some("TLS 1.3"));
    assert_eq!(curl.cipher.as_deref(), Some("TLS_CHACHA20_POLY1305_SHA256"));
}

#[test]
fn certificates_match_what_openssl_reads() {
    let fields = tls_handshakes(&events(usize::MAX).0);
    let algorithms = |name: &str| match name {
        "sha1WithRSAEncryption" => "SHA1-RSA",
        "sha256WithRSAEncryption" => "SHA256-RSA",
        "ecdsa-with-SHA256" => "ECDSA-SHA256",
        "ED25519" => "Ed25519",
        "rsaEncryption" => "RSA",
        "id-ecPublicKey" => "ECDSA",
        other => panic!("unmapped algorithm {other}"),
    };
    let certificates = truth("certificates");
    assert_eq!(certificates.len(), 4);
    for (name, truth) in &certificates {
        let text = |key: &str| truth[key].as_str().expect("text");
        let certificate: &TlsCertificateFields = named(&fields, name)
            .certificate
            .as_deref()
            .unwrap_or_else(|| panic!("{name} has no certificate"));
        assert_eq!(certificate.serial, text("serial"), "{name}");
        assert_eq!(certificate.sha256, text("sha256"), "{name}");
        assert_eq!(certificate.not_before, text("not_before"), "{name}");
        assert_eq!(certificate.not_after, text("not_after"), "{name}");
        assert_eq!(
            certificate.signature_algorithm,
            algorithms(text("signature")),
            "{name}"
        );
        assert_eq!(
            certificate.key_algorithm,
            algorithms(text("public_key")),
            "{name}"
        );
        // OpenSSL prints no size for an Ed25519 key.
        let bits = truth["bits"]
            .as_str()
            .map_or(256, |bits| bits.parse().unwrap());
        assert_eq!(certificate.key_bits, Some(bits), "{name}");
        assert_eq!(certificate.self_signed, truth["self_signed"], "{name}");
        assert_eq!(certificate.expired, name.ends_with("expired"), "{name}");
        assert_eq!(
            certificate.subject,
            format!("C=FR, O=Rustinel Test, CN={name}.example.test")
        );
    }
    let curve = |name: &str| {
        let certificate = named(&fields, name).certificate.as_deref();
        certificate.and_then(|certificate| certificate.key_curve.clone())
    };
    assert_eq!(curve("cert-p256").as_deref(), Some("P-256"));
    assert_eq!(curve("cert-ca-p384").as_deref(), Some("P-384"));
    assert_eq!(curve("cert-rsa1024-expired"), None);

    // TLS 1.3 encrypts the certificate, so there is nothing to read.
    for fields in &fields {
        let readable = fields
            .version
            .as_deref()
            .is_some_and(|version| version < "TLS 1.3");
        assert_eq!(
            fields.certificate.is_some(),
            readable,
            "{:?}",
            fields.server_name
        );
    }
}

#[test]
fn ssh_handshakes_match_what_the_client_reported() {
    let (events, _) = events(usize::MAX);
    let handshakes: Vec<&SshHandshakeFields> = events
        .iter()
        .filter_map(|event| match &event.fields {
            EventFields::SshHandshake(fields) => Some(fields),
            _ => None,
        })
        .collect();
    let cases = truth("ssh");
    assert_eq!((cases.len(), handshakes.len()), (4, 4));
    for (name, truth) in &cases {
        let text = |key: &str| truth[key].as_str();
        let fields = handshakes
            .iter()
            .find(|fields| fields.source_port.as_deref() == text("client_port"))
            .unwrap_or_else(|| panic!("no handshake for {name}"));
        assert_eq!(fields.destination_port.as_deref(), Some("22"), "{name}");
        assert_eq!(fields.client_software.as_deref(), text("client"), "{name}");
        assert_eq!(fields.server_software.as_deref(), text("server"), "{name}");
        assert_eq!(fields.server_protocol.as_deref(), Some("2.0"), "{name}");
        assert_eq!(fields.kex.as_deref(), text("kex"), "{name}");
        assert_eq!(fields.host_key.as_deref(), text("host_key"), "{name}");
        assert_eq!(fields.cipher.as_deref(), text("cipher"), "{name}");
        assert_eq!(fields.mac.as_deref(), text("mac"), "{name}");
        assert_eq!(fields.hassh.as_deref(), text("hassh"), "{name}");
        assert_eq!(
            fields.hassh_server.as_deref(),
            text("hassh_server"),
            "{name}"
        );
        assert_eq!(
            fields.dh_bits,
            text("dh_bits").map(|bits| bits.parse().unwrap()),
            "{name}"
        );
        assert_eq!(fields.post_quantum, Some(name == "ssh-default"), "{name}");
        assert_eq!(
            serde_json::json!(fields.client_kex_algorithms),
            truth["client_kex"]
        );
        assert_eq!(
            serde_json::json!(fields.server_kex_algorithms),
            truth["server_kex"]
        );
    }
}

#[test]
fn http_hosts_and_dns_answers_become_ordinary_events() {
    let (events, _) = events(usize::MAX);
    let get = |category: &str| -> Vec<&NormalizedEvent> {
        events
            .iter()
            .filter(|event| format!("{:?}", event.category) == category)
            .collect()
    };
    let http = get("Network")[0];
    assert_eq!(
        http.get_field("DestinationHostname"),
        Some("plain.example.test")
    );
    assert_eq!(http.get_field("DestinationPort"), Some("8080"));
    assert_eq!(http.get_field("Initiated"), None);
    let dns = get("Dns");
    for event in &dns {
        assert_eq!(event.get_field("QueryName"), Some("www.example.test"));
        assert_eq!(event.get_field("RecordType"), Some("A"));
    }
    assert_eq!(dns[0].get_field("QueryResults"), None);
    assert_eq!(
        dns[1].get_field("QueryResults"),
        Some("type:  5 real.example.test;192.0.2.77;")
    );
}

/// Every event keeps its contract, and comes back from a recording unchanged.
#[test]
fn events_keep_their_contract_and_survive_a_recording() {
    use rustinel::field_availability::{missing_always_fields, populated_never_fields};
    for platform in [Platform::Windows, Platform::Linux, Platform::MacOS] {
        for mut event in events(usize::MAX).0 {
            event.platform = platform;
            assert_eq!(missing_always_fields(&event), [""; 0], "{event:?}");
            assert_eq!(populated_never_fields(&event), [""; 0], "{event:?}");
            let recorded = serde_json::to_value(&event).expect("serialize");
            let replayed: NormalizedEvent =
                serde_json::from_value(recorded.clone()).expect("deserialize");
            assert_eq!(
                serde_json::to_value(&replayed).expect("serialize"),
                recorded
            );
        }
    }
}

/// The hybrid ClientHello does not fit in one frame, and its server name is in
/// the second. A short snap length must lose it and say so, not invent it.
#[test]
fn a_1500_byte_snap_length_loses_the_hybrid_handshake() {
    let (events, stats) = events(1_500);
    let fields = tls_handshakes(&events);
    assert!(stats.cut_packets > 0);
    assert!(stats.incomplete > 0);
    assert!(!fields
        .iter()
        .any(|fields| fields.server_name.as_deref() == Some("tls13-hybrid.example.test")));
}

fn write_config(root: &Path) -> PathBuf {
    let rules = root.join("sigma");
    let iocs = root.join("ioc");
    std::fs::create_dir_all(&rules).expect("rules directory");
    std::fs::create_dir_all(&iocs).expect("ioc directory");
    for (name, category, detection) in [
        ("weak-dh", "tls_handshake", "TlsDhBits|lt: 2048"),
        ("hybrid", "tls_handshake", "TlsPostQuantum: true\n        TlsOfferedGroups: X25519MLKEM768"),
        ("curve", "tls_handshake", "TlsGroup: secp256r1\n        ServerName|endswith: .example.test"),
        ("old-version", "tls_handshake", "TlsVersion:\n            - TLS 1.0\n            - TLS 1.1"),
        (
            "weak-certificate",
            "tls_handshake",
            "TlsCertKeyBits|lt: 2048\n        TlsCertKeyAlgorithm: RSA\n        TlsCertExpired: true",
        ),
        ("ssh-no-pq", "ssh_handshake", "SshPostQuantum: false\n        SshServerKexAlgorithms|contains: mlkem"),
        ("http-host", "network_connection", "DestinationHostname: plain.example.test"),
        ("dns-answer", "dns_query", "QueryResults|contains: 192.0.2.77"),
    ] {
        std::fs::write(
            rules.join(format!("{name}.yml")),
            format!(
                "title: {name}\nid: 00000000-0000-4000-8000-{:012}\nstatus: test\nlevel: medium\n\
                 logsource:\n    category: {category}\ndetection:\n    selection:\n        {detection}\n    condition: selection\n",
                name.len()
            ),
        )
        .expect("write rule");
    }
    let domains = iocs.join("domains.txt");
    std::fs::write(
        &domains,
        "curl.example.test\nplain.example.test\nreal.example.test\n",
    )
    .expect("write domains");
    let quoted = |path: &Path| path.display().to_string().replace('\\', "\\\\");
    let config = root.join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[scanner]\nsigma_enabled = true\nsigma_rules_path = \"{}\"\nyara_enabled = false\n\
             [ioc]\nenabled = true\ndomains_path = \"{}\"\n\
             [alerts]\ndirectory = \"{}\"\n[logging]\nlevel = \"error\"\ndirectory = \"{}\"\n",
            quoted(&rules),
            quoted(&domains),
            quoted(&root.join("alerts")),
            quoted(&root.join("logs")),
        ),
    )
    .expect("write config");
    config
}

fn replay(capture: &Path, root: &Path, format: Format) -> (String, ReplayReport) {
    let replay = Replay::prepare(&ReplayOptions {
        recording: capture.to_path_buf(),
        config_path: Some(write_config(root)),
        output: None,
        log_level: None,
    })
    .expect("prepare replay");
    let mut buffer = Vec::new();
    let report = replay.run(format, &mut buffer).expect("replay runs");
    (String::from_utf8(buffer).expect("output is utf-8"), report)
}

#[test]
fn sigma_rules_and_domain_indicators_fire_on_a_capture_file() {
    let root = tempfile::tempdir().expect("tempdir");
    let (output, report) = replay(&fixture(), root.path(), Format::Ecs);
    let alerts: Vec<serde_json::Value> = output
        .lines()
        .map(|line| serde_json::from_str(line).expect("alert is JSON"))
        .collect();
    let mut fired: Vec<(String, String)> = alerts
        .iter()
        .map(|alert| {
            let text = |key: &str| alert[key].as_str().unwrap_or_default().to_string();
            (
                text("rule.name"),
                text("tls.client.server_name").replace(".example.test", ""),
            )
        })
        .collect();
    fired.sort();
    let sigma: Vec<(&str, &str)> = fired
        .iter()
        .filter(|(rule, _)| !rule.starts_with("ioc:"))
        .map(|(rule, name)| (rule.as_str(), name.as_str()))
        .collect();
    assert_eq!(
        sigma,
        [
            // SSH, HTTP, and DNS alerts carry no TLS server name.
            ("curve", "tls12-ecdhe-p256"),
            ("curve", "tls13-p256"),
            ("dns-answer", ""),
            ("http-host", ""),
            ("hybrid", "tls13-hybrid"),
            ("old-version", "tls10"),
            ("ssh-no-pq", ""),
            ("ssh-no-pq", ""),
            ("ssh-no-pq", ""),
            ("weak-certificate", "cert-rsa1024-expired"),
            ("weak-dh", "tls12-dhe-1024"),
        ],
        "a 2048-bit safe prime must not match the small prime rule"
    );
    assert_eq!(
        (report.events, report.sigma_alerts, report.ioc_alerts),
        (22, 11, 3)
    );

    let hybrid = alerts
        .iter()
        .find(|alert| alert["rule.name"] == "hybrid")
        .expect("hybrid alert");
    for (key, value) in [
        ("event.dataset", "edr.tls"),
        ("event.action", "tls-handshake"),
        ("tls.version", "1.3"),
        ("tls.version_protocol", "tls"),
        ("tls.curve", "X25519MLKEM768"),
        ("network.protocol", "tls"),
        ("source.ip", "10.0.0.2"),
        ("destination.ip", "192.0.2.1"),
    ] {
        assert_eq!(hybrid[key], value, "{key}");
    }
    assert!(hybrid["edr.tls.client.ja4"]
        .as_str()
        .is_some_and(|ja4| ja4.starts_with("t13d")));
    assert_eq!(hybrid["edr.replay"]["recording"], "handshakes.pcap");
    assert!(hybrid.get("process.executable").is_none());
    assert!(hybrid.get("network.direction").is_none());

    let alert = |rule: &str| {
        alerts
            .iter()
            .find(|alert| alert["rule.name"] == rule)
            .unwrap_or_else(|| panic!("no {rule} alert"))
    };
    let certificate = alert("weak-certificate");
    assert_eq!(certificate["tls.server.x509.public_key_algorithm"], "RSA");
    assert_eq!(certificate["tls.server.x509.public_key_size"], 1_024);
    assert_eq!(
        certificate["tls.server.x509.not_after"],
        "2025-01-01T00:00:00Z"
    );
    assert_eq!(certificate["edr.tls.server.certificate_expired"], true);
    let ssh = alert("ssh-no-pq");
    assert_eq!(ssh["event.dataset"], "edr.ssh");
    assert_eq!(ssh["event.action"], "ssh-handshake");
    assert_eq!(ssh["edr.ssh.server.software"], "OpenSSH_10.6");
    assert_eq!(
        alert("http-host")["destination.domain"],
        "plain.example.test"
    );
}

#[test]
fn a_damaged_capture_reports_what_it_lost() {
    let root = tempfile::tempdir().expect("tempdir");
    let file = std::fs::read(fixture()).expect("read fixture");
    let cut = root.path().join("cut.pcap");
    std::fs::write(&cut, &file[..file.len() / 2]).expect("write capture");
    let (output, report) = replay(&cut, root.path(), Format::Console);
    assert!(report.events > 0);
    assert!(
        output.contains("ends in the middle of a packet"),
        "{output}"
    );

    let empty = root.path().join("empty.pcap");
    std::fs::write(&empty, &file[..24]).expect("write capture");
    let error = Replay::prepare(&ReplayOptions {
        recording: empty,
        config_path: Some(write_config(root.path())),
        ..ReplayOptions::default()
    })
    .err()
    .expect("an empty capture is refused");
    assert!(error.to_string().contains("has no packets"), "{error}");
}

/// No single damaged byte may panic: the release build aborts on one.
#[test]
fn damaged_bytes_never_panic() {
    let file = std::fs::read(fixture()).expect("read fixture");
    // Every 97th byte keeps this quick in a debug build. The fuzz targets
    // cover the rest.
    for at in (0..file.len()).step_by(97) {
        for value in [0x7f, 0xff] {
            let mut damaged = file.to_vec();
            damaged[at] = value;
            let Ok(reader) = CaptureReader::new(damaged.as_slice()) else {
                continue;
            };
            let mut table = FlowTable::new(Limits::default());
            let mut out = Vec::new();
            for packet in reader.map_while(Result::ok) {
                table.push_frame(
                    packet.time_ns,
                    packet.link_type,
                    &packet.data,
                    packet.wire_len,
                    &mut out,
                );
            }
            table.finish(&mut out);
            for conversation in &out {
                capture_file_event(conversation, Platform::Linux, 1);
            }
        }
    }
}
