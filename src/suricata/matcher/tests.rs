use super::*;
use crate::models::{
    CanonicalEvent, DetectionEngine, DnsQueryFields, EventCategory, EventFields,
    HttpTransactionFields, NetworkConnectionFields, NormalizedEvent, SshHandshakeFields,
    TlsCertificateFields, TlsHandshakeFields,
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
