//! Suricata-lite rule compilation and event evaluation throughput.
//!
//! ```sh
//! cargo bench --bench suricata_engine
//! ```

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use rustinel::models::{
    CanonicalEvent, DnsQueryFields, EventCategory, EventFields, NormalizedEvent,
    SshHandshakeFields, TlsHandshakeFields,
};
use rustinel::suricata::from_rules_str;
use rustinel::vocab::Platform;

fn build_synthetic_rules(count: usize) -> String {
    let mut out = String::with_capacity(count * 128);
    for i in 0..count {
        let sid = 900_000 + i;
        match i % 3 {
            0 => out.push_str(&format!(
                "alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:\"Synthetic TLS SNI {i}\"; tls.sni; dotprefix; content:\".c2-host-{i}.invalid\"; nocase; endswith; sid:{sid}; rev:1;)\n"
            )),
            1 => out.push_str(&format!(
                "alert dns $HOME_NET any -> any 53 (msg:\"Synthetic DNS {i}\"; dns.query; dotprefix; content:\".dga-{i}.invalid\"; nocase; endswith; sid:{sid}; rev:1;)\n"
            )),
            _ => out.push_str(&format!(
                "alert ssh any any -> any any (msg:\"Synthetic SSH {i}\"; ssh.software; content:\"BadSSH-{i:04}\"; nocase; sid:{sid}; rev:1;)\n"
            )),
        }
    }
    out
}

fn tls_event(sni: &str) -> CanonicalEvent {
    CanonicalEvent::from_normalized(NormalizedEvent {
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        source_seq: None,
        ingest_seq: 0,
        platform: Platform::Linux,
        provider: "ebpf".to_string(),
        category: EventCategory::TlsHandshake,
        event_id: 29,
        event_id_string: "29".to_string(),
        opcode: 0,
        fields: EventFields::TlsHandshake(TlsHandshakeFields {
            source_ip: Some("10.0.0.15".to_string()),
            source_port: Some("52341".to_string()),
            destination_ip: Some("203.0.113.44".to_string()),
            destination_port: Some("443".to_string()),
            server_name: Some(sni.to_string()),
            version: Some("1.3".to_string()),
            ja4: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".to_string()),
            ..Default::default()
        }),
        process_name: None,
        provenance: Default::default(),
        process_context: None,
    })
}

fn dns_event(query: &str) -> CanonicalEvent {
    CanonicalEvent::from_normalized(NormalizedEvent {
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        source_seq: None,
        ingest_seq: 0,
        platform: Platform::Linux,
        provider: "ebpf".to_string(),
        category: EventCategory::Dns,
        event_id: 22,
        event_id_string: "22".to_string(),
        opcode: 0,
        fields: EventFields::DnsQuery(DnsQueryFields {
            query_truncated: None,
            user: None,
            query_name: Some(query.to_string()),
            query_results: None,
            record_type: Some("A".to_string()),
            query_status: None,
            process_id: Some("1000".to_string()),
            image: Some("/usr/bin/curl".to_string()),
        }),
        process_name: None,
        provenance: Default::default(),
        process_context: None,
    })
}

fn ssh_event(software: &str) -> CanonicalEvent {
    CanonicalEvent::from_normalized(NormalizedEvent {
        timestamp: "2026-01-01T00:00:00Z".to_string(),
        source_seq: None,
        ingest_seq: 0,
        platform: Platform::Linux,
        provider: "ebpf".to_string(),
        category: EventCategory::SshHandshake,
        event_id: 30,
        event_id_string: "30".to_string(),
        opcode: 0,
        fields: EventFields::SshHandshake(SshHandshakeFields {
            source_ip: Some("10.0.0.15".to_string()),
            source_port: Some("52342".to_string()),
            destination_ip: Some("198.51.100.10".to_string()),
            destination_port: Some("22".to_string()),
            client_software: Some(software.to_string()),
            server_software: Some("OpenSSH_9.9".to_string()),
            ..Default::default()
        }),
        process_name: None,
        provenance: Default::default(),
        process_context: None,
    })
}

fn bench(c: &mut Criterion) {
    let rules_text = build_synthetic_rules(6_000);
    let engine = from_rules_str(&rules_text, &[], true);
    assert_eq!(engine.report().active_rules, 6_000);

    let mut group = c.benchmark_group("suricata_engine_6k");
    group.throughput(Throughput::Elements(1));

    let tls_miss = tls_event("api.github.com");
    let tls_hit = tls_event("sub.c2-host-3000.invalid");
    let dns_miss = dns_event("cdn.example.org");
    let ssh_hit = ssh_event("BadSSH-2999");

    assert!(engine.evaluate_event(&tls_miss).is_empty());
    assert_eq!(engine.evaluate_event(&tls_hit).len(), 1);
    assert!(engine.evaluate_event(&dns_miss).is_empty());
    assert_eq!(engine.evaluate_event(&ssh_hit).len(), 1);

    group.bench_function("tls_sni_miss", |b| {
        b.iter(|| black_box(engine.evaluate_event(black_box(&tls_miss))))
    });
    group.bench_function("tls_sni_hit", |b| {
        b.iter(|| black_box(engine.evaluate_event(black_box(&tls_hit))))
    });
    group.bench_function("dns_query_miss", |b| {
        b.iter(|| black_box(engine.evaluate_event(black_box(&dns_miss))))
    });
    group.bench_function("ssh_software_hit", |b| {
        b.iter(|| black_box(engine.evaluate_event(black_box(&ssh_hit))))
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
