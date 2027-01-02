---
description: Run Suricata .rules files on TLS, SSH, HTTP, and DNS metadata with process context, and check which rules Rustinel supports.
---

# Suricata support

!!! info "Needs a release after 1.14.0"

    Version 1.14.0 and earlier reject these options and do not start with them.

Rustinel includes an optional Suricata-lite detection engine that evaluates standard `.rules` files (such as Emerging Threats Open) directly against Rustinel's normalized TLS handshake, SSH handshake, DNS query, and network connection events.

It runs inline alongside Sigma, YARA, and IOC detection with process context (`Image`, `User`, `ProcessId`) attached to every alert, with no separate NIDS process and no raw packet payload recording.

## Configuration

Enable Suricata rules in `config.toml`:

```toml
[network_inspection]
enabled = true

[scanner]
suricata_enabled = true
suricata_rules_path = "rules/current/suricata"
# Optional override for $HOME_NET (defaults to RFC 1918 private ranges and fc00::/7)
# suricata_home_net = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
```

`suricata_rules_path` accepts either a single `.rules` file or a directory scanned recursively for `*.rules` files.

When `[reload] enabled = true`, changes to `suricata_rules_path` trigger an atomic hot reload of the Suricata engine.
If all discovered `.rules` files fail to parse or fail rule-input trust checks, the reload is rejected and the previous active engine remains in place.

## Supported rule surface

Rustinel implements a focused, panic-free, zero-`unsafe` subset of Suricata 7.x syntax designed for endpoint handshake and DNS metadata:

### Protocols

- `tls`: evaluated against `tls_handshake` events (`[network_inspection] enabled = true` or PCAP replay)
- `ssh`: evaluated against `ssh_handshake` events
- `http`: evaluated against cleartext HTTP/1.x header metadata on `network_connection` events (`[network_inspection] enabled = true` or PCAP replay)
- `dns`: evaluated against `dns_query` events
- `tcp`, `udp`, `ip`: header-only rules (CIDR, port ranges, `$HOME_NET`, `$EXTERNAL_NET`) evaluated against `network_connection` events

### Sticky buffers and keywords

| Category | Supported keywords |
| --- | --- |
| TLS | `tls.sni`, `tls_sni`, `tls.version`, `tls.cert_subject`, `tls.cert_issuer`, `tls.cert_serial`, `tls.cert_fingerprint`, `tls.certs`, `tls.alpn`, `ja3.hash`, `ja3s.hash`, `ja4.hash` |
| HTTP | `http.method`, `http.uri`, `http.uri.raw`, `http.host`, `http.host.raw`, `http.user_agent`, `http.stat_code`, `http.stat_msg`, `http.request_line`, `http.response_line`, `http.protocol`, `http.header`, `http.header.raw`, `http.header_names`, `http.content_type`, `http.cookie`, `http.referer`, `urilen`, plus legacy `http_*` modifiers and `uricontent` |
| SSH | `ssh.proto`, `ssh.software`, `ssh.hassh`, `ssh.hassh.server` |
| DNS | `dns.query`, `dns_query` |
| Matching | `content` (including `|hex|` blocks and `!` negation), `nocase`, `startswith`, `endswith`, `dotprefix`, `to_lowercase`, `url_decode`, `bsize` (including `<`, `<=`, `>`, `>=`, `=`, `!=`, and `<>` ranges), `depth`, `offset`, `distance`, `within`, `fast_pattern` |
| Regex | `pcre` (compiled lazily with Rust's linear-time `regex::bytes` engine; supports `/i`, `/s`, `/m`, `/x`, `/R`, `/O`, and legacy HTTP buffer flags `/U`, `/I`, `/H`, `/D`, `/M`, `/C`, `/S`, `/Y`, `/V`, `/W`; lookarounds, backreferences, and unsupported flags such as `/P` or `/B` are skipped explicitly) |
| Metadata | `msg`, `sid`, `rev`, `classtype`, `priority`, `reference` (mapped to ECS `rule.reference`), `metadata` (`mitre_technique_id` and `mitre_tactic_name` mapped to ECS `threat.*`), `flow` (`to_server`/`from_client`, `to_client`/`from_server`), `app-layer-protocol` |

Rules that inspect message bodies, rate-limiting/suppression modifiers, or stateful cross-packet flags (`http.request_body`, `http.response_body`, `file.data`, `flowbits`, `noalert`, `threshold`, `detection_filter`, `dsize`, etc.) or unsupported protocols are **skipped explicitly**, never silently truncated into broader matches.

## Compatibility diagnostics (`suricata doctor`)

Inspect any `.rules` file or directory before deploying it:

```bash
rustinel suricata doctor --rules examples/suricata/rustinel-showcase.rules
rustinel suricata doctor --rules /path/to/emerging-all.rules --json
```

`suricata doctor` reports:

- Total parsed rules and active rules loaded
- Exact counts skipped by protocol, unsupported keyword, non-alert action, or unsupported PCRE
- Parse errors (zero on standard ET Open 7.x rulesets)
- Top blocking keywords across skipped rules

## Replay and alerts

`rustinel replay` evaluates enabled Suricata rules over both recorded event captures and PCAP files (when `[scanner] suricata_enabled = true` in the active config).

Suricata alerts are emitted in the same ECS NDJSON format as Sigma, YARA, and IOC alerts:

- `edr.rule.engine`: `"Suricata"`
- `rule.id`: `"sid:<sid>"`
- `rule.name`: the rule's `msg`
- `event.dataset`: `edr.tls`, `edr.ssh`, `edr.dns`, or `edr.network`
- Severity is mapped from `priority` (`1` -> `critical`, `2` -> `high`, `3` -> `medium`, `4` -> `low`), falling back to `classtype` and then `medium`.
  A priority 1 rule is `critical`, so it reaches the default [active response](active-response.md) threshold.

## Performance

Active rules are indexed per sticky buffer using SIMD Aho-Corasick (`aho-corasick`) prefiltering.
Events that do not match any indexed literal in an active buffer exit without running regex or per-rule checks.
Measure locally with:

```bash
cargo bench --bench suricata_engine
```
