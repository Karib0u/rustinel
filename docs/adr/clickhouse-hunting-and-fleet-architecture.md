# Decoupled ClickHouse hunting and fleet visibility architecture

- **Status:** Proposed
- **Date:** 2026-12-31
- **Scope:** Core agent shipping boundaries, reference ClickHouse hunting stack, optional companion `rustinel-hub`, and future signed pull-based fleet management

Rustinel is designed as a local-first, zero-cloud endpoint detection engine that emits ECS 9.6.0 NDJSON alerts and optional behavioral captures.
Once an organization runs Rustinel across 20 to 500+ endpoints, operators need cross-host threat hunting, fleet-wide cryptographic / post-quantum compliance rollups, and agent health visibility (`telemetry.json` drops, versions, rule counts).

This ADR establishes a strict architectural boundary between the **core `rustinel` agent** and an optional **ClickHouse-backed hunting and fleet layer**, sequenced in three stages so fleet features never compromise the agent's security model, simplicity, or SIEM-agnostic positioning.

---

## Context and design principles

1. **Keep the core agent local-first and backend-agnostic.**
   Rustinel must never require ClickHouse, a proprietary server, or a cloud account. Teams with Splunk, Elastic, Sentinel, Chronicle, or Wazuh keep ingesting local ECS NDJSON / webhooks with zero extra dependencies.
2. **Never turn a companion server into an endpoint C2.**
   Push-based remote-shell / arbitrary-command fleet servers make the management server a critical single point of compromise. Fleet visibility starts strictly **one-way (agent -> server)**, and any future policy rollout uses **cryptographically signed pull bundles**.
3. **ClickHouse over Elasticsearch for self-hosted fleets.**
   Rustinel emits flat, strongly typed ECS 9.6.0 records. ClickHouse ingests tens of thousands of events/sec on modest hardware (e.g., 4 vCPU / 6 GiB RAM), compresses NDJSON 10–15× with ZSTD, enforces automatic partition TTLs, and serves sub-second analytical queries for threat hunting and fleet-wide CBOM / PQC compliance rollups.
4. **Ship the agent's Q1–Q2 2027 priorities first.**
   Benign false-positive CI, native packaging (`apt`/`rpm`/`brew`/`winget`), live crypto/PQC discovery, and Suricata-lite drive adoption. The fleet layer rolls out incrementally only after those core milestones are in place.

---

## Decisions

### 1. Minimal core-agent surface (`rustinel` repo)

The `rustinel` binary stays completely unaware of ClickHouse or any specific server UI.
Only two small, general-purpose capabilities live in the core agent:

1. **Rolling compressed `capture` (Phase 4B of [network-inspection-and-suricata.md](network-inspection-and-suricata.md)):**
   Size-rotated, ZSTD-compressed NDJSON with a disk retention cap — usable both locally and as a durable spool for log shippers (Vector, Fluent Bit, Filebeat).
2. **Optional batched HTTP/HTTPS NDJSON sink (extending existing `[[alerts.webhook]]`):**
   - Supports optional event-category selection (for example, `alerts` + `tls_handshake` + `ssh_handshake` + `telemetry_heartbeat`, without forcing noisy full-host file/process streams over the wire unless explicitly enabled).
   - Batches and ZSTD-compresses payloads on an isolated bounded queue, using existing TLS verification and `X-Rustinel-Signature` HMAC-SHA256 authentication.
   - Sheds load with explicit `telemetry.json` drop counters when the receiver is unreachable — never blocking detection or local `alerts.json` writes.

### 2. Three-stage fleet & ClickHouse architecture (separate repo / stack)

All ClickHouse schemas, dashboards, ingestion services, and UIs live **outside** the core `rustinel` binary (in a companion repository such as `rustinel-hub` or under a standalone deployment pack).

```mermaid
flowchart LR
    subgraph Endpoints["Endpoints (Core rustinel Agent)"]
        A1["rustinel<br/>alerts.json + telemetry.json + optional capture"]
        S1["Vector / Fluent Bit<br/>or native batched HTTPS sink"]
        A1 --> S1
    end

    subgraph Stage1["Stage 1: Reference Stack (Q3 2027)"]
        CH[("ClickHouse<br/>ECS 9.6.0 + ZSTD + TTL")]
        GR["Prebuilt Grafana Dashboards<br/>Fleet Health · Alerts · PQC/Crypto · Hunts"]
        S1 --> CH
        CH --> GR
    end

    subgraph Stage2["Stage 2: rustinel-hub (One-Way, Q4 2027+)"]
        API["Axum Ingest & Query API<br/>One-Way Auth + Rate Limits"]
        UI["Thin Hunting & Compliance UI<br/>(Astro / React)"]
        S1 -.-> API
        API --> CH
        CH --> UI
    end

    subgraph Stage3["Stage 3: Signed Pull Config (Optional)"]
        SIGN["Offline Signing Key<br/>(minisign / PQ-hybrid)"]
        CDN["Static Signed Bundles<br/>Rules + Config"]
        SIGN --> CDN
        CDN -. "verified pull" .-> A1
    end
```

#### Stage 1 — Reference ClickHouse Hunting Stack *(Target: Q3 2027, ~1–2 weeks)*
- **What ships:** A turnkey `docker-compose.yml` + Vector ingest pipeline + ClickHouse DDL + prebuilt Grafana dashboards.
- **ClickHouse tables (ECS 9.6.0-aligned, partitioned by day, ZSTD, configurable TTL e.g. 30–90 days):**
  - `rustinel_alerts`: All Sigma, YARA, IOC, Suricata, and AgentLoss/AgentTamper alerts (`ORDER BY (event_dataset, rule_id, host_id, event_time)`).
  - `rustinel_crypto_handshakes`: Dedicated lightweight table for `TlsHandshake` and `SshHandshake` telemetry (`ORDER BY (tls_kex_is_pq, tls_server_selected_group, process_executable, host_id, event_time)`), powering instant fleet-wide **NIST Dec-2026 / PQC compliance** and **expiring/weak cert** rollups.
  - `rustinel_events`: Optional full-telemetry table for hosts streaming `process`, `dns`, `network`, `file`, `auth` events for cross-host threat hunting.
  - `rustinel_heartbeats`: Periodic `telemetry.json` + `doctor` summary snapshots (`host_id`, `agent_version`, `os`, `rules_loaded`, `drops_by_channel`, `last_seen`).
- **Prebuilt dashboards & saved SQL hunts:**
  1. **Fleet Health:** Online/stale hosts, agent versions, rule counts, ETW/eBPF/BPF drop rates.
  2. **PQC & Crypto Compliance (NIST Dec-2026):** Fleet % on ML-KEM, breakdown of disallowed legacy/small (`< 2048`-bit) DH and deprecated `< 384`-bit ECC (`P-256`, `Ed25519`, plus policy-mapped `X25519`/SSH) grouped by `process.executable` and host, plus TLS 1.2-and-older expiring/RSA-1024/self-signed certs.
  3. **Alert Triage & ATT&CK Matrix:** Severity, engine (`Sigma`/`YARA`/`IOC`/`Suricata`), deduplicated rollups.
  4. **Cross-Host Threat Hunting:** Search by SHA-256/imphash, JA4, TLS SNI, domain, IP, parent-child ancestry, or rare process-to-JA4 pairs across the fleet.
- **Why Stage 1 first:** Zero custom auth/UI maintenance, immediate ClickHouse hunting for operators, and validates real query shapes before building a custom app.

#### Stage 2 — Read-Only `rustinel-hub` *(Target: Q4 2027 / 2028, separate repo)*
- **Trigger to build:** Real multi-host user adoption of Stage 1 and clear demand for an opinionated, single-binary UI without wiring Vector + Grafana.
- **Architecture:**
  - Stateless Rust (`axum`) ingestion & query API writing directly to ClickHouse via native HTTP/ZSTD batch inserts.
  - Thin web UI (reusing the Astro/React/Tailwind stack from `rustinel-front-final`) for fleet status, alert triage, saved ClickHouse hunts, interactive process-tree pivot views, and exportable PQC/CBOM compliance reports (CSV/JSON/PDF).
  - **Strictly one-way (agent -> server):** Per-host ingest tokens (or mTLS) grant write-only append privileges for that `host_id`. The server holds **no capability to execute actions or push code to endpoints**.

#### Stage 3 — Signed Pull-Based Policy & Rule Distribution *(Only if demand justifies it)*
- **Security model:** Agents periodically pull static, versioned rule packs and config profiles over HTTPS and verify them offline using pinned public keys (reusing Rustinel's existing `minisign-verify`, with a planned PQ/hybrid signature upgrade).
- **Never allowed in scope:** Interactive remote shells, arbitrary script execution, or unsigned binary/config pushes from the server. If a hub server is compromised, attackers cannot forge signed rule packs or execute code on endpoints.

---

## Storage & sizing estimates (ClickHouse)

Typical endpoint telemetry volumes with ZSTD compression in ClickHouse (empirical rule-of-thumb baseline, to be benchmarked against `fp-baseline-*` captures in Stage 1):

| Stream enabled | Approx. raw volume / host / day | Compressed in ClickHouse / host / day | 100 hosts × 30 days |
| --- | ---: | ---: | ---: |
| Alerts + Heartbeats only | ~2–10 MB | ~0.3–1.5 MB | ~1–4.5 GB |
| + Crypto handshakes (`TLS` + `SSH`) | ~20–80 MB | ~2–8 MB | ~6–24 GB |
| + Full endpoint telemetry (process/DNS/net/file) | ~200 MB–1.5 GB | ~20–150 MB | ~60–450 GB |

- **Takeaway:** Shipping **Alerts + Heartbeats + Crypto Handshakes** across 100 hosts for 30 days fits in **< 25 GB** on a single modest VM, giving fleet-wide alerting, agent health, and complete NIST/PQC compliance visibility at negligible storage cost. Full telemetry shipping remains opt-in per host group.

---

## Full Program Plan

### Stage 0 — Prerequisite Foundations (H1 2027, tracked in core `rustinel`)
- Complete benign FP CI, native packaging (`apt`/`rpm`/`brew`/`winget`), live crypto/PQC discovery (Phases 1–2 of [network-inspection-and-suricata.md](network-inspection-and-suricata.md)), and Suricata-lite (Phase 3).
- Add rolling ZSTD `capture` (Phase 4B) and an opt-in batched ZSTD HTTPS shipper for alerts, heartbeats, and selected event categories (such as `tls_handshake` and `ssh_handshake`).

### Stage 1 — Reference ClickHouse Stack (Q3 2027, 2 PRs in companion repo/folder)
- **PR 1A:** ClickHouse DDL (`rustinel_alerts`, `rustinel_crypto_handshakes`, `rustinel_events`, `rustinel_heartbeats`), Vector config, and `docker-compose.yml` tested end-to-end against `lab-ubuntu` + `lab-windows` live streams on `srv-debian`.
- **PR 1B:** Prebuilt Grafana dashboards (Fleet Health, NIST Dec-2026 PQC & Crypto Compliance, Alert Triage, Cross-Host Threat Hunting) + documented SQL hunting cookbook + benchmarked ingestion/compression report.
- **Exit criteria:** Single `docker compose up` ingests live Linux + Windows Rustinel agents on a 4 vCPU / 6 GiB host with `< 20%` CPU, verified compression ratios, and working PQC/hunting dashboards.

### Stage 2 — One-Way `rustinel-hub` (Q4 2027 / 2028, gated on Stage 1 adoption)
- **PR 2A:** Rust `axum` ingest service (per-host token auth, ZSTD batching, backpressure, ClickHouse writer) + read-only query API (fleet list, host health, alert search, PQC summary, process/JA4 hunt endpoints).
- **PR 2B:** Thin web UI (Fleet Overview, PQC/CBOM Compliance Report, Alert Queue, Hunt Explorer with process-tree view) + OIDC/local auth for analysts.
- **Exit criteria:** Handles 250+ simulated agents on 4 vCPU / 6 GiB RAM, passes security review confirming strict one-way isolation (compromised hub cannot alter agent behavior), and preserves full backward compatibility with standalone Rustinel agents.

### Stage 3 — Signed Pull-Based Pack Sync (Future, gated on Stage 2 demand)
- Define a signed manifest format for fleet-scoped rule packs and config overlays (extending `src/rules.rs` + `src/signature.rs`).
- Agent pulls on a jittered interval, verifies signature against pinned offline key, validates via existing reload worker, and rolls back automatically on validation failure.

---

## Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Fleet UI work starves core agent engineering | Agent loses its lead in eBPF/ETW/L7 detection | Strictly gate Stage 2 behind Q1–Q2 core milestones and keep `rustinel-hub` in a separate repo |
| High-volume hosts overwhelm ClickHouse or WAN links | Storage blowup or noisy billing | Default shipping profile sends only **alerts + heartbeats + crypto handshakes** (< 10 MB/host/day compressed); full-stream shipping is explicit opt-in with ZSTD batching and TTLs |
| Management server compromise spreads to endpoints | Catastrophic fleet takeover | Stage 1 & 2 are strictly one-way (agent -> server); Stage 3 permits only offline-signed declarative rule/config pulls — never remote command execution |
| Schema drift between Rustinel ECS versions and ClickHouse DDL | Broken dashboards or failed inserts | Pin ECS schema contract tests against `tests/ecs_contract.rs` and version ClickHouse views alongside `ECS_VERSION` |
