# Bounded network L7 inspection, Suricata rules, and crypto hunting

- **Status:** Proposed
- **Date:** 2026-12-31
- **Scope:** Core engine, protocol parsers, ECS schema, CLI (`suricata doctor`, `.pcap` replay), Linux eBPF, Windows `PktMon` ETW, macOS `/dev/bpf`, and `rustinel-rules`

Rustinel currently collects network connection metadata (`connect`, `accept`, `listen`, sampled UDP sends) and port-53 DNS payloads, but has no visibility into TLS handshakes, SSH negotiations, HTTP headers, or stream payloads.
Operators cannot run Suricata rulesets (such as Emerging Threats Open) with endpoint process attribution, nor hunt weak or non-compliant cryptography negotiated by local processes.

This ADR defines an opt-in, bounded L4/L7 network inspection subsystem that powers **both** Suricata-lite rule detection and wire-level cryptographic compliance/hunting from a single parsing pass, and lays out the full phased implementation plan across all three platforms.

---

## Context and scope boundary

The urgency of wire-level cryptographic discovery rose sharply on **December 30–31, 2026**, when NIST, NSA, CISA, and ONCD accelerated Post-Quantum Cryptography (PQC) migration deadlines on [NIST's Cryptographic Algorithm Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines):

- **Immediate (Dec 2026):**
  - Finite-field Diffie-Hellman (FFDH) and MQV using **FIPS 186-type parameters** (and legacy DH groups smaller than 2048 bits) are **disallowed**. **Safe-prime FFDH groups of 2048 bits and up remain acceptable through 2028** — that covers every TLS 1.3 `ffdhe*` group (`ffdhe2048`–`ffdhe8192`) and SSH safe-prime groups `>= 2048` bits (e.g., `diffie-hellman-group14-*` and up).
  - Elliptic-curve cryptography on **curves smaller than 384 bits** (NIST names **`P-256`** and **`Ed25519`**) is **deprecated**.
- **After Dec 31, 2027:** Elliptic curves smaller than 384 bits (`P-256`, `Ed25519`) and legacy DSA / small DH groups become **disallowed** for new use (restricted legacy verification exceptions only).
- **After Dec 31, 2028:** Remaining quantum-vulnerable public-key algorithms — **RSA**, **safe-prime FFDH `>= 2048` bits**, and **elliptic curves `>= 384` bits (`P-384`, `P-521`, `Ed448`)** — become **deprecated** in favor of **ML-KEM (FIPS 203)**, **ML-DSA (FIPS 204)**, and **SLH-DSA (FIPS 205)** (generally disallowed after Dec 31, 2032).

> **Scope & interpretation note:** NIST's transition timeline pages do **not** explicitly name `X25519` or mention **SSH**. Treating standalone `X25519` (a 255-bit curve) and SSH `< 384`-bit ECDH / host-key algorithms (`curve25519-sha256`, `ecdh-sha2-nistp256`, `ssh-ed25519`, `ecdsa-sha2-nistp256`) under the `< 384`-bit ECC deprecation rule is **Rustinel's policy interpretation** and must be clearly labeled as such in rule descriptions and documentation.

Because Rustinel's Sigma engine, `capture`/`replay`, and ECS 9.6.0 pipeline already exist, this ADR sequences **live crypto discovery first (Q1 2027)** and snaps the **Suricata `.rules` matcher onto the exact same flow/parser pipeline next (Q2 2027)**.

[Platform coverage](../coverage.md#not-in-scope) excludes software inventory and CVE vulnerability databases from Rustinel.
This design preserves that boundary:

- **In scope:** Wire-observed cryptographic telemetry (TLS versions, negotiated KEX groups including ML-KEM hybrids vs. `<384`-bit ECC and FFDH safe-prime vs. small/legacy DH, cipher suites, X.509 certificate curves/key sizes/expiry **on TLS 1.2 and older**, JA3/JA4 fingerprints, SSH KEX/host-key algorithms and banners), real-time Suricata-lite behavioral detection, and process-attributed alerts in ECS 9.6.0.
- **Explicit TLS 1.3 limitation:** TLS 1.3 (RFC 8446) encrypts `Certificate` and `CertificateVerify` handshake messages under the handshake traffic secret. Passive wire inspection therefore **cannot inspect X.509 certificates on TLS 1.3 connections** — certificate rules (`P-256`, `Ed25519`, `RSA < 2048`, SHA-1, expiry, self-signed) apply to **TLS 1.2 and older only**, and both the pack metadata and docs must state this explicitly.
- **Out of scope:** Full-stream NIDS parity (multi-MB file extraction, IP defragmentation against adversarial evasion, SMB/DCE-RPC/Kerberos parsers, Lua scripting), host software inventory, and shipping or maintaining a CVE database inside the agent.
- **Related supply-chain note (tracked separately):** Rustinel's own release verification currently uses `minisign-verify` (Ed25519); migrating or dual-signing release artifacts with a PQ/hybrid signature before Dec 31, 2027 is tracked outside this ADR.

---

## Decisions

### 1. Handshake-and-bypass prefix model

On endpoints, over 90% of network bytes belong to post-handshake encrypted payloads or bulk transfers where header and handshake rules cannot match.

- Every tracked flow is capped at a configurable inspection budget (`network_inspection.max_inspect_bytes`, default `16_384` bytes per direction).
- Once a flow completes its TLS/SSH handshake or reaches `max_inspect_bytes`, its reassembly buffer is freed immediately and the flow transitions to a compact `Bypassed` state in a bounded LRU table (`network_inspection.max_flows`, default `16_384` entries).
- Subsequent packets or socket writes on a bypassed flow take an $O(1)$ drop path (in kernel space on Linux, and before payload parsing on Windows and macOS).

### 2. Suricata-lite rule contract

Rather than implementing every Suricata keyword, Rustinel defines an explicit, documented v1 contract sized to the Pareto frontier of Emerging Threats (ET) Open Suricata 7.x rules:

- **Protocols:** `ip`, `tcp`, `udp`, `http`, `http1`, `tls`, `dns`, `ssh`.
- **Sticky buffers & transforms:**
  - HTTP: `http.method`, `http.uri`, `http.uri.raw`, `http.host`, `http.header`, `http.header_names`, `http.user_agent`, `http.request_body`, `http.response_body`, `http.stat_code`, `http.stat_msg`, `http.content_type`, `http.cookie`, `http.referer`, `http.protocol`, `http.request_line`, `http.response_line`, `file.data` (within prefix budget).
  - TLS: `tls.sni`, `tls.version`, `tls.cipher`, `tls.alpn`, `tls.cert_subject`, `tls.cert_issuer`, `tls.cert_serial`, `tls.cert_fingerprint`, `tls.certs`, `ja3.hash`, `ja3.string`, `ja3s.hash`, `ja4.hash`.
  - DNS & SSH: `dns.query`, `ssh.proto`, `ssh.software`, `hassh`.
  - Raw: `pkt_data`.
  - Transforms: `dotprefix`, `to_lowercase` (and `url_decode` in Phase 1B/4).
- **Modifiers & flow keywords:** `content`, `nocase`, `depth`, `offset`, `distance`, `within`, `startswith`, `endswith`, `bsize`, `isdataat`, `fast_pattern`, `dsize`, `urilen`, `flags`, `ttl`, `flow`, `flowbits`, `threshold`, `detection_filter`, and metadata (`msg`, `sid`, `rev`, `classtype`, `reference`, `metadata`, `priority`, `gid`).
- **Regex engine:** Pure-Rust linear-time `regex::bytes` (`unicode(false)`), guaranteeing $O(n)$ evaluation with no C `libpcre2` FFI and no catastrophic backtracking (ReDoS).
  - Regexes are **lazily compiled** on first Aho-Corasick `fast_pattern` hit (or precompiled only for rules lacking a literal fast pattern) to keep steady-state RSS low even with full ET Open packs loaded.
- **No silent misses:** Rules using unsupported protocols (e.g., `smb`, `dcerpc`, `rdp`), unsupported keywords (e.g., `lua`, `byte_jump`), or PCRE-only features (lookarounds, backreferences) are rejected cleanly at load time — never partially applied — and surfaced by `rustinel suricata doctor`, mirroring `rustinel sigma doctor`.

### 3. Dual-output handshake model (Suricata + normalized Sigma/capture events)

Parsing a TLS or SSH handshake once feeds two consumers without duplicating work:

1. **Suricata detector (`src/suricata/`):** Evaluates `.rules` packs against all supported protocols and emits `DetectionEngine::Suricata` alerts enriched with `HostState` process context (`ProcessId`, `Image`, `CommandLine`, `ParentImage`, `User`).
2. **Normalized handshake events (`EventCategory::TlsHandshake` and `EventCategory::SshHandshake`):** Compact, one-per-connection structured summaries routed through the existing `CanonicalEventDispatcher`, Sigma engine, and `rustinel capture`/`replay`.
   - Enables process-aware compliance exceptions and behavioral correlations that Suricata syntax cannot express (for example, alerting on TLS 1.0 or RSA-1024 *except* for a known legacy binary, or correlating a `/tmp` execution with a rare JA4 fingerprint).
   - Raw HTTP/TCP/UDP payload buffers never enter the canonical Sigma/capture pipeline.
   - Handshake event emission is gated: if no loaded Sigma rule targets `tls_handshake`/`ssh_handshake` and recording is not active, canonical handshake events are not allocated.

### 4. Platform capture strategy (opt-in, isolated, zero third-party drivers)

L7 network capture is **opt-in** (`network_inspection.enabled = false` by default) and runs on an **isolated bounded channel** so network bursts can shed load with explicit telemetry counters without ever dropping process, file, registry, or Security events.

| Platform | Capture mechanism | Stream assembly | PID attribution | Caveats |
| --- | --- | --- | --- | --- |
| **Linux** | eBPF BTF `fentry`/`fexit` on `tcp_sendmsg`, `tcp_recvmsg`, `tcp_close` (plus UDP) with in-kernel `LRU_HASH` 16 KiB cutoff and size-bucketed `RingBuf` | None needed (socket layer already provides ordered stream bytes) | Exact kernel PID + process start time | Requires kernel BTF (5.8+); degrades to metadata+DNS without BTF |
| **Windows** | Built-in `Microsoft-Windows-PktMon` (`{4D4F80D9-C8BD-4D73-BB5B-19C90402C5AC}`) via isolated `ferrisetw` real-time session (`--comp nics --pkt-size 0` full-frame or `>= 2048` after LSO/PQ testing, zero disk `.etl`) | Shared 16 KiB prefix TCP reassembler (must mark truncated segments instead of stitching across gaps) | Synchronous `EventHeader.ProcessId` on outbound Tx cached on 4-tuple; `GetExtendedTcpTable` fallback for inbound | `PktMon.sys` is a host singleton; skips loopback (`127.0.0.1`); must handle LSO `IPv4.TotalLength == 0`; `1500` B snaplen is too small (truncates 1,514 B Ethernet frames & 1,587 B PQ ClientHellos) |
| **macOS** | Existing `/dev/bpf` sensor (`src/sensor/macos/bpf.rs`) with opt-in flag lifting the SYN/DNS classic-BPF filter (`snaplen = 0` / `>= 2048` so full 1,514–1,518 B frames are never cut mid-TCP-segment) | Shared 16 KiB prefix TCP reassembler | Existing `libproc` socket-to-PID table | Classic BPF is stateless (no in-kernel byte cutoff on bulk downloads); documented and counted |
| **Any OS (L7 off)** | Existing `NetworkConnection` + `DnsQuery` telemetry | None | Existing `HostState` | Metadata + DNS Suricata rules (~26.8% of ET Open) still work with zero extra capture overhead |

### 5. Module layering and dependency invariants

To satisfy `tests/module_dependencies.rs` with **zero new `ALLOWED_UPWARD` edges**:

- Add `netinspect` and `suricata` to **Layer 6** (detectors, sinks, and workers) alongside `memory`, `alerts`, `response`, `ioc`, `scanner`, and `capture`:
  - `netinspect` owns the bounded LRU flow table, 16 KiB prefix TCP reassembler, L2–L4 packet parser, and pure-Rust TLS/X.509/JA3/JA4/SSH/HTTP/DNS parsers, importing downward only (`vocab`, `models`, `utils`, `config`, `telemetry`, `state`, `sensor`, `normalizer`, `alerts`).
  - `suricata` (same layer, consuming `netinspect` parsed protocol views) owns the `.rules` parser, compatibility classifier, and SIMD Aho-Corasick + lazy-regex matcher. Separating `netinspect` from `suricata` lets Q1 live crypto discovery ship cleanly before the Suricata rule engine lands in Q2.
- Add `suricata: ArcSwap<SuricataEngine>` to `engine::DetectorStore` (**Layer 7**) alongside `sigma`, `yara`, and `ioc`, hot-reloaded by `reload` (**Layer 10**).
- `replay`, `rules`, and `cli` (**Layer 10**) depend downward on `netinspect` / `suricata` for `.pcap` replay, rule pack handling, and `rustinel suricata doctor`.
- `doctor` (**Layer 11**) reports capture backend health, singleton warnings (Windows `PktMon`), drop counters, and Suricata rule active/skipped counts.
- `runtime` (**Layer 12**) wires the isolated capture reader -> `netinspect` worker -> `HostState` enrichment -> gated `TlsHandshake`/`SshHandshake` canonical events (Sigma + `capture` + SNI/Host domain IOC matching) and `suricata` alerts (`AlertSink` / `ResponseEngine`).
- All new crates must comply with `deny.toml` (permissive licenses only: MIT, Apache-2.0, BSD, ISC, Unlicense; crates.io only; zero `unsafe` in parsers).

---

## Configuration, schema, and telemetry contracts

### Configuration (`config.toml`)

```toml
[scanner]
suricata_enabled = false
suricata_rules_path = "rules/suricata"
suricata_home_net = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]

[network_inspection]
enabled = false                  # Opt-in live L7 payload capture; when false, Suricata runs in metadata+DNS mode
max_flows = 16384                # Bounded LRU flow table capacity
max_inspect_bytes = 16384        # Per-direction byte cap before bypassing a flow
flow_idle_timeout_secs = 60      # Eviction timeout for idle flows
channel_capacity = 4096          # Isolated sensor -> network worker bounded queue
emit_handshake_events = true     # Emit TlsHandshake / SshHandshake to Sigma & capture when consumers exist
windows_pktmon_snaplen = 0       # 0 = full frame (1500 truncates 1,514 B Ethernet & 1,587 B PQ ClientHellos); validate 2048/4096 vs 0 on PktMon LSO in Phase 2B
macos_bpf_snaplen = 2048         # Must exceed full Ethernet+VLAN frame (1,518 B) to avoid mid-segment reassembly gaps
```

Every option is registered in `src/config/reference.rs` and reflected in generated docs via `cargo run --bin generate-docs`.

### Event & ECS 9.6.0 contract

- `DetectionEngine::Suricata` added to `src/models/alert.rs`, mapping to `edr.rule.engine: "Suricata"` and `event.dataset: "edr.suricata"` in `src/models/ecs/`.
- `EventCategory::TlsHandshake` (`TlsHandshakeFields`) and `EventCategory::SshHandshake` (`SshHandshakeFields`) added to `src/models/` and `src/field_availability.rs`, explicitly aligned with [NIST's Cryptographic Algorithm Transition Timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) (distinguishing NIST's explicit statements from Rustinel's policy interpretations):
  - **TLS fields (ECS `tls.*` + PQC/NIST extensions):**
    - Protocol & cipher: `tls.version`, `tls.version_protocol`, `tls.cipher`, `tls.cipher_uses_dhe` (informational — safe-prime `DHE` `>= 2048` bits remains acceptable through 2028; flag weak/small `< 2048`-bit DH or non-safe-prime parameters separately when observable in TLS 1.2 `ServerKeyExchange`).
    - ClientHello: `tls.client.server_name` (also fed to domain IOC matching), `tls.client.alpn`, `tls.client.ja3`, `tls.client.ja4`, `tls.client.supported_groups`, `tls.client.key_share_groups`, `tls.client.pq_groups` (`X25519MLKEM768` `0x11ec`, `SecP256r1MLKEM768` `0x11eb`, `SecP384r1MLKEM1024` `0x11ed`), `tls.client.signature_algorithms`.
    - ServerHello: `tls.server.ja3s`, `tls.server.selected_group` (exact negotiated group: `secp256r1` deprecated now & disallowed Dec 2027 per NIST; standalone `x25519` flagged under Rustinel's `< 384`-bit ECC interpretation; `ffdhe2048`–`ffdhe8192` & `secp384r1`/`secp521r1` acceptable now and deprecated Dec 2028; `X25519MLKEM768` etc. PQ-compliant), `tls.kex_is_pq`, `tls.kex_is_ffdhe`, `tls.kex_ecc_under_384`.
    - X.509 certificate (`tls.server.x509.*`, **TLS 1.2 and older only — absent on TLS 1.3 because `Certificate` messages are encrypted**): `subject`, `issuer`, `serial_number`, `fingerprint_sha256`, `public_key_algorithm` (`RSA`, `ECDSA`, `Ed25519`, `ML-DSA`), `public_key_curve` (`P-256`, `P-384`, `P-521`, `Ed25519`), `public_key_size`, `signature_algorithm`, `not_before`, `not_after`, `expired`, `self_signed`.
  - **SSH fields (`ssh.*`, Rustinel policy mapping — NIST timeline pages do not mention SSH):**
    - Banners & fingerprints: `ssh.client.software`, `ssh.server.software`, `ssh.client.proto`, `ssh.server.proto`, `ssh.client.hassh`, `ssh.server.hassh_server`.
    - Algorithms (`SSH_MSG_KEXINIT`): `ssh.kex_algorithms`, `ssh.server_host_key_algorithms` (distinguishing `ssh-dss` [disallowed], `ssh-ed25519`/`ecdsa-sha2-nistp256` [`< 384`-bit ECC], and `ecdsa-sha2-nistp384`/`rsa-sha2-*`/PQ), `ssh.encryption_algorithms`, `ssh.mac_algorithms`, `ssh.kex_is_pq` (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), `ssh.kex_is_small_dh` (`diffie-hellman-group1-sha1`, `< 2048`-bit), `ssh.kex_is_safe_prime_dh` (`diffie-hellman-group14-*` and up, acceptable through 2028), `ssh.kex_ecc_under_384` (`curve25519-sha256`, `ecdh-sha2-nistp256`).
  - **Process & network enrichment:** Standard `process.*`, `user.*`, `source.*`, `destination.*`, `network.*`.

### Telemetry & loss counters (`telemetry.json` and `rustinel doctor`)

New dedicated counters under `network_inspection` in `src/telemetry/`:
- `capture_packets_seen`, `capture_bytes_copied`, `capture_drops` (kernel ringbuf / ETW `EventsLost` / BPF drops)
- `worker_queue_dropped`, `flows_active`, `flows_bypassed`, `flows_evicted`
- `handshakes_tls_parsed`, `handshakes_ssh_parsed`, `http_requests_parsed`, `parse_errors`
- `suricata_rules_loaded`, `suricata_rules_skipped`, `suricata_matches`

---

## Measured POC evidence and cost budget

Four isolated POCs were executed against real ET Open rules, real OpenSSL/SSH/HTTP captures, `lab-ubuntu` (Linux 7.0.0-43, 4 vCPU), and `lab-windows` (Windows 11 Pro 26300, 6 vCPU):

### ET Open 7.0.3 rule coverage (52,030 active rules, 100% parsed in 91.9 ms)

| Support tier | Active rules | % of all active | % of security-relevant |
| --- | ---: | ---: | ---: |
| Metadata + DNS only (+ `dotprefix`/`to_lowercase`) | 13,958 | 26.83% | 26.73% |
| TLS + SSH + HTTP + DNS + TCP/UDP (Rust `regex::bytes`) | 37,033 | 71.18% | 72.81% |
| Above + `flowbits` + `file.data` | 40,399 | 77.65% | 79.49% |
| **Above + `dotprefix` + `to_lowercase` (v1 target)** | **47,791** | **91.85%** | **91.46%** |
| Above + Full PCRE2 | 48,221 | 92.68% | 92.27% |

- Top 6 protocols (`http`, `dns`, `tls`, `tcp`, `http1`, `udp`) account for **98.5%** of active ET Open rules; **10,344 rules (19.88%)** target TLS/SSL/SSH/crypto.
- Rust's linear-time `regex::bytes` compiles **93.56%** of PCRE rules; full PCRE2 adds only `+0.83%`.

### Offline engine throughput & memory (single-core Apple Silicon `--release`)

| Benchmark (1,000 mixed flows, 56,750 pkts, 72.7 MB) | Throughput | Latency | Compile time | Peak RSS (compile-only) |
| --- | ---: | ---: | ---: | ---: |
| 1,010 curated rules, Bypass ON | 41.22 Gbps (67.6k flows/s) | 261 ns/pkt | 16.9 ms | 56.4 MB |
| **50,162 rules (Full ET), Bypass ON** | **35.40 Gbps (58.0k flows/s)** | **304 ns/pkt (~2.0 µs/handshake)** | **615 ms** | **253.0 MB (eager regex)** |
| 50,162 rules (Full ET), Bypass OFF | 1.73 Gbps (2.8k flows/s) | 6,205 ns/pkt | 615 ms | 253.0 MB |

- Handshake-and-bypass delivers a **20.4× throughput gain** at full ET Open scale.
- **Production RSS target:** Moving from eager compilation of all 7,570 regexes to **lazy per-rule compilation on AC fast-pattern hit** targets `< 80 MB` RSS for full ET Open and `< 25 MB` for curated packs.

### Live capture overhead (Linux & Windows labs)

| Platform & workload | Baseline | Recommended capture | Agent CPU | Peak RSS | Capture / Core EDR drops |
| --- | --- | --- | ---: | ---: | ---: |
| **Linux** 2 GiB single TCP stream | 32.87 Gbps | eBPF socket 16 KiB bypass: **32.38 Gbps (-1.47%)** | **0.03%** | 28.1 MB | **0 / 0** (32 KiB copied) |
| **Linux** 16×128 MiB streams | 109.55 Gbps | eBPF socket 16 KiB bypass: **105.03 Gbps (-4.13%)** | **0.06%** | 28.1 MB | **0 / 0** (512 KiB copied) |
| **Linux** (`AF_PACKET` rejected) | 109.55 Gbps | `TPACKET_V3`: 73.40 Gbps (-33.00%) | 7.42% | 6.6 MB | **35,593 (32.2% loss)** |
| **Windows** 500 MB NIC + 250 HTTP | 41.62 MB/s | `PktMon` `--comp nics --pkt-size 0` (full): **39.74 MB/s (-4.5%)** (`1500` B was ~0%, but truncates 1,514 B frames & 1,587 B PQ ClientHellos) | **0.16%** | 7.86 MB | **0 / 0** (100% PIDs) |

- Note on Windows snaplen: POC 3B tested `512 B`, `1500 B`, and `0` (full frame). Because a standard Ethernet frame is `1,514` bytes (`1,518` with VLAN) and an OpenSSL 4.1.1 default PQ `ClientHello` is `1,587` bytes with SNI at byte `1,554`, `1500 B` truncates full-size TCP segments and leaves gaps in reassembly. Phase 2B will default to `0` (full frame — already measured at `0.16%` 6-core CPU and `0` drops) and benchmark `2048`/`4096` vs `0` specifically against a 1,587-byte PQ `ClientHello` under PktMon LSO.
- Note on Linux short-connection bursts: the POC used `kprobe` with fixed 4,184 B ringbuf slots (-32% at 48.8k conns/s, 0 drops). Production Phase 2 uses BTF `fentry`/`fexit` and size-bucketed `RingBuf` slots (`256 B`, `1 KiB`, `4 KiB`) to minimize per-event reservation overhead.

---

## Full Program Plan (Crypto-First Q1 2027 Fast-Track)

Each phase ships as small, independently reviewable PRs that pass CI, `tests/module_dependencies.rs`, `cargo deny check`, and `generate-docs` checks.
**Phases 1 and 2 prioritize live Crypto & PQC discovery (TLS/SSH + Sigma + `capture`/`replay`) in Q1 2027** to meet the Dec 2026 NIST/NSA deadlines immediately, and **Phase 3 snaps the Suricata `.rules` engine onto the exact same flow/capture pipeline in Q2 2027**.

### Phase 0 — Architecture & Contracts (1 PR)

**Goal:** Lock down the design, config surface, and module boundaries before writing engine code.

- **Deliverables:**
  - Merge this ADR (`docs/adr/network-inspection-and-suricata.md`).
  - Confirm dependency crate licenses against `deny.toml` (`aho-corasick`, `httparse`, `x509-parser` or hand-written ASN.1/TLS/SSH parsers — prefer minimal transitive deps to keep binary size and audit surface small).
  - Reserve `netinspect` and `suricata` in Layer 6 of `tests/module_dependencies.rs` and update `docs/architecture.md` as each module lands.
- **Exit criteria:** ADR reviewed and accepted; exact NIST Dec-2026 TLS/SSH fields and v1 Suricata keyword list frozen.

---

### Phase 1 (Q1 2027) — `src/netinspect/` Core, Crypto Parsers, ECS/Sigma Events & `.pcap` Replay (2 PRs)

**Goal:** Deliver the cross-platform bounded flow engine, TLS/X.509/JA4/SSH crypto parsers, Sigma/ECS `TlsHandshake`/`SshHandshake` events, and offline `.pcap` crypto hunting with zero platform-sensor risk.

#### PR 1A: `src/netinspect/` flow table, prefix TCP reassembler, TLS/X.509/JA4/SSH parsers, and parser fuzz targets
- **Files:**
  - `src/netinspect/` (`mod.rs`, `flow.rs`, `packet.rs`, `proto/tls.rs`, `proto/x509.rs`, `proto/ja4.rs`, `proto/ssh.rs`, `proto/http.rs`, `proto/dns.rs`)
  - `fuzz/fuzz_targets/` (`netinspect_packet.rs`, `netinspect_reassembler.rs`, `netinspect_tls_x509.rs`, `netinspect_ssh.rs`, `netinspect_http_dns.rs` — **shipped alongside each parser, never deferred**, because release builds use `panic = "abort"` and a single parser panic on hostile wire data aborts the agent)
  - `src/config.rs`, `src/config/reference.rs` (`network_inspection.*`)
  - `benches/netinspect_parsers.rs` (Criterion microbenchmarks for handshake parsing and bypass fast path)
- **Capabilities:**
  - Bounded LRU flow table (`max_flows`) + 16 KiB/direction prefix TCP reassembler (explicitly marking flows truncated if any captured segment had `captured_len < wire_len`, rather than silently stitching across a hole) + handshake-and-bypass state machine.
  - Defensive L2/L3/L4 parser (Ethernet, VLAN 802.1Q, IPv4 incl. Windows LSO `TotalLength == 0`, IPv6 ext headers, TCP, UDP) with zero `unsafe`.
  - Crypto extraction aligned with NIST timelines: TLS version, negotiated KEX group (`secp256r1`, `x25519`, `ffdhe*`, `secp384r1`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), cipher, X.509 curve/key-size/expiry/self-signed (**TLS 1.2 and older only**), JA3/JA4/JA3S, SSH banner + `KEXINIT` (distinguishing `< 2048`-bit DH from `>= 2048`-bit safe-prime DH, `< 384`-bit ECDH, `mlkem768x25519-sha256`, host key algorithms, HASSH).
- **Exit criteria:** Zero `unsafe` in all wire parsers; every parser ships with a passing `cargo-fuzz` target (seeded + timed fuzz run with zero crashes/panics) and malformed/truncated packet unit tests; Criterion benchmark confirms `<= 5 µs/handshake` and `> 40 Gbps` bypass fast path; `tests/module_dependencies.rs` green.

#### PR 1B: `TlsHandshake`/`SshHandshake` canonical events, ECS 9.6.0, SNI IOC hook, and `rustinel replay <file.pcap>`
- **Files:**
  - `src/models/event.rs`, `src/models/fields.rs` (`EventCategory::TlsHandshake`, `EventCategory::SshHandshake`, `TlsHandshakeFields`, `SshHandshakeFields`)
  - `src/models/ecs/` (ECS 9.6.0 serialization for `tls.*` and `ssh.*`)
  - `src/field_availability.rs` + `generate-docs` updates
  - `src/ioc/` (match `tls.client.server_name` and `http.host` against existing domain IOC lists — closes DoH/cached-DNS IOC gap)
  - `src/replay/pcap.rs`, `src/replay/mod.rs` (`rustinel replay <file.pcap>` evaluating Sigma + IOCs over replayed TLS/SSH/HTTP/DNS flows)
- **Exit criteria:**
  - `tests/ecs_contract.rs` validates ECS 9.6.0 output for `TlsHandshake` and `SshHandshake`.
  - `rustinel replay fixture.pcap` (including a real `>= 1,587`-byte OpenSSL 4.x PQ `ClientHello` split across two Ethernet frames) detects deprecated `P-256`/`Ed25519` (and policy-mapped standalone `X25519`/SSH `< 384`-bit ECC), `< 2048`-bit DH / `ssh-dss`, TLS 1.0, RC4, RSA-1024/expired TLS 1.2 certs, legacy SSH, and non-ML-KEM handshakes offline across all 3 OSes, while **not** falsely flagging acceptable `>= 2048`-bit safe-prime `ffdhe*` / `diffie-hellman-group14+` as disallowed today.

---

### Phase 2 (Q1 2027) — Live L7 Crypto Capture (Linux, Windows, macOS) & NIST-2026/2027 Pack (3 PRs)

**Goal:** Ship live, zero-driver, process-attributed TLS/SSH crypto discovery across all three platforms in Q1 2027 so teams can immediately audit against the Dec 2027 NIST deadline.

#### PR 2A: Linux live socket-layer eBPF prefix tap (`ebpf/` + `src/sensor/linux/`)
- **Files:**
  - `ebpf-common/src/lib.rs` (ABI bump; size-bucketed `NetPayloadChunk` structs `256 B` / `1 KiB` / `4 KiB` with `pid`, `process_start_time`, `uid`, `sock_ptr`, 4-tuple, `direction`, `seq_offset`, `payload_len`)
  - `ebpf/src/net_inspect.rs` (BTF `fentry`/`fexit` on `tcp_sendmsg`, `tcp_recvmsg`, `tcp_close`, UDP send/recv; `LruHashMap` 16 KiB per-direction cutoff; dedicated `NET_INSPECT_RING` + drop counters; attaches only when `network_inspection.enabled = true`)
  - `src/sensor/linux/net_inspect.rs`, `src/telemetry/`, `src/runtime/linux.rs`, `src/runtime/pipeline.rs`
- **Exit criteria (verified on `lab-ubuntu`):**
  - Live TLS 1.2/1.3 (incl. ML-KEM / P-256 / FFDHE / RSA-1024 / JA4) and SSH banners/KEX attributed to exact PID/Image/CommandLine/User.
  - 2 GiB single-stream slowdown `< 3%`, agent CPU `< 1%`, **0 ringbuf drops**, **0 core EDR drops**.
  - Short-connection burst (`1,000` HTTP conns) achieves 100% capture with `< 15%` burst overhead (via `fentry`/`fexit` + size-bucketed ring slots).
  - Clean shutdown leaves zero attached eBPF programs.

#### PR 2B: Windows isolated `PktMon` ETW + macOS opt-in `/dev/bpf` L7 sensors
- **Files:**
  - Windows: `src/sensor/windows/pktmon.rs` (`--comp nics --pkt-size 0` default full-frame to avoid cutting 1,514 B Ethernet frames or 1,587 B PQ `ClientHello`s, zero disk `.etl`, isolated `ferrisetw` session `16 × 256 KiB`, LSO `TotalLength == 0` handling), `src/sensor/windows/pktmon_pid.rs` (synchronous Tx `EventHeader.ProcessId` cache + `GetExtendedTcpTable` fallback), `src/runtime/windows.rs`, `src/doctor/services.rs` (singleton health check + clean shutdown teardown)
  - macOS: `src/sensor/macos/bpf.rs`, `src/sensor/macos/packet.rs` (opt-in flag lifting `BPF_FILTER_EN10MB` with `snaplen >= 2048` to feed `netinspect` without mid-segment gaps, using existing `libproc` attribution), `src/runtime/macos.rs`
- **Exit criteria (verified on `lab-windows` + local macOS):**
  - Windows: empirically test a real `>= 1,587`-byte OpenSSL 4.x PQ `ClientHello` (SNI past byte 1,554) under `PktMon` (comparing `--pkt-size 0` vs `2048`/`4096` with LSO on/off); zero `.etl` files created; clean stop on Ctrl-C and service stop; `>= 99%` outbound PID attribution; 500 MB NIC + 250 short HTTP slowdown `< 5%`, agent CPU `< 1%`, **0 PktMon drops**, **0 drops on parallel `rustinel-etw-process`/`rustinel-etw-trace` sessions**.
  - macOS: live TLS/SSH capture on `en0` (including multi-segment PQ `ClientHello`s with SNI past byte 1,554) with `libproc` PID attribution, `0` impact on ESF telemetry, bulk-transfer BPF drop counters surfaced in `telemetry.json` and `doctor`.

#### PR 2C: Starter NIST Dec-2026 / PQC Migration Sigma Pack (`rustinel-rules`)
- **Deliverables in `rustinel-rules`:**
  - Curated **Crypto Compliance & PQC Migration** Sigma pack, explicitly tagging NIST-stated deadlines vs. Rustinel policy interpretations and TLS 1.3 cert visibility limits:
    - **Immediate disallowed:** SSLv3/TLS 1.0/1.1, RC4/3DES/NULL/EXPORT, `< 2048`-bit DH (`diffie-hellman-group1-sha1`, weak TLS 1.2 DHE params), `ssh-dss`, SHA-1 cert signatures (TLS 1.2 and older). *(Does **not** flag `>= 2048`-bit safe-prime `ffdhe*` or SSH `diffie-hellman-group14+` as disallowed today — those remain acceptable through 2028.)*
    - **Deprecated now / Dec-2027 deadline:** TLS negotiated `secp256r1` (NIST) and standalone `x25519` *(explicitly labeled as Rustinel `< 384`-bit ECC interpretation)*; TLS 1.2-and-older ECDSA `P-256` & `Ed25519` certs *(pack explicitly documents TLS 1.3 hides certs)*; SSH `< 384`-bit ECDH & `ssh-ed25519`/`ecdsa-sha2-nistp256` host keys *(explicitly labeled as Rustinel SSH policy mapping)*.
    - **Dec-2028 deprecation tracking (hunting/informational):** RSA, `P-384`/`P-521`, safe-prime FFDH `>= 2048` bits, and TLS/SSH flows missing ML-KEM (`X25519MLKEM768` / `SecP256r1MLKEM768` / `SecP384r1MLKEM1024` / `mlkem768x25519-sha256`).
    - **Threat hunting:** Self-signed / expired / RSA-1024 certs from non-browser binaries (TLS 1.2 and older), JA4 + process masquerading, cleartext HTTP secrets.
- **Exit criteria:** Validated against Q1 benign baseline captures + synthetic PQC/legacy attack captures via `rustinel replay` (confirming zero false violations on `ffdhe2048+` and SSH `diffie-hellman-group14+`).

---

### Phase 3 (Q2 2027) — Suricata `.rules` Engine, `suricata doctor` & Threat Packs (3 PRs)

**Goal:** Snap the Suricata-lite rule engine (~91.85% ET Open 7.0.3 coverage) onto the already-live `netinspect` flow pipeline.

#### PR 3A: `src/suricata/` parser (+ fuzz target), compatibility classifier, `DetectorStore`, hot reload, and `suricata doctor`
- **Files:**
  - `src/suricata/` (`mod.rs`, `parser.rs`, `ast.rs`, `compatibility.rs`, `stats.rs`)
  - `fuzz/fuzz_targets/suricata_rules_parser.rs` (shipped with the rule parser)
  - `src/config.rs`, `src/config/reference.rs` (`scanner.suricata_*`)
  - `src/engine/detectors.rs` (`suricata: ArcSwap<SuricataEngine>`), `src/reload/`
  - `src/cli/mod.rs`, `src/doctor/suricata.rs` (`rustinel suricata doctor`)
- **Exit criteria:** 100% parse on ET Open syntax fixtures; `suricata_rules_parser` fuzz target passes with zero panics; `suricata doctor` classifies every rule into `Active`, `MetadataOnly`, or explicit skip reason with zero silent drops; atomic hot reload verified.

#### PR 3B: SIMD Aho-Corasick + lazy `regex::bytes` matcher, `DetectionEngine::Suricata` ECS alerts, and metadata-only mode
- **Files:**
  - `src/suricata/matcher.rs` (protocol/port bucketing, SIMD `aho-corasick` fast-pattern pre-filter per sticky buffer, `content` modifiers, `dotprefix`/`to_lowercase`, **lazy-compiled `regex::bytes`**, `flowbits`, `file.data`, `threshold`/`detection_filter`)
  - `src/models/alert.rs` (`DetectionEngine::Suricata`), `src/models/ecs/` (`edr.suricata`)
  - `src/engine/handler.rs` (evaluate metadata+DNS Suricata rules on existing `NetworkConnection`/`DnsQuery` events even when `network_inspection.enabled = false`)
  - `src/replay/pcap.rs` (wire Suricata engine into `.pcap` replay), `benches/suricata_engine.rs`
- **Exit criteria:** Criterion benchmark confirms `>= 20 Gbps` single-core throughput with bypass ON and lazy-regex peak RSS `< 80 MB` on full ET Open corpus; 100% accuracy on committed ET Open + crypto `.pcap` fixtures.

#### PR 3C: Curated Network Threat Packs (`rustinel-rules` + `src/rules.rs`)
- Extend `src/rules.rs` catalog support for Suricata packs alongside Sigma, YARA, and IOCs.
- Ship curated **Network Threat pack** (~2–4k sharp rules from Abuse.ch SSLBL/ThreatFox/Feodo/URLhaus + recent curated ET Open `malware`/`exploit`/`ja3`/`hunt` subset), validated against benign baselines.

---

### Phase 4 (Q3 2027) — Continuous Fuzzing CI, Rolling Flight-Recorder Capture, Benchmarks & Docs (2 PRs)

**Goal:** Wire the Phase 1A/3A fuzz targets into scheduled CI, enable rolling compressed captures for 24h–7d compliance/IR runs, and validate against Rustinel's full benchmark suite.

#### PR 4A: Scheduled fuzzing CI & full-corpus multi-OS benchmark validation
- Wire the parser fuzz targets shipped in PR 1A and PR 3A (`netinspect_packet`, `netinspect_reassembler`, `netinspect_tls_x509`, `netinspect_ssh`, `netinspect_http_dns`, `suricata_rules_parser`) into scheduled CI / corpus regression runs.
- Run `scripts/bench/realistic.py` on Linux (`lab-ubuntu`), Windows (`lab-windows`), and macOS with SigmaHQ + YARA Forge + IOC + Crypto + Suricata enabled; confirm idle CPU `< 3%`, workload slowdown `< 5%`, and zero core EDR drops.
- Update user docs (`docs/detection.md`, `docs/coverage.md`, `docs/limitations.md`, `docs/configuration.md`, `docs/doctor.md`, `docs/replay.md`, `docs/telemetry.md`, `docs/output.md`, new `docs/suricata.md`, and `zensical.toml`), explicitly documenting TLS 1.3 certificate encryption and Rustinel's policy interpretation for `X25519`/SSH.

#### PR 4B: Rolling zstd-compressed `rustinel capture` ("Flight Recorder")
- Add optional file rotation (`max_file_mb`), streaming zstd compression (~10–15× reduction), and disk retention cap (`max_total_mb`) to `src/capture/` and `src/replay/`.
- Unlocks unattended 24h–7d endpoint crypto/PQC audits, IR black-box recording, retroactive replay hunting, and ClickHouse/Parquet export (see [clickhouse-hunting-and-fleet-architecture.md](clickhouse-hunting-and-fleet-architecture.md)).

---

## Risks and mitigations

| Risk | Impact | Mitigation |
| --- | --- | --- |
| Untrusted wire bytes trigger panic or OOM in privileged agent (`panic = "abort"`) | Immediate agent crash / remote DoS | Zero `unsafe` in parsers; checked slice indexing; hard `max_flows` and `max_inspect_bytes` ceilings; **every parser ships with its `cargo-fuzz` target in the same PR (PR 1A / PR 3A)** |
| Snaplen truncating full Ethernet frames (1,514 B) or PQ `ClientHello`s (1,587 B) | Mid-segment TCP reassembly holes or missing SNI | Default `windows_pktmon_snaplen = 0` (full frame) and `macos_bpf_snaplen = 2048`; mark any truncated segment (`captured_len < wire_len`) on the flow instead of stitching across a gap; validate real OpenSSL 4.x PQ `ClientHello` on PktMon in PR 2B |
| TLS 1.3 encrypts server certificates | False confidence that X.509 cert rules cover TLS 1.3 | Document prominently in ADR, `docs/limitations.md`, and pack descriptions that X.509 cert rules (`P-256`, `Ed25519`, `RSA < 2048`, expiry) inspect **TLS 1.2 and older only** |
| ReDoS from adversarial payloads against Suricata `pcre` | CPU stall on worker thread | Linear-time `regex::bytes` only; reject non-linear PCRE constructs at load time and report via `suricata doctor` |
| High RAM from compiling thousands of ET Open regexes | Memory bloat beyond EDR budget | Lazy-compile per-rule regex only when its SIMD Aho-Corasick fast pattern matches; ship curated packs in `rustinel-rules` |
| Network bursts starving core EDR telemetry | Missed process/file alerts | Dedicated bounded channel + separate Windows ETW session; shed network packets first and emit `AgentLoss` + `telemetry.json` counters |
| Windows `PktMon.sys` host singleton conflict | Another admin tool stops PktMon hooks | Detect unexpected hook state changes in `rustinel doctor` and log clear operational warning; never fail core EDR startup |
| Distro backporting vs. version-string false positives | Noisy compliance alerts | Focus v1 crypto hunting on **observed wire negotiations** (protocol version, cipher, cert key size/expiry, PQ groups, SSH KEX) rather than OS package version strings |
