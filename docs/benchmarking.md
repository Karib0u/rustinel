# Benchmarking

## Agent overhead

`scripts/bench` measures CPU, memory, workload slowdown, alert latency, and drops on Windows and Linux, comparing the same machine with and without Rustinel.
Details are in [`scripts/bench/README.md`](https://github.com/Karib0u/rustinel/blob/main/scripts/bench/README.md).

1. Build a release binary and fetch a realistic rule corpus (SigmaHQ, YARA Forge `core`, and the Feodo Tracker blocklist):

    ```bash
    cargo build --locked --release
    python scripts/rules/fetch_corpus.py --output rules-bench --force
    ```

2. Run each mode three times, `baseline` then `with-agent`:

    === "Linux"

        As your normal user; the script uses `sudo` for the agent only.

        ```bash
        bash scripts/bench/linux.sh --mode baseline \
          --sigma-rules-path ./rules-bench/sigma \
          --yara-rules-path ./rules-bench/yara \
          --ioc-rules-path ./rules-bench/ioc
        ```

    === "Windows"

        From an elevated PowerShell:

        ```powershell
        powershell -ExecutionPolicy Bypass -File .\scripts\bench\windows.ps1 `
          -Mode baseline `
          -SigmaRulesPath .\rules-bench\sigma `
          -YaraRulesPath .\rules-bench\yara `
          -IocRulesPath .\rules-bench\ioc
        ```

    If Rustinel is already running, the script reuses it.
    Restart it with the same corpus first.

3. Read `target/rustinel-bench/<timestamp>/summary.json`.
   A run with `valid: false` must not back any claim; `validation_errors` says why.
   A with-agent run is also invalid when `telemetry.json` reports dropped events or, on Windows, when ETW discarded events in the kernel buffer pool, so a run that shed telemetry can no longer pass as valid.
   The trigger rule is `level: critical`, so SigmaHQ's own `whoami` rules cannot outrank it, and the Linux script sets `LC_ALL=C` so `summary.json` stays valid JSON in any locale.
   Do not compare versions with the cargo step enabled, since each checkout rebuilds different code; pass `--skip-cargo` or `-SkipCargo`.

Report medians, and keep the corpus, allowlists, build profile, and machine fixed across modes.
Include the commit, `rules-bench/sources/metadata.json`, machine details, idle CPU and memory, workload slowdown, alert latency, and drop counters.

### Targets

| | Linux | Windows |
| --- | --- | --- |
| Idle CPU | median below 3%, p95 below 8% | |
| Median alert latency | below 1,000 ms | below 500 ms |
| Drops | | zero ETW drops in the default workload |
| Slowdown | | process and file I/O within 5% of the previous with-agent run |
| Workload | every step `ok` | every step `ok` |

## Realistic and stress benchmark

The runs above measure the cost of the agent at rest, with a short synthetic workload.
`scripts/bench/realistic.py` measures a working machine instead, with the full rule corpus loaded, and finds where events start to be lost.
It uses only the Python standard library and runs the same way on Windows, Linux, and macOS.

1. Fetch a corpus that includes public IOC feeds and a realistic IOC volume:

    ```bash
    python scripts/rules/fetch_corpus.py --output rules-bench --force \
      --public-iocs --synthetic-ioc 100000
    ```

    `--public-iocs` adds feeds that need no key: ET compromised IPs, ipsum (three or more lists), Spamhaus DROP, URLhaus online hosts, Phishing Army domains, and recent MalwareBazaar SHA-256.
    `--synthetic-ioc N` pads IPs, domains, and hashes up to `N` each with values that cannot match real traffic (198.18.0.0/15, `.invalid`, hashes of a fixed label), to stress the lookup tables.
    Add `--yara-forge-set extended` for a heavier YARA set.

2. Run it elevated, once without the agent and once per version:

    === "Linux and macOS"

        ```bash
        sudo python3 scripts/bench/realistic.py --mode baseline --idle-secs 0
        sudo python3 scripts/bench/realistic.py --agent ./rustinel --corpus rules-bench
        ```

    === "Windows"

        ```powershell
        python scripts\bench\realistic.py --mode baseline --idle-secs 0
        python scripts\bench\realistic.py --agent .\rustinel.exe --corpus rules-bench
        ```

3. Compare runs:

    ```bash
    python3 scripts/bench/realistic.py compare run-a/summary.json run-b/summary.json
    ```

The run has these phases, each reported with the agent's CPU and memory, sensor event rate, and the latency of the workload itself:

| Phase | Default length | What happens |
| --- | --- | --- |
| `idle` | 60 s | The agent alone. |
| `warmup` | 30 s | The steady mix, not used for verdicts. |
| `steady` | 300 s | A desktop-like mix at 1x: short commands, editor-style saves, executable and archive drops, loopback and DNS traffic, a build burst every minute, and registry writes on Windows. |
| `ramp_x2` to `ramp_x16` | 45 s each | The same mix at 2x, 4x, 8x, and 16x, to find where the first events are lost. |

Each phase of `summary.json` also lists the accepted events per second for every sensor category, the whole-machine CPU percentage, and the six busiest agent threads with their average and peak percent of one core (Windows and Linux).
A peak near 100% on one thread means that thread is the ceiling.
A busy machine with no hot thread means the workload is competing with the agent for cores, so a loss at that step says little about the agent itself.

During every phase except `idle` the harness injects one canary per detection engine every 10 seconds (Sigma process, Sigma file, YARA, IOC IP, IOC domain) and records whether each one raised its alert and how late.
It reads `telemetry.json` for dropped events per channel and per sensor category, and the kernel-side loss counters (eBPF rings, Endpoint Security) and the ETW buffer loss logged by the agent.

A run is invalid if the agent exits, if any event is lost during `idle`, `warmup`, or `steady`, or if a steady-state canary is missed.
Loss during the ramp is a result, not an error: `headroom.first_phase_with_loss` names the first step that lost events.
Report the corpus metadata (`sources/metadata.json`), the machine, and the summary of each run.
The workload is deterministic for a given `--seed`, but wall-clock rates on a busy host vary, so compare runs on the same machine and read the achieved `ops_per_s` in `summary.json` before trusting a ramp step.

## Micro-benchmarks

Criterion benchmarks for hot paths, run on one machine:

| Benchmark | Measures |
| --- | --- |
| `cargo bench --bench sigma_engine` | Sigma evaluation of five events against 4 and about 2,000 rules, and of one recorded event per Windows event shape against 20 and 2,000 rules |
| `cargo bench --bench field_lookup` | One default-view field lookup, for a field availability contract found early, found deep, and missing |
| `cargo bench --bench ioc_domains` | Wildcard domain matching against 100 and 100,000 indicators |
| `cargo bench --bench ioc_ips` | CIDR indicator matching |
| `cargo bench --bench ioc_observables` | Observable extraction and IOC matching per event, on a miss and a hit, and file hash matching |
| `cargo bench --bench cache_eviction` | Inserts into a full bounded cache |

Compare results against the base branch on the same machine, not against numbers from elsewhere.

## Release profile and allocator

Compiler-profile and allocator choices are measured on shipped targets with a fixed source commit (`3d6708af`), fixed rule corpus, and fixed 12,000-event Windows recording.
Offline replay times and peak RSS are medians of three runs.
Linux live numbers use `scripts/bench/realistic.py` with `--seed 42 --idle-secs 20 --warmup-secs 15 --steady-secs 60 --ramp 2 4 8 16 --ramp-step-secs 25` against `rules-bench` (3,783 Sigma files, 1 YARA Forge `core` file, 1 Feodo IP) and the same prebuilt `ebpf/rustinel-ebpf.o`.
Every Linux run passed validation with zero lost events and 100% steady-state canary detection.

### Linux (`x86_64-unknown-linux-musl` and `glibc` reference)

Measured on a 4-vCPU x86_64 Linux 7.0 host with Rust 1.98.1 and `musl-gcc`.

| Variant | Build (s) | Size raw / stripped (MiB) | Replay median (s / ev/s) | Idle CPU | Steady CPU | Ramp x8 CPU (per 1k ev/s) | Ramp x16 CPU | Max RSS (MiB) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `musl-baseline` | 211.0 | 48.51 / 36.14 | 1.726 / 6,952 | 0.10% | 9.94% | 103.7% (60.9%) | 172.8% | 242.2 |
| `musl-thin-lto` | 311.3 | 48.90 / 36.74 | 1.773 / 6,770 | 0.15% | 11.42% | 70.1% (47.6%) | 152.8% | 218.9 |
| `musl-fat-lto-cgu1` | 402.6 | 37.23 / 30.76 | 1.859 / 6,456 | 0.15% | 9.99% | 65.8% (41.1%) | 135.1% | 193.4 |
| `musl-mimalloc` | 224.1 | 48.72 / 36.34 | 1.069 / 11,222 | 0.05% | 9.17% | 55.3% (38.3%) | 103.8% | 325.7 |
| `musl-thin-lto-mimalloc` | 279.2 | 50.62 / 38.05 | 1.221 / 9,831 | 0.20% | 9.64% | 59.5% (37.0%) | 114.1% | 332.1 |
| `glibc-baseline` (ref) | 235.6 | 48.48 / 35.84 | 1.142 / 10,505 | 0.15% | 9.49% | 63.9% (38.7%) | 107.5% | 380.6 |

### macOS (`aarch64-apple-darwin`)

Measured on an Apple M1 Max (10 cores) with Rust 1.98.1, replaying the same 12,000-event Windows recording against `rules-bench-full` (8,692 Sigma files, 176,328 IOC domains, 307,320 IOC hashes, 8,204 IOC IPs).

| Variant | Build (s) | Size raw / stripped (MiB) | Replay median (s / ev/s) | Replay peak RSS (MiB) |
| --- | --- | --- | --- | --- |
| `macos-baseline` | 153.0 | 35.92 / 27.05 | 2.529 / 4,745 | 522.6 |
| `macos-thin-lto` | 152.6 | 36.38 / 27.49 | 2.515 / 4,771 | 529.8 |
| `macos-fat-lto-cgu1` | 330.4 | 26.84 / 21.27 | 2.454 / 4,889 | 518.6 |

### Windows (`x86_64-pc-windows-msvc`)

Measured on a 6-vCPU Windows 11 host with Rust 1.98.0 (MSVC), using the same 12,000-event Windows recording, `rules-bench` corpus, and `realistic.py` flags (`--seed 42 --idle-secs 20 --warmup-secs 15 --steady-secs 60 --ramp 2 4 8 16 --ramp-step-secs 25`).
All three runs passed validation with 100% steady-state canary detection and zero steady-state loss.

| Variant | Build (s) | Size (MiB) | Replay median (s / ev/s) | Idle CPU | Steady CPU | Ramp x8 CPU (per 1k ev/s) | Ramp x16 CPU | Max RSS (MiB) | Ramp loss |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `windows-baseline` | 294.6 | 29.37 | 3.580 / 3,352 | 25.54% | 28.76% | 85.4% (23.6%) | 86.6% | 306.2 | 0 |
| `windows-thin-lto` | 313.7 | 30.46 | 3.943 / 3,044 | 32.18% | 30.17% | 88.9% (28.2%) | 85.6% | 337.2 | 0 |
| `windows-fat-lto-cgu1` | 571.6 | 27.24 | 3.599 / 3,334 | 28.00% | 30.47% | 84.4% (26.1%) | 84.2% | 314.7 | 8,437 (`ramp_x8`) |

### Decisions

| Option | Decision | Evidence |
| --- | --- | --- |
| `mimalloc` on `linux-musl` (`src/main.rs`, `Cargo.toml`) | Keep | Recovers the full musl-vs-glibc penalty: offline replay rises 61.4% (6,952 to 11,222 ev/s, 6.8% ahead of `glibc-baseline`), steady CPU drops from 9.94% to 9.17%, and `ramp_x8` CPU per 1,000 ev/s drops 37.1% (60.9% to 38.3%, matching `glibc-baseline` at 38.7%). Max RSS rises from 242.2 to 325.7 MiB (still 54.9 MiB below `glibc-baseline`), build time adds 6.2%, and binary size adds 0.21 MiB. |
| `lto = "thin"` | Reject | Grows binary size on all three targets (+0.39 to +1.90 MiB on Linux musl, +0.46 MiB on macOS, +1.09 MiB on Windows), increases build time (+25 to +48% on Linux musl, +6.5% on Windows), and regresses offline replay on Linux musl (-2.6% alone, -12.4% with `mimalloc`) and Windows (-9.2%) with no reliable steady-state CPU win. |
| `lto = "fat"` + `codegen-units = 1` | Reject | Roughly doubles release build times across every target (+90.8% on Linux musl, +116.0% on macOS, +94.0% on Windows), regresses Linux musl replay by 7.1%, leaves Windows replay flat (-0.5%) with worse ramp headroom (8,437 lost events from `ramp_x8`), and yields only +3.0% replay gain on macOS. |
| `[profile.release]` `panic = "abort"` | Keep | Baseline profile stays fast to build across all shipped targets without the regressions observed under thin or fat LTO. |
