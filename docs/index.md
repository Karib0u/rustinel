---
description: Open-source endpoint detection agent in Rust for Windows, Linux, and macOS using ETW, eBPF, Endpoint Security, Sigma, YARA, IOCs, and ECS alerts.
---

<p align="center">
  <img src="images/logo-rustinel.png#only-light" alt="Rustinel logo" width="240">
  <img src="images/logo-rustinel-dark.png#only-dark" alt="Rustinel logo" width="240">
</p>

# Rustinel

Rustinel is an open-source endpoint detection agent for Windows, Linux, and macOS.
It reads the telemetry each OS already exposes (ETW, eBPF, Endpoint Security), evaluates your Sigma, YARA, and IOC rules against it, and writes alerts as ECS NDJSON files.

[![Rustinel on Linux: a Sigma rule detects a reverse shell, then a YARA rule detects a payload and active response kills it](images/demo.gif)](images/demo.gif)

The payload is killed by [active response](active-response.md), which is off by default.

## Install

=== "Linux and macOS"

    ```bash
    curl -fsSL https://rustinel.io/install.sh | sh
    ```

=== "Windows"

    ```powershell
    irm https://rustinel.io/install.ps1 | iex
    ```

Then follow the [Quickstart](getting-started.md) to trigger your first alert.

## Features

- **Your rules.**
  Sigma for behavior, YARA for executables and process memory, and IOC lists for hashes, IPs, domains, and paths.
  An optional engine runs a subset of [Suricata rules](suricata.md).
  Rules reload without a restart.
- **One event model.**
  The same Sysmon-style field names on all three platforms.
  What each platform collects is listed in [Platform coverage](coverage.md).
- **Local.**
  The agent sends nothing home and needs no account.
  Alerts are files you forward with your own pipeline.
- **Capture and replay.**
  Record endpoint activity once, then test rule changes against the recording on any machine.
- **Visible gaps.**
  `rustinel sigma doctor` reports rules that can never fire, and `rustinel doctor` reports events dropped under load.

!!! info "Scope"

    Rustinel is not a replacement for a commercial EDR: it has no anti-tamper, no pre-execution blocking, and no management console.
    See [Security model](security.md).

## Where to go next

<div class="grid cards" markdown>

-   **Quickstart**

    ---

    Install Rustinel locally and trigger your first alert in minutes.

    [:octicons-arrow-right-24: Quickstart](getting-started.md)

-   **Deploy on an endpoint**

    ---

    Install as a native service with a managed rules pack.

    [:octicons-arrow-right-24: Deployment guide](operations.md)

-   **Write & test rules**

    ---

    Author Sigma, YARA, and IOC rules and validate them with replay.

    [:octicons-arrow-right-24: Write rules](rule-development.md) · [Replay](replay.md)

-   **Forward alerts**

    ---

    Ship ECS NDJSON alerts to Elastic, Splunk, or a webhook.

    [:octicons-arrow-right-24: Forward alerts](siem-demos.md)

-   **Platform coverage**

    ---

    See what Windows, Linux, and macOS collect and where gaps exist.

    [:octicons-arrow-right-24: Platform coverage](coverage.md)

-   **Reference & troubleshooting**

    ---

    Look up CLI flags, configuration options, or diagnose a setup issue.

    [:octicons-arrow-right-24: CLI](cli.md) · [Configuration](configuration.md) · [Troubleshooting](troubleshooting.md)

</div>
