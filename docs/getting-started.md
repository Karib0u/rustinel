---
description: Install Rustinel locally on Windows, Linux, or macOS, run the agent, and trigger your first ECS alert in minutes.
---

# Quickstart

Install Rustinel into a local folder, run it, and trigger the bundled demo rule.
Nothing is installed system-wide.

## 1. Install

=== "Linux"

    ```bash
    curl -fsSL https://rustinel.io/install.sh | sh
    ```

=== "Windows"

    In an elevated PowerShell:

    ```powershell
    irm https://rustinel.io/install.ps1 | iex
    ```

=== "macOS"

    ```bash
    curl -fsSL https://rustinel.io/install.sh | sh
    ```

    Before the first run, grant Full Disk Access to your terminal app, then quit and reopen it ([why](macos-permissions.md)).

The script downloads the latest release into a `rustinel` folder.
If something fails, check the [requirements](installation.md#requirements).

## 2. Start Rustinel

=== "Linux and macOS"

    ```bash
    cd rustinel
    sudo ./rustinel run
    ```

=== "Windows"

    ```powershell
    Set-Location rustinel
    .\rustinel.exe run
    ```

The first elevated run creates the `logs` folder, owned by root.
The package does not ship one, because Rustinel refuses an output folder that belongs to another account.
If startup fails on the log folder, the message names it and nothing is changed.

## 3. Trigger the demo rule

In a second terminal:

```bash
whoami
```

Rustinel prints the detection in its console.
On Windows, the whole sequence looks like this:

[![Rustinel running in an elevated PowerShell, with whoami in a second terminal triggering the demo rule](images/quickstart-windows.gif)](images/quickstart-windows.gif)

## 4. Read the alert

Alerts are written to `logs/alerts.json.<date>` inside the install folder:

=== "Linux and macOS"

    The log folder is readable by root only:

    ```bash
    sudo sh -c 'cat rustinel/logs/alerts.json.*'
    ```

=== "Windows"

    ```powershell
    Get-Content .\rustinel\logs\alerts.json.*
    ```

Each line is one alert in [ECS format](output.md), for example:

```json
{"@timestamp":"2026-08-16T21:00:05Z","event.kind":"alert","rule.name":"Example - Whoami Execution (Linux)","edr.rule.severity":"Low","process.executable":"/usr/bin/whoami"}
```

!!! tip "No alert?"

    Run `sudo ./rustinel doctor` (`.\rustinel.exe doctor` on Windows) and see [Troubleshooting](troubleshooting.md#no-alerts).

## Next steps

- [Deploy on an endpoint](operations.md) to keep Rustinel running with a real rules pack.
- [Write rules](rule-development.md) to add your own detections.
- [Forward alerts](siem-demos.md) to a SIEM or a webhook.
