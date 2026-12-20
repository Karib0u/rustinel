---
description: Configure Rustinel active response to terminate alerted processes safely with dry-run mode, PID-reuse protection, and allowlists.
---

# Use active response

Active response terminates the process behind an alert.

!!! warning "Off by default"

    Test your rules and allowlists in dry-run mode (`prevention_enabled = false`) before enabling termination.

[![Rustinel on Linux: a Sigma rule detects a reverse shell, then a YARA rule detects a payload and active response kills it](images/demo.gif)](images/demo.gif)

## How it works

When an alert's severity is at least `response.min_severity`, Rustinel kills the process: `TerminateProcess` on Windows, `SIGKILL` on Linux and macOS.
It acts after the event, so the process may already have done its work.

Response uses the alert's [severity](detection.md#severity), including YARA rule metadata for file and process-memory matches.
`low` is the least severe response threshold; `informational` alerts are written normally but never trigger active response.
With `scanner.sigma_match_mode = "all"`, every emitted Sigma alert is considered independently, so overlapping rules may request a response for the same process.
Response safeguards and the configured severity threshold still apply.

Rustinel never kills:

- processes under an allowlisted path or with an allowlisted name,
- PIDs 0 to 4, or Rustinel itself,
- critical system images, even when the response allowlist is overridden,
- a process whose PID or executable path is unknown.

The built-in image guard protects Windows session and security processes in the system directory, Linux init and system `sshd` images, and macOS `/sbin/launchd`.
It compares full paths, so a program with the same name elsewhere is still eligible for response.
Classic PowerShell engine-start and Application Event Log records do not identify an actor and never trigger termination through an enriched emitter PID.

macOS refuses to kill SIP-protected processes even as root.
The failure is logged and the alert is still written.

## Process identity safety

Before termination, response checks the executable path and, when available, the process start time and command-line hash against the live process.
If identity cannot be queried or does not match, response skips termination and logs why.

- **Queued alerts (IOC hash and YARA)**: carry the start time captured with the original event (or the writer process for written files) without adding it to alert output.
- **Truncated command lines**: skipped from comparison when a start time is present; if neither is available, response skips termination.
- **Linux start times**: compared in `/proc` clock ticks; when only an observation timestamp is available (such as file or network alerts), any process started after that sighting is rejected as PID reuse.
- **Missing start times** (such as most Windows Event Log records): only the remaining available identity fields are checked.

| Platform | Guarantee between validation and termination |
| --- | --- |
| Linux | Response opens a `pidfd`, reads identity from `/proc`, and confirms the pinned process is still live after the reads. It sends `SIGKILL` through that same `pidfd`, so PID reuse cannot redirect termination to a replacement. |
| Windows | Response opens one handle with query and terminate rights, reads identity through it, and calls `TerminateProcess` on that same handle. PID reuse cannot redirect termination to a replacement. |
| macOS | Response checks identity before sending `SIGKILL` by PID. A small window remains in which the process can exit and its PID can be reused before the signal is sent. |

Linux response requires working `pidfd_open` and `pidfd_send_signal` system calls.
If the kernel or security policy prevents their use, response logs the failure and does not fall back to killing by PID.

## 1. Turn on dry run

```toml
[response]
enabled = true
prevention_enabled = false   # log only
min_severity = "high"
```

Changes to `[response]` apply without a restart.

## 2. Trigger a test

Build and run the YARA demo binary from the repository.
It contains a string that the bundled YARA rule matches:

=== "Linux and macOS"

    ```bash
    rustc examples/yara_demo.rs -o examples/yara_demo
    ./examples/yara_demo
    ```

=== "Windows"

    ```powershell
    rustc .\examples\yara_demo.rs -o .\examples\yara_demo.exe
    .\examples\yara_demo.exe
    ```

The operational log shows what would have happened:

```text
response: Active response would terminate process pid=4242 image="/home/me/rustinel/examples/yara_demo" dry_run=true
```

The bundled `whoami` rule is not a good test: `whoami` lives in a trusted system folder, so the expected log line is `Active response skipped: allowlisted`.

## 3. Turn on prevention

```toml
[response]
enabled = true
prevention_enabled = true
```

Repeat the test.
The log now shows `Active response terminated process`.

## Allowlists

`allowlist_paths` starts as a copy of the global `allowlist.paths`.
Setting it replaces that list for response only; it does not append to the defaults.
To add a trusted path, copy the effective defaults for your platform and add the new prefix.
For example, on Linux:

```toml
[response]
allowlist_images = ["backup-agent", "/opt/tools/scanner"]
allowlist_paths = [
    "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/lib64/", "/usr/libexec/",
    "/bin/", "/sbin/", "/lib/", "/lib64/",
    "/opt/trusted/",
]
```

Retain any additional paths from your global allowlist when setting this override.
Startup and `doctor` warn when the effective response allowlist omits default system paths.
See [Configuration](configuration.md#response).
