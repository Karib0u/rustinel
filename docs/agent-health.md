# Agent health

How a SIEM knows the agent is alive, why it stopped, and when it died without saying so.

## Heartbeat

A stopped agent writes nothing, so a SIEM can only notice absence, and absence needs something regular to be absent.
Rustinel writes one NDJSON line to `heartbeat.json.<date>` in the log directory every `telemetry.snapshot_interval_secs` (30 by default), starting as soon as the agent runs.
The file rotates daily like the alert file, and it is separate so tools that count lines in `alerts.json` stay correct.
It has its own writer, so it never waits behind alert output or the sensor queue.
It is not part of the alert file, so add `heartbeat.json.*` to your log shipper's paths, next to `alerts.json.*`.
`rustinel doctor` warns when the service is running and the file is not being updated.

Each line is a few hundred bytes: `@timestamp`, `event.dataset` (`edr.agent.heartbeat`), the [host and agent identity](output.md#host-and-agent-identity) (`host.name`, `agent.version`, and the rest), `uptime_secs`, `dropped_total` (total losses across bounded channels, kernel/sensor drops, and failed webhook deliveries), and its breakdown (`channel_dropped`, `sensor_dropped`, `delivery_dropped`).
The full counters stay in [`telemetry.json`](telemetry.md).
Set `heartbeat.webhooks = true` to send each line to the alert webhooks as well; it is off by default.

To find a host that went quiet, alert when a `host.name` has no heartbeat for three intervals (90 seconds by default).
In Elastic, with the file shipped to an index of your choosing:

```
FROM heartbeat-* | STATS last = MAX(@timestamp) BY host.name | WHERE last < NOW() - 90 seconds
```

## Lifecycle alerts

These are `Agent` alerts with `event.dataset` `edr.agent`, written directly to the sink like the loss alerts.
They bypass [deduplication](detection.md#deduplication), active response never sees them, and `rustinel replay` never emits them.

| `rule.name` | When | `edr.rule.severity` |
| --- | --- | --- |
| `agent::lifecycle::stopping` | Shutdown has drained the sensors and the alert sink is about to close | `Low`, `High` for `sensor_failure` |
| `agent::lifecycle::unclean_shutdown` | At startup, the previous run never reached the end of its shutdown | `High` |
| `agent::lifecycle::duplicate_instance` | A running agent observes another Rustinel agent instance starting | `Medium` |

`stopping` carries `process.pid` (the agent's PID), `edr.agent.lifecycle.reason`, and when stopped by a signal on Linux or macOS, `edr.agent.lifecycle.signal` plus the signal sender's identity where known (`edr.agent.lifecycle.stopped_by.pid`, `edr.agent.lifecycle.stopped_by.executable`, `edr.agent.lifecycle.stopped_by.user`, `edr.agent.lifecycle.stopped_by.uid`, `edr.agent.lifecycle.stopped_by.logon_id`, and `user.name`/`user.id`):

| Reason | Meaning |
| --- | --- |
| `signal` | SIGINT, SIGTERM, SIGHUP, or Ctrl+C. A service stop on Linux and macOS arrives as SIGTERM or SIGINT, so `rustinel service restart` and the stop before an update also report `signal` |
| `service_stop` | The Windows service manager stopped the service |
| `sensor_failure` | A sensor failed to start or ended on its own, or a critical worker exited. The agent exits with status 1 so the service manager restarts it |

The agent keeps a `run-state` file in `agent.directory`.
It says `running` with the agent's PID and process start time, and `stopped` once shutdown has finished.
If startup finds `running` and that process lifetime has ended, even if another process reused the PID, `unclean_shutdown` is written with `process.pid` (the new agent's PID), `edr.agent.lifecycle.previous_pid` (when recorded in `run-state`), and `edr.agent.lifecycle.last_snapshot_at`, the time of that run's last `telemetry.json` snapshot, when one exists.
Markers without a process start time are preserved only when the PID still belongs to the same agent executable.
A graceful stop, `rustinel service restart`, and a restart after `rustinel update` leave `stopped` and do not alert.
A `sensor_failure` exit writes `stopping` and marks the run `stopped`, so the supervised restart does not raise a second alert for the same incident.
A first run, with no file, writes nothing.
A second agent started while the first is alive refuses to start unless `--allow-duplicate` is passed, leaving `run-state` untouched.
When `--allow-duplicate` is set, the second instance logs a warning and still leaves `run-state` to the primary instance.
In either case, including when the second copy points at a different configuration file, the running agent emits `agent::lifecycle::duplicate_instance` with `edr.agent.lifecycle.duplicate.pid`, `edr.agent.lifecycle.duplicate.executable`, `edr.agent.lifecycle.duplicate.config_path` (when `--config` was given), and `edr.agent.lifecycle.duplicate.user`.
A host reboot that ends the agent without a graceful stop still raises `unclean_shutdown` at the next start.

## Agent access alerts

On Linux, a process with `CAP_SYS_ADMIN` can open any of the agent's eBPF maps, programs or links by ID, then read or rewrite a map, or detach a link and blind a hook.
A process with ptrace rights over the agent can copy its eBPF descriptors with `pidfd_getfd` or rewrite its memory.
Kernel probes report both, and Rustinel raises an alert naming the process that did it.

| Field | Value |
| --- | --- |
| `rule.name` | `agent::tamper::bpf_object_access` or `agent::tamper::ptrace_access` |
| `edr.rule.engine` | `Agent`, not a detection engine |
| `edr.rule.severity` | `High` |
| `event.dataset` | `edr.agent` |
| `process.pid`, `process.name`, `process.executable`, `process.command_line`, `process.working_directory` | The process that made the attempt |
| `process.thread.id`, `process.thread.name` | The thread that made the first attempt, which can be named apart from the process, such as `tokio-runtime-w` |
| `process.parent.pid`, `process.parent.name`, `process.parent.executable`, `process.parent.command_line` | Its parent |
| `edr.agent.access.ancestors` | The executables of its ancestors, parent first, up to eight |
| `user.id`, `user.name` | The account the process runs as, `root` under `sudo` |
| `edr.process.logon_id`, `edr.process.logon_user` | The audit login UID and its account: who logged in, which `sudo` and `su` keep. Absent for services started by systemd |
| `event.outcome` | `success` when the kernel allowed at least one of the attempts, `failure` when it refused them all |
| `edr.agent.access.attempts` | Attempts grouped into this alert |
| `edr.agent.access.allowed` | Attempts the kernel allowed |
| `edr.agent.access.targets` | For `bpf_object_access`, the objects asked for, such as `map PROCESS_RING (id 12)`, at most 16 |
| `edr.agent.access.targets_omitted` | Objects asked for beyond those listed |
| `edr.agent.access.operations` | For `ptrace_access`, the distinct operations tried, named like `DesiredAccess` in [Linux process access](field-availability.md#linux-process-access), or `other` |

The bpf alert covers `BPF_MAP_GET_FD_BY_ID`, `BPF_PROG_GET_FD_BY_ID` and `BPF_LINK_GET_FD_BY_ID` for any object the agent loaded.
The ptrace alert is built on the same events as Sigma's `process_access`, but needs no rule, and it counts every attempt while Sigma sees repeats once a minute.
It covers attach-mode access checks: `ptrace` itself, `pidfd_getfd`, `process_vm_readv` and `process_vm_writev`, and `/proc/<pid>/mem`.
Read-mode access such as `ps` or listing `/proc/<pid>/fd` is not reported.
An alert reports every attempt the probes see, with what the kernel answered: a `bpf_object_access` alert with `failure` is a process without `CAP_SYS_ADMIN` trying, one with `success` got a descriptor to the object.
For ptrace, `success` means the kernel's checks and every LSM allowed the access, and `failure` that one of them refused it: the caller neither owns the agent nor holds `CAP_SYS_PTRACE`, or an LSM such as Yama said no.
The alert does not say what the process then did with the object or the access.
The kernel turns some attempts down before the probes see them, and those do not alert: opening `/proc/<pid>/mem` without the file permission, and, on kernels before 5.19 with `kernel.unprivileged_bpf_disabled` set, a `bpf(2)` lookup by a process with neither `CAP_BPF` nor `CAP_SYS_ADMIN`.

The process comes from the agent's process cache when it knows it, and from `/proc` otherwise; a process that has exited and was never seen by the agent has only its PID and thread name.
Ancestors are read from `/proc` and stop at one that has exited.
Attempts by one process are grouped for a second into one alert per kind, so `bpftool prog show` run as root, which opens every program on the host, raises a single alert listing the agent's.
The agent's own lookups never alert.
A second agent on the same host is another process: when one Rustinel reads the other's memory to enrich its events, it raises `ptrace_access`.
The events share the process ring, so on a full ring they are lost with the process events, see [sensor loss alerts](output.md#sensor-loss-alerts).
They are written directly to the sink like the other agent alerts, and bypass deduplication and active response.
`rustinel doctor` lists the probes as the `agent_bpf_access` and `agent_ptrace_access` features.
On a kernel without a symbol for `__ptrace_may_access`, `agent_ptrace_access` is degraded: a refused `ptrace` attach does not alert, while the other refused attempts still do.
