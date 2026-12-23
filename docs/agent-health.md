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
In either case — including when the second copy points at a different configuration file — the running agent emits `agent::lifecycle::duplicate_instance` with `edr.agent.lifecycle.duplicate.pid`, `edr.agent.lifecycle.duplicate.executable`, `edr.agent.lifecycle.duplicate.config_path` (when `--config` was given), and `edr.agent.lifecycle.duplicate.user`.
A host reboot that ends the agent without a graceful stop still raises `unclean_shutdown` at the next start.
