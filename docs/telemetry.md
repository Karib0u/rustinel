# telemetry.json

The running agent rewrites `telemetry.json` in its log directory every `telemetry.snapshot_interval_secs` (30 by default) and at shutdown.
It holds counts only, never endpoint data.
All counters start at zero when the agent starts.
`rustinel doctor` reads this file; see [Telemetry loss](telemetry-loss.md) for how to use it.

## Top level

| Field | Content |
| --- | --- |
| `version`, `pid`, `captured_at`, `uptime_secs` | Which agent wrote the snapshot, and when |
| `channels` | One entry per queue, see below |
| `host_state` | Attribution state occupancy and startup inventory, see below |
| `sensor_events_by_category` | Accepted and dropped sensor events by category (process, network, file, ...) |
| `artifact_resolver` | Single-open executable resolution outcomes and store occupancy |
| `linux_ebpf` | Linux kernel and userspace counters |
| `network_inspection` | TLS and SSH handshakes read live, absent when disabled |
| `macos_collectors` | macOS Endpoint Security and packet capture loss |
| `windows_event_log` | Windows Event Log subscription health, one entry per channel |
| `linux_journal` | Linux auth journal reader health |
| `field_fidelity` | Counts by populated field and [fidelity limitation](output.md#field-provenance) at normalization |
| `field_contract_violations` | Count of populated canonical fields declared `Never` by the matching field-availability contract |
| `windows_process_command_line` | Windows process starts with and without a command line |
| `windows_process_correlation` | Windows process metadata sources |
| `registry` | Windows registry key-path resolution |
| `file_attribution` | Windows file path resolution |
| `etw_decode` | Windows ETW decoding outcomes |
| `windows_thread_starts` | Windows ETW thread-start volume, latency, enrichment and session loss |
| `etw_provider_watch` | Windows ETW provider enablement checks, see [tamper alerts](output.md#etw-provider-tamper-alerts) |
| `alert_webhooks` | Delivery outcomes per [webhook](output.md#webhooks), present when one is configured |
| `windows_etw_events_lost` | Cumulative ETW kernel-buffer losses (`EventsLost`, `RealTimeBuffersLost`, `LogBuffersLost`) across all Windows sessions, omitted when zero |
| `stage_timings` | Cumulative `count`, `total_us`, and `max_us` latency counters for hot pipeline stages (`sigma_eval`, `ioc_eval`, `admission_wait`, `artifact_resolve`) |
| `self_resources` | Point-in-time resident memory (`rss_bytes`) and open file descriptor / handle count (`open_fds`) of the agent process |

Platform sections appear only on their platform, except `windows_process_correlation`, which is always present and stays at zero elsewhere.

## `host_state`

Present when the runtime has initialized attribution state.
Counts describe retained entries, including expired entries awaiting lazy cleanup, rather than exact memory bytes.
The snapshot reads each index separately while events continue to arrive.

| Field | Meaning |
| --- | --- |
| `limits` | Entry ceilings: configured `processes`, 4,096 `users`, 10,000 `dns`, and 8,192 `paths` per index |
| `processes`, `retired_processes` | One live identity per PID and recently retired identities (exit, exec, or PID reuse); each has the configured process ceiling. Retired metadata remains available for delayed events for 60 seconds |
| `process_identities` | Windows process lifetimes used for timestamp-based attribution; has the process ceiling |
| `users`, `dns` | Cached account resolutions and IP-to-hostname mappings |
| `paths` | Retained directory paths on Linux, or combined file and registry paths on Windows, including startup and recently closed entries |
| `attribution_loss` | Process-state updates without a usable subject identity or image, unknown process stops, and unusable Linux directory-open updates |
| `inventory` | Startup process enumeration: `scanned`, `seeded`, `skipped`, `duration_ms`, and optional `error` |

Windows keeps separate bounded indexes for file objects, file keys, file startup names, registry keys, registry startup names, and recently closed registry keys.
The recently closed registry index is capped at 4,096 entries.
A process skipped because it vanished, was inaccessible, or exceeded the entry ceiling contributes to `inventory.skipped`.
Linux startup attribution also requires kernel process birth-time support.

## `artifact_resolver`

The resolver opens each process image at most once per submitted event and shares the bytes between PE metadata, IOC and Sigma hashing, the imphash, a signature extension point, and YARA.
Each consumer keeps its results in its own store, keyed by file identity, under one shared eviction ceiling.

| Field | Meaning |
| --- | --- |
| `queue_capacity`, `written_file_queue_capacity`, `deadline_ms` | Pending-work bound for the image queue and the written-file queue, and maximum resolver time budget; a smaller configured YARA timeout can shorten a job |
| `admission_budget_ms` | Longest PE metadata may hold an event before it is admitted without it |
| `admission_budget_exceeded` | Events admitted without PE metadata because resolution missed the budget |
| `admission_backpressure` | Events that waited for room in the ordered admission queue; each wait is bounded by the budget |
| `deferred_budget_ms` | Longest a deferred-pass event waits for `Hashes`, `Imphash`, and the Authenticode fields before its rules evaluate it without them |
| `correlation_lateness_ms` | Maximum extra time a correlation update waits to preserve ingest order across admission and deferred passes |
| `deferred_queued` | Events whose deferred-pass rules waited for artifact fields |
| `deferred_enriched`, `deferred_unenriched` | Deferred passes evaluated with at least one artifact field, or without any |
| `deferred_budget_exceeded` | Deferred passes evaluated without the fields because the budget expired first; also counted in `deferred_unenriched` |
| `deferred_queue_saturated` | Events whose deferred-pass rules ran at admission, without the fields, because the deferred queue was full |
| `queued`, `resolved` | Jobs admitted and completed |
| `cache_hits`, `cache_misses` | Whole-job cache outcomes after the identity was measured |
| `queue_saturated`, `worker_saturated`, `deadline_exceeded` | Enrichment shed because a resolver queue or the written-file settle table was full, an I/O thread could not be started, or a job exceeded its deadline; the event is still admitted |
| `open_failed`, `identity_mismatch`, `read_failed`, `consumer_failed`, `oversized` | Explicit unavailable outcomes by cause |
| `signature_unknown`, `signature_slow` | Authenticode verifications that did not conclude, and those that took 2 seconds or more |
| `process_image_dropped`, `loaded_image_dropped`, `written_file_dropped` | Jobs shed by kind because a queue or settle table was full, a queue closed, an I/O thread could not start, or a deadline expired; excludes file-access failures and coalesced writes |
| `written_file_rejected` | File events rejected before queueing because the selector rejected them or the target path was missing or empty |
| `written_file_coalesced` | Repeated writes replaced by the latest event for the same path and object during settling |
| `identity_unavailable` | Selected written files skipped because no object identity was available to validate the opened file against: the sensor measured none, or a Windows file is not on a local volume |
| `pe_entries`, `hash_entries`, `imphash_entries`, `signature_entries`, `yara_entries` | Occupancy of every separate result store |
| `yara_generation` | Active cache generation; only YARA entries invalidate on a successful YARA reload |
| `evicted` | File identities removed from all stores by the shared eviction policy |

## `alert_webhooks`

One entry per configured destination.
Webhook losses never remove an alert from the alert file.

| Field | Meaning |
| --- | --- |
| `name`, `target` | The destination's name and `scheme://host[:port]` |
| `capacity`, `high_water_mark` | Queue size and the deepest it got |
| `queued` | Alerts accepted into the queue |
| `delivered` | Alerts answered with `2xx` |
| `failed` | Alerts given up after a non-retried response or the last attempt |
| `retries` | Retry attempts, across all alerts |
| `dropped_queue_full` | Alerts not queued because the queue was full |
| `dropped_oversized` | Alerts larger than `max_payload_bytes` |
| `abandoned_at_shutdown` | Alerts still queued when the shutdown grace period ended |

## `channels`

| Field | Meaning |
| --- | --- |
| `channel` | Queue name, such as `sensor_events` or `artifact_resolution` |
| `capacity` | Queue size |
| `accepted` | Items that entered the queue |
| `dropped` | Items dropped because the queue was full. This is the detection gap |
| `dropped_channel_closed` | Items dropped during shutdown. Not a gap |
| `high_water_mark` | Deepest the queue got |

The `alert_writer` entry counts alerts offered to the file writer, lines dropped when its queue or byte budget filled or a disk write failed, and its peak queued record count (`high_water_mark`).

## `network_inspection`

| Field | Meaning |
| --- | --- |
| `flows_active`, `buffered_bytes` | Connections being read, and the bytes held for them |
| `tls_handshakes`, `ssh_handshakes`, `incomplete` | Handshakes read, including refused ones, and connections read only in part |
| `evicted`, `queue_dropped` | Connections dropped at a memory limit, and pieces of connections lost to a full queue |

Growing `evicted` or `queue_dropped` means lost handshakes, and raises a [loss alert](output.md#sensor-loss-alerts).

## `linux_ebpf`

`families` has one entry per kernel ring (process, network, file, DNS, network inspection):

| Field | Meaning |
| --- | --- |
| `kernel_seen` | Events that passed the kernel filter |
| `kernel_submitted` | Events written to the ring |
| `kernel_ring_full` | Events lost to a full ring |
| `kernel_oversized` | Events too large for the ring |
| `kernel_map_full` | Events lost to a full kernel map |
| `in_flight` | Events still in the ring when the snapshot was taken. Not a loss |
| `userspace_received` | Records read from the ring |
| `userspace_decoded` | Records with a valid layout |
| `short_reads` | Records too short to decode |
| `userspace_internal` | Control records used inside the reader |
| `canonical_emitted` | Events passed on to the detectors |
| `userspace_dropped` | Decoded records that produced no event |
| `unresolved_file_events` | File events dropped because their path could not be rebuilt |

`abi_version` and `features` list which kernel hooks are active or degraded.

When the submission tracepoint is available and the counters can be read, `activity` contains an `io_uring_submissions` row.
Each `processes` entry carries the submitter TGID as `pid`, Rustinel's lifetime key as `process_start_time`, and the cumulative `count`.

`unattributed` counts SQPOLL submissions and submissions whose process lifetime could not be resolved.
`map_full` counts observations whose process could not be admitted to the 4,096-entry map.
Existing process counts still advance.

Counts and admission capacity reset when the agent restarts.
These counters are outside normalized events and capture source loss.
They include no opcode, path, or completion result.

When x86-64 kernel BTF exposes the IA32 emulation layout and the raw syscall exit hook is available, `activity` also contains an `ia32_file_syscalls` row.
It counts successful exits for selected IA32 file syscalls using the same process and loss fields, with its own 4,096-entry map.

## `macos_collectors`

| Field | Meaning |
| --- | --- |
| `esf.received` | Endpoint Security messages received |
| `esf.kernel_dropped` | Messages the kernel dropped, from sequence gaps |
| `esf.kernel_dropped_by_event_type` | The same drops by event type. Do not add to the total |
| `bpf.kernel_received`, `bpf.kernel_dropped` | Packets seen and dropped by the kernel, summed over interfaces |
| `bpf.stats_polls`, `bpf.stats_errors` | Successful and failed reads of the kernel counters |
| `bpf.interfaces.<name>` | The same per interface, plus `active`, `link_type`, `restarts` (workers restarted after a failure), and `error` (prefixed `persistent failure:` after 5 consecutive failures). Entries for interfaces that went away are removed |

## `windows_event_log`

One entry per channel (`System`, `Security`, `Application`, `Windows PowerShell`, and `Microsoft-Windows-Windows Defender/Operational`):

| Field | Meaning |
| --- | --- |
| `active` | The subscription is running |
| `delivered` | Records decoded |
| `last_record_id` | Last record read. Rustinel resumes from it after a restart |
| `subscription_errors` | Subscription failures, see below |
| `live_stale` | Times Windows reported that records were missed |
| `resume_failures` | Times the saved position could not be resumed |
| `retention_wraps` | Times records were overwritten before being read |
| `checkpoint_errors`, `decode_errors` | Failures saving the position or decoding a record |
| `last_error` | The most recent error |

A channel that fails, for example because it disappears while Defender updates, is retried on its own from its saved position while the other channels and ETW keep running.
Retries start after 1 second and double up to 30 seconds; `active` is `false` until one succeeds.
A subscription that stays up for 60 seconds resets the count.
When 10 retries in a row fail, or on an error that cannot clear (access denied, an invalid query), the Windows sensor stops and Rustinel exits for the service manager to restart it.
At startup, a missing channel is retried the same way instead of stopping startup.

The read position is saved under `event-log/` in the log directory.
Keep it when rotating logs, or Rustinel restarts from the oldest record.

## `linux_journal`

The reader of the `auth` and `authpriv` facilities in the systemd journal, see [Linux authentication events](linux-auth-log.md).

| Field | Meaning |
| --- | --- |
| `active` | A journalctl reader is running |
| `read` | Records journalctl printed |
| `delivered` | Events handed to the pipeline |
| `dropped` | Events refused because the sensor queue was full |
| `untrusted` | Records whose sender was not shown to be privileged, such as a `logger` line from an ordinary user. Expected, not loss |
| `same_user` | sudo and su records kept because the invoker they name is the sender's own user ID. Included in `delivered` |
| `reader_restarts` | Times journalctl exited and was restarted from the saved cursor |
| `resume_failures` | Starts whose saved cursor belonged to another journal, such as after a reboot with a volatile journal |
| `retention_wraps` | Starts at which journal retention had removed records after the saved cursor |
| `checkpoint_errors`, `decode_errors` | Failures reading or saving the cursor, or reading a record |
| `last_seqnum` | journald sequence number of the last record read |
| `last_error` | The most recent error |

The reader restarts after 1 second, doubling up to 60 seconds, and never stops the agent.
The cursor is saved under `journal/` in the log directory.
Keep it when rotating logs, or Rustinel restarts at the end of the journal and misses what happened while it was stopped.

## Windows process sections

`windows_process_command_line` counts process starts whose command line was `attempted`, `captured`, and `missed`.
The same live read also supplies `CurrentDirectory`: `current_directory_captured` and `current_directory_missed` count process starts with and without it.
`backfill_queries`, `backfill_micros`, and `backfill_max_micros` give the number, total duration, and worst duration of those live reads, in microseconds.

`windows_process_correlation` counts how process metadata from two ETW sources was joined: `matched`, `unmatched`, `conflicting`, `classic_unmatched`, `classic_command_line`, `classic_records`, `rundown`, `decode_failed`, and `session_failures`.
The same block counts the logon-session back-fill: `logon_id_captured` when the live process token was read and `logon_id_missed` when it was not (the process exited first, its start time no longer matched, or the token was not readable).

## `registry`

| Field | Meaning |
| --- | --- |
| `events_received` | Registry writes decoded |
| `events_resolved` | Writes passed on with a key path |
| `events_unresolved` | Writes dropped for lack of a key path. This is the gap |
| `resolved_from_snapshot` | Resolved from the key list taken at startup |
| `resolved_after_close` | Resolved from a key that had just been closed |
| `snapshot_keys`, `rundown_attempted` | Size of the startup key list, and whether it was taken |
| `naming_create`, `naming_open`, `naming_failed` | Events that named a key, and those whose open failed |

## `file_attribution`

| Field | Meaning |
| --- | --- |
| `attempted` | File events that needed a path |
| `resolved_from_event` | Named by the event itself |
| `resolved_from_index` | Named from earlier events for the same file handle |
| `unresolved` | Dropped for lack of a path. This is the gap |
| `index_capacity_evictions` | Handles forgotten because the index was full |
| `rundown` | The file list taken at startup: whether it was accepted, and its size |

## `etw_provider_watch`

| Field | Meaning |
| --- | --- |
| `checks` | Comparison passes completed, one every 30 seconds |
| `mismatches` | Provider comparisons that found a difference, counted on every pass while the difference lasts |
| `alerts` | `agent::tamper::etw_provider_modified` alerts raised, one per change |
| `query_errors` | Passes where the kernel could not be asked about a session or provider |

The entry is absent until the first check runs.
A healthy host shows `mismatches` and `alerts` at zero.

## `etw_decode`

| Field | Meaning |
| --- | --- |
| `records_received` | ETW records received |
| `records_filtered` | Records ignored on purpose. Not a loss |
| `records_indexed` | Records used only to name later events |
| `records_decoded` | Records that produced an event |
| `records_unattributed` | Records dropped for lack of a path |
| `schema_errors`, `unsupported_layouts`, `fieldless_payloads` | Records that could not be decoded |
| `events_emitted` | Events passed on |
| `failures` | Decode failures by provider, event ID, and version (up to 32 keys) |
| `unkeyed_failures` | Failures past the 32-key limit |

`records_filtered` through `fieldless_payloads` add up to `records_received`.
A difference is reported as `etw_decode_reconciliation`.

## `windows_thread_starts`

| Field | Meaning |
| --- | --- |
| `records_received` | Kernel-Process thread starts delivered to the decoder |
| `same_process_filtered` | Starts with equal source and target PIDs |
| `decode_failures` | Starts whose schema or required PIDs could not be read |
| `remote_events` | Cross-process events produced before channel admission |
| `missing_source_image`, `missing_target_image` | Cross-process events missing the corresponding process image |
| `missing_start_address`, `missing_start_module` | Cross-process events missing the raw address or an observed module mapping |
| `processing_total_ns`, `processing_max_ns` | Cumulative and maximum decoder and enrichment time in nanoseconds |
| `process_session_events_lost` | Kernel-buffer losses for the shared Kernel-Process session. ETW reports them for the whole session |

Divide `processing_total_ns` by `records_received` for the mean processing time per start.
For queue shedding, read the `create_remote_thread` entry under `sensor_events_by_category`.
