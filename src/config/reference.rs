//! Markdown configuration reference.
//!
//! Every option is listed in [`CONFIG_OPTIONS`] with a one-line description.
//! Defaults are read from [`AppConfig::default`], so `docs/configuration.md`
//! cannot show a stale default. Tests fail when an option is added to
//! `AppConfig` without an entry here. Regenerate the page region with
//! `cargo run --bin generate-docs`.

use super::AppConfig;

pub const BEGIN: &str = "<!-- BEGIN GENERATED CONFIG REFERENCE -->";
pub const END: &str = "<!-- END GENERATED CONFIG REFERENCE -->";

/// One configuration section and its summary line.
pub struct ConfigSection {
    pub name: &'static str,
    pub summary: &'static str,
}

/// One configuration option.
pub struct ConfigOption {
    /// Dotted key, such as `scanner.sigma_enabled`.
    pub key: &'static str,
    /// Replaces the computed default when it depends on the platform or on
    /// another option.
    pub default_note: Option<&'static str>,
    pub description: &'static str,
}

const INHERITS: Option<&str> = Some("inherits `allowlist.paths`");

pub const CONFIG_SECTIONS: &[ConfigSection] = &[
    ConfigSection {
        name: "security",
        summary: "Optional access for an unprivileged integration agent.",
    },
    ConfigSection {
        name: "scanner",
        summary: "Sigma and YARA rules, YARA scan limits, and optional memory scanning.",
    },
    ConfigSection {
        name: "allowlist",
        summary: "Trusted path prefixes shared by YARA, IOC hashing, and active response.",
    },
    ConfigSection {
        name: "reload",
        summary: "Hot reload of rules, indicators, and the `[response]` section.",
    },
    ConfigSection {
        name: "logging",
        summary: "The operational log.",
    },
    ConfigSection {
        name: "alerts",
        summary: "The ECS NDJSON alert file, and optional webhook destinations.",
    },
    ConfigSection {
        name: "dedup",
        summary: "Collapsing of repeated identical alerts.",
    },
    ConfigSection {
        name: "response",
        summary: "Optional process termination. Off by default.",
    },
    ConfigSection {
        name: "ioc",
        summary: "Indicator files for hashes, IPs, domains, and path patterns.",
    },
    ConfigSection {
        name: "process",
        summary: "The process cache used for parent and context enrichment.",
    },
    ConfigSection {
        name: "network_inspection",
        summary: "Live reading of TLS and SSH handshakes and cleartext HTTP/1.x headers. Off by default.",
    },
    ConfigSection {
        name: "capture",
        summary: "Recordings written by `rustinel capture`.",
    },
    ConfigSection {
        name: "agent",
        summary: "Where the persistent `agent.id` is stored.",
    },
    ConfigSection {
        name: "telemetry",
        summary: "The `telemetry.json` loss counters that `rustinel doctor` reads.",
    },
    ConfigSection {
        name: "heartbeat",
        summary: "The agent heartbeat file and whether it also goes to the alert webhooks.",
    },
    ConfigSection {
        name: "windows",
        summary: "ETW delivery. Read on every platform so one file can serve a mixed fleet, used only on Windows.",
    },
];

pub const CONFIG_OPTIONS: &[ConfigOption] = &[
    ConfigOption {
        key: "security.integration_group",
        default_note: None,
        description: "Group or account allowed to edit the config and read logs. On Unix it must match the config file's group; on Windows it must be the only non-administrator granted write. File-only, restart required. See [integration access](security.md#integration-access).",
    },
    ConfigOption {
        key: "security.integration_rules_directory",
        default_note: None,
        description: "Optional absolute administrator-owned directory in which the integration may manage rules and IOC files. Requires integration_group; file-only, restart required.",
    },
    // scanner
    ConfigOption {
        key: "scanner.sigma_enabled",
        default_note: None,
        description: "Evaluate Sigma rules.",
    },
    ConfigOption {
        key: "scanner.sigma_rules_path",
        default_note: None,
        description: "Sigma rules directory, loaded recursively.",
    },
    ConfigOption {
        key: "scanner.sigma_local_rules_paths",
        default_note: None,
        description: "Extra Sigma directories, loaded recursively after the managed pack. `rules install` and `rules update` never touch them, and a local rule wins over a pack rule with the same `id`.",
    },
    ConfigOption {
        key: "scanner.sigma_match_mode",
        default_note: None,
        description: "`best` emits the highest-severity detection per pass; `all` emits every matching detection rule.",
    },
    ConfigOption {
        key: "scanner.yara_enabled",
        default_note: None,
        description: "Scan new process executables and qualifying files written to disk with YARA.",
    },
    ConfigOption {
        key: "scanner.yara_rules_path",
        default_note: None,
        description: "Directory of `.yar` and `.yara` files, loaded recursively.",
    },
    ConfigOption {
        key: "scanner.yara_local_rules_paths",
        default_note: None,
        description: "Extra YARA directories, compiled after the managed pack. `rules install` and `rules update` never touch them, and a local rule wins over a pack rule with the same name.",
    },
    ConfigOption {
        key: "scanner.yara_allowlist_paths",
        default_note: INHERITS,
        description: "Path prefixes YARA never scans. Replaces `allowlist.paths` for YARA once set.",
    },
    ConfigOption {
        key: "scanner.yara_scan_timeout_ms",
        default_note: None,
        description: "Time limit for one file scan, or for all memory reads of one process. `0` disables it.",
    },
    ConfigOption {
        key: "scanner.yara_max_file_mb",
        default_note: None,
        description: "Larger files are reported as oversized instead of scanned. `0` disables the limit.",
    },
    ConfigOption {
        key: "scanner.yara_memory_enabled",
        default_note: None,
        description: "Scan the memory of all new processes. Needs `yara_enabled`. Linux memfd executions are memory scanned even when this is disabled.",
    },
    ConfigOption {
        key: "scanner.yara_memory_queue_capacity",
        default_note: None,
        description: "Pending memory scans. New scans are dropped when it is full.",
    },
    ConfigOption {
        key: "scanner.yara_memory_delay_ms",
        default_note: None,
        description: "Wait after process start before reading memory, so packed code can unpack.",
    },
    ConfigOption {
        key: "scanner.yara_memory_max_process_mb",
        default_note: None,
        description: "Stop reading a process after this many MB.",
    },
    ConfigOption {
        key: "scanner.yara_memory_max_region_mb",
        default_note: None,
        description: "Most memory read from one region at a time, in MB.",
    },
    ConfigOption {
        key: "scanner.yara_memory_include_private",
        default_note: None,
        description: "Scan private (anonymous) memory. On Linux, includes unnamed anonymous mappings, `[heap]`, and `[stack]`; other bracket-named mappings such as `[vdso]`, `[vvar]`, and `[vsyscall]` are excluded. On macOS, the dyld shared cache counts as library memory and is scanned under the image and mapped options instead. On Windows, committed `MEM_PRIVATE` regions are scanned.",
    },
    ConfigOption {
        key: "scanner.yara_memory_include_image",
        default_note: None,
        description: "Scan memory backed by executables and libraries. Linux memfd executions include memfd image mappings even when this is disabled.",
    },
    ConfigOption {
        key: "scanner.yara_memory_include_mapped",
        default_note: None,
        description: "Scan memory-mapped files. On Windows, a committed region is scanned when its base protection is readable (read-only, read-write, write-copy, execute-read, execute-read-write, or execute-write-copy), whatever modifier bits such as `PAGE_NOCACHE` or `PAGE_WRITECOMBINE` accompany it. `PAGE_GUARD`, `PAGE_NOACCESS`, and execute-only regions are never read, and reserved and free regions are not scanned. At debug level the `scanner` target logs one region summary per process, separating `excluded_protection` and `excluded_kind` (never read) from `read_failed` (eligible but the read failed).",
    },
    ConfigOption {
        key: "scanner.suricata_enabled",
        default_note: None,
        description: "Enable Suricata-lite `.rules` evaluation over normalized TLS, SSH, DNS, and network events.",
    },
    ConfigOption {
        key: "scanner.suricata_rules_path",
        default_note: None,
        description: "Directory or `.rules` file loaded when `scanner.suricata_enabled` is true.",
    },
    ConfigOption {
        key: "scanner.suricata_home_net",
        default_note: Some("RFC1918 + fc00::/7"),
        description: "CIDR ranges matched by `$HOME_NET` (and negated by `$EXTERNAL_NET`) in Suricata rules.",
    },
    // allowlist
    ConfigOption {
        key: "allowlist.paths",
        default_note: Some("OS directories, see below"),
        description: "Trusted path prefixes. Each module uses this list until its own allowlist is set.",
    },
    ConfigOption {
        key: "allowlist.excluded_paths",
        default_note: Some("Windows writable folders, see below; empty elsewhere"),
        description: "Directory prefixes never trusted by YARA, IOC hashing, or active response, even with module-specific allowlists.",
    },
    // reload
    ConfigOption {
        key: "reload.enabled",
        default_note: None,
        description: "Reload rules, indicators, and the `[response]` section when their files change.",
    },
    ConfigOption {
        key: "reload.debounce_ms",
        default_note: None,
        description: "Wait this long after the last change before reloading.",
    },
    ConfigOption {
        key: "reload.fallback_poll_interval_ms",
        default_note: None,
        description: "Safety poll interval, also used while the file watcher is active to recover missed changes.",
    },
    // logging
    ConfigOption {
        key: "logging.level",
        default_note: None,
        description: "`trace`, `debug`, `info`, `warn`, or `error`.",
    },
    ConfigOption {
        key: "logging.filter",
        default_note: Some("unset"),
        description: "A `tracing` filter expression. Overrides `level` when valid.",
    },
    ConfigOption {
        key: "logging.directory",
        default_note: None,
        description: "Operational log directory.",
    },
    ConfigOption {
        key: "logging.filename",
        default_note: None,
        description: "Operational log file name. Rotated daily with a date suffix.",
    },
    ConfigOption {
        key: "logging.console_output",
        default_note: None,
        description: "Mirror the log to the console. `rustinel run` enables the console anyway; pass `--no-console` to turn it off.",
    },
    // alerts
    ConfigOption {
        key: "alerts.directory",
        default_note: None,
        description: "Alert directory.",
    },
    ConfigOption {
        key: "alerts.filename",
        default_note: None,
        description: "Alert file name. Rotated daily with a date suffix.",
    },
    ConfigOption {
        key: "alerts.match_debug",
        default_note: None,
        description: "Match detail added to alerts: `off`, `summary` (what matched), or `full` (also the matched values).",
    },
    ConfigOption {
        key: "alerts.webhook",
        default_note: Some("none"),
        description: "HTTP endpoints that also receive every alert, as `[[alerts.webhook]]` tables. See [webhook destinations](#webhook-destinations).",
    },
    // dedup
    ConfigOption {
        key: "dedup.enabled",
        default_note: None,
        description: "Collapse identical alerts within a window.",
    },
    ConfigOption {
        key: "dedup.window_secs",
        default_note: None,
        description: "Window length, counted from the first alert. Repeats do not extend it.",
    },
    ConfigOption {
        key: "dedup.max_entries",
        default_note: None,
        description: "Distinct alerts tracked at once.",
    },
    // response
    ConfigOption {
        key: "response.enabled",
        default_note: None,
        description: "Turn on the response engine.",
    },
    ConfigOption {
        key: "response.prevention_enabled",
        default_note: None,
        description: "Kill processes. When `false`, actions are only logged.",
    },
    ConfigOption {
        key: "response.min_severity",
        default_note: None,
        description: "Lowest alert severity that triggers a response: `low`, `medium`, `high`, or `critical`.",
    },
    ConfigOption {
        key: "response.channel_capacity",
        default_note: None,
        description: "Pending response actions. New ones are dropped when it is full. Read at startup only.",
    },
    ConfigOption {
        key: "response.allowlist_images",
        default_note: None,
        description: "Executable names or full paths that are never killed.",
    },
    ConfigOption {
        key: "response.allowlist_paths",
        default_note: INHERITS,
        description: "Path prefixes that are never killed. Replaces `allowlist.paths` for response once set.",
    },
    // ioc
    ConfigOption {
        key: "ioc.enabled",
        default_note: None,
        description: "Match indicator files.",
    },
    ConfigOption {
        key: "ioc.hashes_path",
        default_note: None,
        description: "MD5, SHA1, or SHA256 hashes, one per line.",
    },
    ConfigOption {
        key: "ioc.ips_path",
        default_note: None,
        description: "IP addresses and CIDR ranges.",
    },
    ConfigOption {
        key: "ioc.domains_path",
        default_note: None,
        description: "Domains. A leading `.` or `*.` also matches subdomains.",
    },
    ConfigOption {
        key: "ioc.paths_regex_path",
        default_note: None,
        description: "Path regular expressions, matched case-insensitively.",
    },
    ConfigOption {
        key: "ioc.default_severity",
        default_note: None,
        description: "Severity of IOC alerts: `low`, `medium`, `high`, or `critical`.",
    },
    ConfigOption {
        key: "ioc.max_file_size_mb",
        default_note: None,
        description: "Larger files are not hashed.",
    },
    ConfigOption {
        key: "ioc.hash_allowlist_paths",
        default_note: INHERITS,
        description: "Path prefixes that are never hashed. Replaces `allowlist.paths` for hashing once set.",
    },
    // process
    ConfigOption {
        key: "process.max_entries",
        default_note: None,
        description: "Process records kept. The oldest are evicted first.",
    },
    // network_inspection
    ConfigOption {
        key: "network_inspection.enabled",
        default_note: None,
        description: "Read the start of TLS, SSH, and cleartext HTTP/1.x connections and report their handshakes and headers. Loopback connections are not read.",
    },
    ConfigOption {
        key: "network_inspection.max_flows",
        default_note: None,
        description: "Connections followed at once. The least recently active is given up first.",
    },
    ConfigOption {
        key: "network_inspection.max_inspect_bytes",
        default_note: None,
        description: "Bytes read per direction of a connection, from 1024 to 65536.",
    },
    ConfigOption {
        key: "network_inspection.flow_idle_timeout_secs",
        default_note: None,
        description: "Seconds without traffic after which a connection is reported with what was read.",
    },
    ConfigOption {
        key: "network_inspection.channel_capacity",
        default_note: None,
        description: "Pieces of connections queued for reading. When the queue is full, handshakes are lost and counted.",
    },
    // capture
    ConfigOption {
        key: "capture.directory",
        default_note: None,
        description: "Where `rustinel capture` writes recordings when `--output` is not given.",
    },
    // agent
    ConfigOption {
        key: "agent.directory",
        default_note: None,
        description: "Directory holding the `agent-id` file that persists `agent.id` across restarts and upgrades. Delete the file to issue a new `agent.id`. See [alert identity](output.md#host-and-agent-identity).",
    },
    // telemetry
    ConfigOption {
        key: "telemetry.enabled",
        default_note: None,
        description: "Write `telemetry.json` to the log directory.",
    },
    ConfigOption {
        key: "telemetry.snapshot_interval_secs",
        default_note: None,
        description: "How often `telemetry.json` is rewritten. It is also written at shutdown.",
    },
    ConfigOption {
        key: "telemetry.loss_alert_interval_secs",
        default_note: None,
        description: "Window over which lost events are aggregated into one `agent::loss::*` alert per stage and category, covering the sensor queue, kernel-side loss and file enrichment queues. `0` disables the alert. See [sensor loss alerts](output.md#sensor-loss-alerts).",
    },
    // heartbeat
    ConfigOption {
        key: "heartbeat.webhooks",
        default_note: None,
        description: "Also send each heartbeat line to the alert webhooks. The line is always written to `heartbeat.json.<date>` in the log directory. See [heartbeat](agent-health.md#heartbeat).",
    },
    // windows
    ConfigOption {
        key: "windows.etw_flush_interval_ms",
        default_note: None,
        description: "How often the main ETW session hands over partly filled buffers. Lower is faster alerting. `0` falls back to the 1 second ETW timer. Values below 20 are raised to 20.",
    },
    ConfigOption {
        key: "windows.etw_process_flush_interval_ms",
        default_note: None,
        description: "The same for the process session. Keep it at 10 or below: the command line is read from the live process, so slower values lose it for short-lived processes, and `0` loses most of them.",
    },
    ConfigOption {
        key: "windows.security_filtering_platform_connections",
        default_note: None,
        description: "Read Security events 5156, 5157, and 5152: one per allowed connection, blocked connection, and dropped packet. Off by default because they are the highest-volume Security events. The host must also audit them, see [Windows host logging](windows-logging.md#filtering-platform-connections).",
    },
    ConfigOption {
        key: "windows.etw_process_access",
        default_note: None,
        description: "Collect Kernel-Audit-API-Calls OpenProcess attempts. Off by default because the event rate depends on host workload. Events report requested access and the result code.",
    },
    ConfigOption {
        key: "windows.security_long_tail_events",
        default_note: None,
        description: "Read Security events 4672 (special privileges assigned), 5140 (network share accessed), and 4799 (local group membership enumerated). Off by default because 4672 and 5140 follow logon and file-server traffic. The host must also audit them, see [Windows host logging](windows-logging.md#long-tail-events).",
    },
    ConfigOption {
        key: "windows.security_domain_controller_events",
        default_note: None,
        description: "Read the domain-controller Security events: 4768 and 4769 (Kerberos tickets), 4662 (directory object operation), 4742 (computer account changed), 4661 (SAM or directory handle), 4673 (privileged service called), 5137 and 5141 (directory object created, deleted). Off by default because a domain controller writes them at the rate of its Kerberos and directory traffic. The host must also audit them, see [Windows host logging](windows-logging.md#domain-controller-events).",
    },
];

/// The generated region of `docs/configuration.md`, markers included.
pub fn configuration_markdown() -> String {
    let defaults =
        serde_json::to_value(AppConfig::default()).expect("default configuration serializes");

    let mut out = String::new();
    out.push_str(BEGIN);
    out.push_str(
        "\n<!-- Generated from src/config/reference.rs. Edit that file \
and run `cargo run --bin generate-docs`. -->\n",
    );

    for section in CONFIG_SECTIONS {
        out.push_str(&format!(
            "\n### `[{}]`\n\n{}\n\n",
            section.name, section.summary
        ));
        out.push_str("| Option | Default | Description |\n| --- | --- | --- |\n");
        let prefix = format!("{}.", section.name);
        for option in CONFIG_OPTIONS
            .iter()
            .filter(|option| option.key.starts_with(&prefix))
        {
            let name = &option.key[prefix.len()..];
            let default = match option.default_note {
                Some(note) => note.to_string(),
                None => format!("`{}`", toml_literal(&defaults[section.name][name])),
            };
            out.push_str(&format!(
                "| `{name}` | {default} | {} |\n",
                option.description
            ));
        }
    }

    out.push_str(END);
    out.push('\n');
    out
}

/// Every leaf key of the default configuration, dotted.
pub fn default_keys() -> Vec<String> {
    let defaults =
        serde_json::to_value(AppConfig::default()).expect("default configuration serializes");
    let mut keys = Vec::new();
    if let serde_json::Value::Object(sections) = defaults {
        for (section, value) in sections {
            if let serde_json::Value::Object(options) = value {
                keys.extend(options.keys().map(|key| format!("{section}.{key}")));
            }
        }
    }
    keys.sort();
    keys
}

fn toml_literal(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => format!("\"{text}\""),
        serde_json::Value::Array(items) => format!(
            "[{}]",
            items
                .iter()
                .map(toml_literal)
                .collect::<Vec<_>>()
                .join(", ")
        ),
        serde_json::Value::Null => "unset".to_string(),
        other => other.to_string(),
    }
}
