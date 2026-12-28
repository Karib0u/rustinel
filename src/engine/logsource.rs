use super::Engine;
use crate::models::event_actions;
use crate::models::{EventCategory, FieldViewName, NormalizedEvent};
use crate::vocab::Platform;
use serde::{Deserialize, Serialize};

const SYSMON_VIEW: &str = FieldViewName::SYSMON.as_str();
const AUDITD_VIEW: &str = FieldViewName::AUDITD.as_str();

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogSource {
    /// Category (e.g., process_creation, network_connection)
    #[serde(default)]
    pub category: Option<String>,

    /// Product (e.g., windows)
    #[serde(default)]
    pub product: Option<String>,

    /// Service (e.g., sysmon)
    #[serde(default)]
    pub service: Option<String>,
}

/// Normalized Sigma logsource key used for rule indexing and event routing.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct LogSourceKey {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
}

impl LogSourceKey {
    pub(crate) fn normalize_value(value: Option<&str>) -> Option<String> {
        value
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
    }

    pub fn from_logsource(logsource: &LogSource) -> Self {
        Self {
            product: Self::normalize_value(logsource.product.as_deref()),
            service: Self::normalize_value(logsource.service.as_deref()),
            category: Self::normalize_value(logsource.category.as_deref()),
        }
    }

    pub(crate) fn from_parts(
        product: Option<&str>,
        service: Option<&str>,
        category: Option<&str>,
    ) -> Self {
        Self {
            product: product.map(ToString::to_string),
            service: service.map(ToString::to_string),
            category: category.map(ToString::to_string),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.product.is_none() && self.service.is_none() && self.category.is_none()
    }

    pub(crate) fn matches_tuple(&self, tuple: &Self) -> bool {
        self.product
            .as_deref()
            .map(|value| tuple.product.as_deref() == Some(value))
            .unwrap_or(true)
            && self
                .service
                .as_deref()
                .map(|value| tuple.service.as_deref() == Some(value))
                .unwrap_or(true)
            && self
                .category
                .as_deref()
                .map(|value| tuple.category.as_deref() == Some(value))
                .unwrap_or(true)
    }

    /// The telemetry category this logsource needs, used to group rules that
    /// loaded without a backing collector. Sigma's `category` is the natural
    /// name; rules that route on `service` alone (the generic DNS logsource,
    /// for one) fall back to it, and a product-only logsource to the product.
    pub fn telemetry_category(&self) -> String {
        if let Some(category) = &self.category {
            return category.clone();
        }
        if let Some(service) = &self.service {
            return format!("service:{service}");
        }
        self.product
            .clone()
            .unwrap_or_else(|| "<empty logsource>".to_string())
    }

    pub fn display(&self) -> String {
        let mut parts = Vec::new();

        if let Some(product) = &self.product {
            parts.push(format!("product: {}", product));
        }
        if let Some(service) = &self.service {
            parts.push(format!("service: {}", service));
        }
        if let Some(category) = &self.category {
            parts.push(format!("category: {}", category));
        }

        if parts.is_empty() {
            "<empty logsource>".to_string()
        } else {
            parts.join(", ")
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RuleLoadDecision {
    Load { collector_active: bool },
    ProductMismatch,
    Deferred,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSourceStatus {
    Supported,
    ProductMismatch,
    Deferred,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogSourceClassification {
    pub status: LogSourceStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collector_active: Option<bool>,
}

/// One rule-routing alias paired with the field vocabulary used to evaluate it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LogSourceRoute {
    pub(crate) key: LogSourceKey,
    pub(crate) view: FieldViewName,
}

impl LogSourceRoute {
    fn sysmon(key: LogSourceKey) -> Self {
        Self {
            key,
            view: FieldViewName::SYSMON,
        }
    }

    /// The `linux/auditd` route, which no category narrows: auditd rules name
    /// record types in their detection, not a Sigma category.
    fn auditd() -> Self {
        Self {
            key: LogSourceKey::from_parts(Some("linux"), Some(AUDITD_VIEW), None),
            view: FieldViewName::AUDITD,
        }
    }
}

pub(crate) fn current_platform() -> Platform {
    #[cfg(windows)]
    {
        Platform::Windows
    }

    #[cfg(target_os = "linux")]
    {
        Platform::Linux
    }

    #[cfg(target_os = "macos")]
    {
        Platform::MacOS
    }

    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        Platform::Windows
    }
}

pub(crate) fn platform_product(platform: Platform) -> &'static str {
    match platform {
        Platform::Windows => "windows",
        Platform::Linux => "linux",
        Platform::MacOS => "macos",
    }
}

/// Normalize an `rsigma-parser` logsource into Rustinel's routing key.
pub(crate) fn logsource_key(logsource: &rsigma_parser::LogSource) -> LogSourceKey {
    LogSourceKey {
        product: LogSourceKey::normalize_value(logsource.product.as_deref()),
        service: LogSourceKey::normalize_value(logsource.service.as_deref()),
        category: LogSourceKey::normalize_value(logsource.category.as_deref()),
    }
}

/// Normalize a document's own logsource in place, so the value RSigma routes on
/// is the one Rustinel judged.
///
/// [`Engine::rule_load_decision`] reads a rule's logsource through
/// [`logsource_key`], which trims and lowercases it. RSigma then routes on the
/// document's raw logsource, comparing case-insensitively but *not* trimming.
/// Without this, a rule declaring `category: " dns "` is accepted at load,
/// counted as loaded, and can never match — the silent-inert-rule failure this
/// engine works hardest to avoid.
///
/// Only the three routing dimensions are touched: `definition` is free text,
/// and RSigma's routing check ignores custom dimensions.
pub(crate) fn normalize_logsource_in_place(logsource: &mut rsigma_parser::LogSource) {
    logsource.product = LogSourceKey::normalize_value(logsource.product.as_deref());
    logsource.service = LogSourceKey::normalize_value(logsource.service.as_deref());
    logsource.category = LogSourceKey::normalize_value(logsource.category.as_deref());
}

impl Engine {
    pub(crate) fn is_supported_category(category: &str) -> bool {
        matches!(
            category,
            "process_creation"
                | "process_access"
                | "process_tampering"
                | "namespace_change"
                | "network_connection"
                | "file_event"
                | "file_create"
                | "file_delete"
                | "file_change"
                | "file_rename"
                | "registry_event"
                | "registry_add"
                | "registry_set"
                | "registry_delete"
                | "dns_query"
                | "dns"
                | "image_load"
                | "driver_load"
                | "create_remote_thread"
                | "ps_script"
                | "ps_module"
                | "ps_classic_start"
                | "wmi_event"
                | "service_creation"
                | "task_creation"
        )
    }

    pub(crate) fn is_recognized_windows_service(service: &str) -> bool {
        matches!(
            service,
            "sysmon"
                | "security"
                | "windefend"
                | "application"
                | "system"
                | "taskscheduler"
                | "task scheduler"
                | "powershell"
                | "powershell-classic"
                | "microsoft-windows-powershell"
                | "dns-client"
                | "dns"
                | "wmi"
        )
    }

    pub(crate) fn is_deferred_linux_service(service: &str) -> bool {
        matches!(
            service,
            "cron" | "syslog" | "clamav" | "vsftpd" | "guacamole" | "builtin"
        )
    }

    fn active_logsource_keys(&self) -> Vec<LogSourceKey> {
        let mut tuples = match self.platform {
            Platform::Linux => vec![
                LogSourceKey::from_parts(
                    Some("linux"),
                    Some(SYSMON_VIEW),
                    Some("process_creation"),
                ),
                LogSourceKey::from_parts(
                    Some("linux"),
                    Some(SYSMON_VIEW),
                    Some("network_connection"),
                ),
                LogSourceKey::from_parts(Some("linux"), Some(SYSMON_VIEW), Some("file_event")),
                LogSourceKey::from_parts(Some("linux"), Some(SYSMON_VIEW), Some("file_create")),
                LogSourceKey::from_parts(Some("linux"), Some(SYSMON_VIEW), Some("file_delete")),
                LogSourceKey::from_parts(Some("linux"), Some(SYSMON_VIEW), Some("file_rename")),
                LogSourceKey::from_parts(Some("linux"), Some(SYSMON_VIEW), Some("dns_query")),
                LogSourceKey::from_parts(Some("linux"), Some(SYSMON_VIEW), Some("driver_load")),
                LogSourceKey::from_parts(Some("linux"), None, Some("process_access")),
                LogSourceKey::from_parts(Some("linux"), None, Some("process_tampering")),
                LogSourceKey::from_parts(Some("linux"), None, Some("namespace_change")),
                LogSourceKey::from_parts(Some("linux"), Some("auth"), None),
                LogSourceKey::from_parts(Some("linux"), Some("sshd"), None),
                LogSourceKey::from_parts(Some("linux"), Some("sudo"), None),
            ],
            // macOS telemetry comes from ESF (process, file) and /dev/bpf
            // (network, DNS); mirror the Linux collector coverage.
            Platform::MacOS => vec![
                LogSourceKey::from_parts(
                    Some("macos"),
                    Some(SYSMON_VIEW),
                    Some("process_creation"),
                ),
                LogSourceKey::from_parts(
                    Some("macos"),
                    Some(SYSMON_VIEW),
                    Some("network_connection"),
                ),
                LogSourceKey::from_parts(Some("macos"), Some(SYSMON_VIEW), Some("file_event")),
                LogSourceKey::from_parts(Some("macos"), Some(SYSMON_VIEW), Some("file_create")),
                LogSourceKey::from_parts(Some("macos"), Some(SYSMON_VIEW), Some("file_delete")),
                LogSourceKey::from_parts(Some("macos"), Some(SYSMON_VIEW), Some("file_rename")),
                LogSourceKey::from_parts(Some("macos"), Some(SYSMON_VIEW), Some("dns_query")),
            ],
            Platform::Windows => vec![
                LogSourceKey::from_parts(Some("windows"), None, Some("process_access")),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some(SYSMON_VIEW),
                    Some("process_creation"),
                ),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some(SYSMON_VIEW),
                    Some("network_connection"),
                ),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("file_event")),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("file_create")),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("file_delete")),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("file_change")),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("file_rename")),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some(SYSMON_VIEW),
                    Some("registry_event"),
                ),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("registry_add")),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("registry_set")),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some(SYSMON_VIEW),
                    Some("registry_delete"),
                ),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("image_load")),
                LogSourceKey::from_parts(Some("windows"), Some(SYSMON_VIEW), Some("driver_load")),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some(SYSMON_VIEW),
                    Some("create_remote_thread"),
                ),
                LogSourceKey::from_parts(Some("windows"), Some("dns-client"), Some("dns_query")),
                LogSourceKey::from_parts(Some("windows"), Some("dns"), Some("dns_query")),
                LogSourceKey::from_parts(Some("windows"), Some("powershell"), Some("ps_script")),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some("powershell-classic"),
                    Some("ps_script"),
                ),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some("microsoft-windows-powershell"),
                    Some("ps_script"),
                ),
                LogSourceKey::from_parts(Some("windows"), Some("powershell"), Some("ps_module")),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some("powershell-classic"),
                    Some("ps_module"),
                ),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some("microsoft-windows-powershell"),
                    Some("ps_module"),
                ),
                LogSourceKey::from_parts(Some("windows"), None, Some("ps_classic_start")),
                LogSourceKey::from_parts(Some("windows"), Some("powershell-classic"), None),
                LogSourceKey::from_parts(Some("windows"), Some("wmi"), Some("wmi_event")),
                LogSourceKey::from_parts(Some("windows"), Some("wmi"), None),
                LogSourceKey::from_parts(Some("windows"), Some("system"), Some("service_creation")),
                LogSourceKey::from_parts(Some("windows"), Some("security"), None),
                LogSourceKey::from_parts(Some("windows"), Some("windefend"), None),
                // SigmaHQ's product-less AV verdict rules: Defender detections.
                LogSourceKey::from_parts(None, None, Some("antivirus")),
                LogSourceKey::from_parts(Some("windows"), Some("application"), None),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some("taskscheduler"),
                    Some("task_creation"),
                ),
                LogSourceKey::from_parts(
                    Some("windows"),
                    Some("task scheduler"),
                    Some("task_creation"),
                ),
            ],
        };

        tuples.push(LogSourceKey::from_parts(
            None,
            Some("connection"),
            Some("network"),
        ));
        tuples.push(LogSourceKey::from_parts(None, Some("dns"), Some("network")));
        tuples.push(LogSourceKey::from_parts(None, None, Some("dns")));

        tuples
    }

    /// Active rule routes and the view that makes each tuple satisfiable.
    ///
    /// The native Linux and macOS collectors do not pretend to be Sysmon.
    /// `service: sysmon` names the compatibility view selected for those rule
    /// routes; collector provenance remains on the canonical event.
    pub(crate) fn active_logsource_routes(&self) -> Vec<LogSourceRoute> {
        let mut routes: Vec<_> = self
            .active_logsource_keys()
            .into_iter()
            .map(LogSourceRoute::sysmon)
            .collect();
        // Linux exec, file and namespace telemetry also stands for the audit records
        // auditd would have written, rendered through the auditd view.
        if self.platform == Platform::Linux {
            routes.push(LogSourceRoute::auditd());
        }
        routes
    }

    pub(crate) fn matches_active_logsource(&self, logsource: &LogSourceKey) -> bool {
        self.active_logsource_routes()
            .iter()
            .any(|route| logsource.matches_tuple(&route.key))
    }

    pub(crate) fn is_known_but_inactive_logsource(&self, logsource: &LogSourceKey) -> bool {
        let category = logsource.category.as_deref();
        let service = logsource.service.as_deref();

        match self.platform {
            // macOS shares the Linux collector model.
            Platform::Linux | Platform::MacOS => {
                let product_matches = logsource
                    .product
                    .as_deref()
                    .map(|product| product == platform_product(self.platform))
                    .unwrap_or(true);

                // The generic DNS network logsource.
                let dns_network =
                    matches!(service, Some("dns")) && matches!(category, None | Some("network"));

                // `file_change` is Sysmon Event ID 2 — the file's timestamps
                // were changed — which neither the eBPF nor the ESF sensor
                // emits: both stop at Create, Modify, Delete and Rename. The
                // category is a real one and its rules load, but nothing can
                // produce a matching event, so it is reported as unbacked
                // rather than counted as covered (issue #293).
                let file_change = matches!(category, Some("file_change"))
                    && matches!(service, None | Some("sysmon"));

                product_matches && (dns_network || file_change)
            }
            Platform::Windows => {
                let service_known = service
                    .map(Self::is_recognized_windows_service)
                    .unwrap_or(true);
                let category_known = category
                    .map(|category| category == "network" || Self::is_supported_category(category))
                    .unwrap_or(true);

                service_known
                    && category_known
                    && logsource
                        .product
                        .as_deref()
                        .map(|product| product == "windows")
                        .unwrap_or(true)
            }
        }
    }

    pub(crate) fn is_deferred_linux_logsource(&self, logsource: &LogSourceKey) -> bool {
        if self.platform != Platform::Linux || logsource.product.as_deref() != Some("linux") {
            return false;
        }

        if logsource.service.is_none() && logsource.category.is_none() {
            return true;
        }

        logsource
            .service
            .as_deref()
            .map(Self::is_deferred_linux_service)
            .unwrap_or(false)
    }

    pub fn classify_logsource_key(&self, logsource: &LogSourceKey) -> LogSourceClassification {
        let decision = self.rule_load_decision(logsource);
        let status = match decision {
            RuleLoadDecision::Load { .. } => LogSourceStatus::Supported,
            RuleLoadDecision::ProductMismatch => LogSourceStatus::ProductMismatch,
            RuleLoadDecision::Deferred => LogSourceStatus::Deferred,
            RuleLoadDecision::Unknown => LogSourceStatus::Unknown,
        };
        let collector_active = match decision {
            RuleLoadDecision::Load { collector_active } => Some(collector_active),
            _ => None,
        };

        LogSourceClassification {
            status,
            collector_active,
        }
    }

    pub fn classify_logsource(&self, logsource: &LogSource) -> LogSourceClassification {
        self.classify_logsource_key(&LogSourceKey::from_logsource(logsource))
    }

    pub(crate) fn rule_load_decision(&self, logsource: &LogSourceKey) -> RuleLoadDecision {
        if logsource.is_empty() {
            return RuleLoadDecision::Unknown;
        }

        if let Some(product) = logsource.product.as_deref() {
            if product != platform_product(self.platform) {
                return RuleLoadDecision::ProductMismatch;
            }
        }

        if self.is_deferred_linux_logsource(logsource) {
            return RuleLoadDecision::Deferred;
        }

        if self.matches_active_logsource(logsource) {
            return RuleLoadDecision::Load {
                collector_active: true,
            };
        }

        if self.is_known_but_inactive_logsource(logsource) {
            return RuleLoadDecision::Load {
                collector_active: false,
            };
        }

        RuleLoadDecision::Unknown
    }

    pub(crate) fn record_skip_for_logsource(
        &mut self,
        decision: RuleLoadDecision,
        logsource: &LogSourceKey,
    ) {
        match decision {
            RuleLoadDecision::ProductMismatch => self.skipped_product_rules += 1,
            RuleLoadDecision::Deferred => {
                self.skipped_deferred_rules += 1;
                *self
                    .deferred_logsource_counts
                    .entry(logsource.clone())
                    .or_default() += 1;
            }
            RuleLoadDecision::Unknown => {
                self.skipped_unknown_logsource_rules += 1;
                *self
                    .unknown_logsource_counts
                    .entry(logsource.clone())
                    .or_default() += 1;
            }
            RuleLoadDecision::Load {
                collector_active: false,
            } => {
                self.inactive_collector_rules += 1;
                *self
                    .inactive_collector_counts
                    .entry(logsource.clone())
                    .or_default() += 1;
            }
            RuleLoadDecision::Load {
                collector_active: true,
            } => {}
        }
    }

    /// The routes of an event, from the only fields that decide them.
    ///
    /// `sigma doctor` calls this with each emitted event shape in place of an
    /// event, so the diagnostic and the runtime share one routing table.
    pub(crate) fn concrete_logsource_aliases(
        platform: Platform,
        category: EventCategory,
        event_id: u16,
        opcode: u8,
    ) -> Vec<LogSourceKey> {
        let mut aliases = Vec::new();

        match category {
            EventCategory::ProcessAccess => {
                aliases.push(LogSourceKey::from_parts(
                    Some(platform_product(platform)),
                    None,
                    Some("process_access"),
                ));
            }
            EventCategory::ProcessTampering => {
                aliases.push(LogSourceKey::from_parts(
                    Some(platform_product(platform)),
                    None,
                    Some("process_tampering"),
                ));
            }
            EventCategory::NamespaceChange => {
                aliases.push(LogSourceKey::from_parts(
                    Some(platform_product(platform)),
                    None,
                    Some("namespace_change"),
                ));
            }
            EventCategory::Process => {
                aliases.push(LogSourceKey::from_parts(
                    Some(platform_product(platform)),
                    Some(SYSMON_VIEW),
                    Some("process_creation"),
                ));
            }
            EventCategory::Network => {
                aliases.push(LogSourceKey::from_parts(
                    Some(platform_product(platform)),
                    Some(SYSMON_VIEW),
                    Some("network_connection"),
                ));
                aliases.push(LogSourceKey::from_parts(
                    None,
                    Some("connection"),
                    Some("network"),
                ));
            }
            EventCategory::File => {
                for category in Self::sigma_file_categories(event_id, opcode) {
                    aliases.push(LogSourceKey::from_parts(
                        Some(platform_product(platform)),
                        Some(SYSMON_VIEW),
                        Some(category),
                    ));
                }
            }
            EventCategory::Registry => {
                for category in Self::sigma_registry_categories(opcode) {
                    aliases.push(LogSourceKey::from_parts(
                        Some(platform_product(platform)),
                        Some(SYSMON_VIEW),
                        Some(category),
                    ));
                }
            }
            EventCategory::Dns => {
                match platform {
                    Platform::Windows => {
                        aliases.push(LogSourceKey::from_parts(
                            Some("windows"),
                            Some("dns-client"),
                            Some("dns_query"),
                        ));
                        aliases.push(LogSourceKey::from_parts(
                            Some("windows"),
                            Some("dns"),
                            Some("dns_query"),
                        ));
                    }
                    Platform::Linux => {
                        aliases.push(LogSourceKey::from_parts(
                            Some("linux"),
                            Some(SYSMON_VIEW),
                            Some("dns_query"),
                        ));
                    }
                    Platform::MacOS => {
                        aliases.push(LogSourceKey::from_parts(
                            Some("macos"),
                            Some(SYSMON_VIEW),
                            Some("dns_query"),
                        ));
                    }
                }

                aliases.push(LogSourceKey::from_parts(None, None, Some("dns")));
                aliases.push(LogSourceKey::from_parts(None, Some("dns"), Some("network")));
            }
            EventCategory::ImageLoad => {
                aliases.push(LogSourceKey::from_parts(
                    Some(platform_product(platform)),
                    Some(SYSMON_VIEW),
                    Some("image_load"),
                ));
            }
            EventCategory::DriverLoad => {
                aliases.push(LogSourceKey::from_parts(
                    Some(platform_product(platform)),
                    Some(SYSMON_VIEW),
                    Some("driver_load"),
                ));
            }
            EventCategory::RemoteThread => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some(SYSMON_VIEW),
                    Some("create_remote_thread"),
                ));
            }
            EventCategory::Scripting => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("powershell"),
                    Some("ps_script"),
                ));
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("powershell-classic"),
                    Some("ps_script"),
                ));
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("microsoft-windows-powershell"),
                    Some("ps_script"),
                ));
            }
            EventCategory::PowerShellModule => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("powershell"),
                    Some("ps_module"),
                ));
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("powershell-classic"),
                    Some("ps_module"),
                ));
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("microsoft-windows-powershell"),
                    Some("ps_module"),
                ));
            }
            EventCategory::PowerShellClassicStart => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("powershell-classic"),
                    Some("ps_classic_start"),
                ));
            }
            EventCategory::Wmi => {
                if (5857..=5861).contains(&event_id) {
                    aliases.push(LogSourceKey::from_parts(Some("windows"), Some("wmi"), None));
                } else {
                    aliases.push(LogSourceKey::from_parts(
                        Some("windows"),
                        Some("wmi"),
                        Some("wmi_event"),
                    ));
                }
            }
            EventCategory::Service => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("system"),
                    Some("service_creation"),
                ));
            }
            EventCategory::Task => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("taskscheduler"),
                    Some("task_creation"),
                ));
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("task scheduler"),
                    Some("task_creation"),
                ));
            }
            // The Security channel is addressed by channel alone: its Sigma
            // rules carry no category and select on `EventID` instead.
            EventCategory::Security => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("security"),
                    None,
                ));
            }
            EventCategory::Defender => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("windefend"),
                    None,
                ));
                if matches!(event_id, 1116 | 1117) {
                    aliases.push(LogSourceKey::from_parts(None, None, Some("antivirus")));
                }
            }
            EventCategory::Application => {
                aliases.push(LogSourceKey::from_parts(
                    Some("windows"),
                    Some("application"),
                    None,
                ));
            }
            // Every record in the auth and authpriv facilities is `auth`;
            // sshd and sudo records are also their own service. The opcode
            // carries the program family because routing sees no fields.
            EventCategory::AuthLog => {
                aliases.push(LogSourceKey::from_parts(Some("linux"), Some("auth"), None));
                if let Some(service) = crate::models::auth_log::Program::from_code(opcode)
                    .and_then(crate::models::auth_log::Program::sigma_service)
                {
                    aliases.push(LogSourceKey::from_parts(Some("linux"), Some(service), None));
                }
            }
        }

        aliases
    }

    /// Concrete event routes with their field vocabulary attached.
    pub(crate) fn concrete_logsource_routes_for_event(
        event: &NormalizedEvent,
    ) -> Vec<LogSourceRoute> {
        Self::concrete_logsource_routes(
            event.platform,
            event.category,
            event.event_id,
            event.opcode,
        )
    }

    /// The routes of an event shape: its Sysmon-view aliases, then the auditd
    /// route when the shape stands for audit records.
    pub(crate) fn concrete_logsource_routes(
        platform: Platform,
        category: EventCategory,
        event_id: u16,
        opcode: u8,
    ) -> Vec<LogSourceRoute> {
        let mut routes: Vec<_> =
            Self::concrete_logsource_aliases(platform, category, event_id, opcode)
                .into_iter()
                .map(LogSourceRoute::sysmon)
                .collect();
        // An exec writes `SYSCALL`, `EXECVE` and `PATH` records and a file
        // operation `SYSCALL` and `PATH`. A process exit (action code 2)
        // carries neither. A namespace change writes `SYSCALL` alone.
        let audit_record = match category {
            EventCategory::Process => opcode != 2,
            EventCategory::File => true,
            // Of a `clone` the sensor does not know which system call it was.
            EventCategory::NamespaceChange => {
                opcode != crate::models::event_actions::NAMESPACE_CLONE_CODE
            }
            _ => false,
        };
        if platform == Platform::Linux && audit_record {
            routes.push(LogSourceRoute::auditd());
        }
        routes
    }

    /// Map a file event to its Sigma logsource categories.
    ///
    /// `file_change` corresponds to Sysmon Event ID 2, *file creation time
    /// changed* — timestomping — not "the file was written". Rules in that
    /// category are written against timestamp manipulation, so routing plain
    /// writes there makes any rule that keys only on `TargetFilename` fire on
    /// ordinary file activity. Writes are therefore reported under the base
    /// `file_event` family only.
    ///
    /// Both functions read `models::event_actions::EVENT_ACTIONS`, the single
    /// table every platform sensor numbers its file and registry actions from.
    /// A file event's Sysmon-compatible `event_id` wins over its `opcode`.
    #[cfg(test)]
    pub(crate) fn sigma_file_categories_for_event(event: &NormalizedEvent) -> Vec<&'static str> {
        Self::sigma_file_categories(event.event_id, event.opcode)
    }

    #[cfg(test)]
    pub(crate) fn sigma_registry_categories_for_event(
        event: &NormalizedEvent,
    ) -> Vec<&'static str> {
        Self::sigma_registry_categories(event.opcode)
    }

    fn sigma_file_categories(event_id: u16, opcode: u8) -> Vec<&'static str> {
        let row = event_actions::row_for_event_id(EventCategory::File, event_id)
            .or_else(|| event_actions::row_for_code(EventCategory::File, opcode));
        match row {
            Some(row) => row.sigma_categories.to_vec(),
            None => event_actions::unknown_action(EventCategory::File)
                .map_or_else(Vec::new, |row| row.sigma_categories.to_vec()),
        }
    }

    fn sigma_registry_categories(opcode: u8) -> Vec<&'static str> {
        match event_actions::row_for_code(EventCategory::Registry, opcode) {
            Some(row) => row.sigma_categories.to_vec(),
            None => event_actions::unknown_action(EventCategory::Registry)
                .map_or_else(Vec::new, |row| row.sigma_categories.to_vec()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::platform_product;
    use crate::engine::Engine;
    use crate::models::FieldViewName;
    use crate::vocab::Platform;

    #[test]
    fn platform_product_maps_macos() {
        assert_eq!(platform_product(Platform::MacOS), "macos");
        assert_eq!(platform_product(Platform::Linux), "linux");
        assert_eq!(platform_product(Platform::Windows), "windows");
    }

    #[test]
    fn active_logsources_carry_their_field_view() {
        for platform in [Platform::Linux, Platform::MacOS, Platform::Windows] {
            let engine = Engine::new_for_platform(platform);
            let routes = engine.active_logsource_routes();
            assert!(!routes.is_empty());
            // Every route's service names the view that evaluates it, except
            // the generic network and DNS routes, which the Sysmon view serves.
            let auditd: Vec<_> = routes
                .iter()
                .filter(|route| route.view == FieldViewName::AUDITD)
                .collect();
            assert_eq!(
                auditd.len(),
                usize::from(platform == Platform::Linux),
                "{platform:?}"
            );
            assert!(auditd
                .iter()
                .all(|route| route.key.service.as_deref() == Some(route.view.as_str())));
            assert!(routes
                .iter()
                .filter(|route| route.view != FieldViewName::AUDITD)
                .all(|route| route.view == FieldViewName::SYSMON));
            assert!(routes
                .iter()
                .filter(|route| route.key.service.as_deref() == Some("sysmon"))
                .all(|route| route.key.service.as_deref() == Some(route.view.as_str())));
        }
    }
}
