pub mod inspect;
pub mod path;
pub mod prerequisites;
pub mod rules;
pub mod services;
pub mod sigma;
pub mod suricata;
mod telemetry;

pub use inspect::{
    format_human, inspect, inspect_with_options, run_cli, ConfigDiagnostic, DiagnosticResult,
    DiagnosticStatus, DoctorReport, InstallMode, ResolvedPaths, RulePackDiagnostic,
    ServiceDiagnostic,
};

/// Shown when the kernel has no BTF, by the prerequisite check and by the
/// features that need it.
pub(crate) const LINUX_BTF_FIX: &str =
    "Install kernel BTF data or use a kernel with CONFIG_DEBUG_INFO_BTF";
