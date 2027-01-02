//! Shared event normalizer.
//!
//! Owned by [`HostState`](crate::state::HostState), this converts decoded
//! [`RawEvent`](crate::sensor::RawEvent) values into the stable normalized view
//! while preserving shared enrichment and cache behavior.

use std::net::IpAddr;
use std::num::NonZeroU64;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::SystemTime;

use chrono::{DateTime, SecondsFormat, Utc};

use crate::models::*;
use crate::sensor::{
    Platform, ProcessStartKey, RawEvent, RawPayload, RawProcessAccess, RawProcessEvent,
    SensorAction,
};
use crate::state::container::ContainerResolution;
use crate::state::{DnsCache, HostState, ProcessCache, ProcessMetadata, SidCache};
use crate::utils::{convert_nt_to_dos, query_process_command_line};

/// The slice of host state the normalizer reads and writes.
///
/// [`HostState`] is the production implementation.
/// A unit test can implement it over a few caches and skip the rest of the host.
pub trait NormalizerHost {
    /// Process attribution index.
    fn processes(&self) -> &ProcessCache;
    /// Resolved user names by SID or UID.
    fn users(&self) -> &SidCache;
    /// Recent DNS answers.
    fn dns(&self) -> &DnsCache;
    /// The next value of the per-host ingest sequence.
    fn next_ingest_seq(&self) -> u64;
    /// Count an event whose process could not be attributed.
    fn record_attribution_loss(&self);
    /// Account for process access identities missing after cache enrichment.
    fn record_process_access_attribution(&self, _fields: &ProcessAccessFields) {}
    /// Count canonical fields emitted despite a `Never` availability contract.
    fn record_field_contract_violations(&self, _count: usize) {}
    /// Count the fields with known fidelity limits that an event carried.
    fn record_provenance(&self, _provenance: &Provenance) {}
    /// Count whether a Windows process start ended with a command line.
    fn record_command_line(&self, _captured: bool) {}
    /// Resolve the cgroup path and container of a Linux process event.
    #[cfg(target_os = "linux")]
    fn resolve_container(
        &self,
        pid: u32,
        parent_pid: Option<u32>,
        cgroup_id: Option<u64>,
    ) -> ContainerResolution;
}

impl NormalizerHost for HostState {
    fn processes(&self) -> &ProcessCache {
        &self.processes
    }

    fn users(&self) -> &SidCache {
        &self.users
    }

    fn dns(&self) -> &DnsCache {
        &self.dns
    }

    fn next_ingest_seq(&self) -> u64 {
        self.ingest_seq.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn record_attribution_loss(&self) {
        HostState::record_attribution_loss(self);
    }

    #[cfg(windows)]
    fn record_process_access_attribution(&self, fields: &ProcessAccessFields) {
        self.extension::<crate::sensor::windows::WindowsHostExtension>()
            .counters
            .process_access
            .record_attribution(fields);
    }

    fn record_field_contract_violations(&self, count: usize) {
        self.field_contract_violations
            .fetch_add(count as u64, Ordering::Relaxed);
    }

    fn record_provenance(&self, provenance: &Provenance) {
        self.provenance.record(provenance);
    }

    fn record_command_line(&self, captured: bool) {
        self.command_line.record(captured);
    }

    #[cfg(target_os = "linux")]
    fn resolve_container(
        &self,
        pid: u32,
        parent_pid: Option<u32>,
        cgroup_id: Option<u64>,
    ) -> ContainerResolution {
        HostState::resolve_container(self, pid, parent_pid, cgroup_id)
    }
}

/// Event normalizer that converts shared sensor events to normalized events.
/// Canonicalization borrows its host state; standalone consumers may share an Arc.
pub struct Normalizer<S = Arc<HostState>> {
    state: S,
}

impl<H, S> Normalizer<S>
where
    H: NormalizerHost + ?Sized,
    S: std::ops::Deref<Target = H>,
{
    /// Creates a new normalizer instance.
    pub fn new(state: S) -> Self {
        Self { state }
    }

    /// Generate the Sigma-compatible view for a raw event.
    pub fn normalize(&self, event: &RawEvent) -> Option<NormalizedEvent> {
        let mut provenance = event.provenance.clone();
        let fields = match &event.payload {
            RawPayload::Process(fields) => self.normalize_process(event, fields, &mut provenance),
            RawPayload::ProcessAccess(access) => {
                Some(self.normalize_process_access(event, access, &mut provenance))
            }
            RawPayload::Network(fields) => {
                self.normalize_network(event, fields.clone(), &mut provenance)
            }
            RawPayload::File(fields) => self.normalize_file(event, fields.clone(), &mut provenance),
            RawPayload::Dns(fields) => self.normalize_dns(event, fields.clone(), &mut provenance),
            RawPayload::Registry(fields) => {
                self.normalize_registry(event, fields.clone(), &mut provenance)
            }
            RawPayload::ImageLoad(fields) | RawPayload::DriverLoad(fields) => {
                self.normalize_image_load(event, fields.clone(), &mut provenance)
            }
            RawPayload::RemoteThread(fields) => Some(EventFields::RemoteThread(fields.clone())),
            RawPayload::Scripting(fields) => {
                self.normalize_powershell(event, fields.clone(), &mut provenance)
            }
            RawPayload::PowerShellModule(fields) => {
                self.normalize_powershell_module(event, fields.clone(), &mut provenance)
            }
            RawPayload::PowerShellClassicStart(fields) => {
                Some(EventFields::PowerShellClassicStart(fields.clone()))
            }
            RawPayload::Wmi(fields) => self.normalize_wmi(event, fields.clone(), &mut provenance),
            RawPayload::Service(fields) => {
                self.normalize_service(event, fields.clone(), &mut provenance)
            }
            RawPayload::Task(fields) => self.normalize_task(event, fields.clone(), &mut provenance),
            RawPayload::Security(fields) => Some(EventFields::SecurityAudit(fields.clone())),
            RawPayload::Defender(fields) => Some(EventFields::SecurityAudit(fields.clone())),
            RawPayload::Application(fields) => Some(EventFields::ApplicationEvent(fields.clone())),
            RawPayload::AuthLog(fields) => Some(EventFields::AuthLog(fields.clone())),
            RawPayload::TlsHandshake(fields) => {
                let mut fields = fields.clone();
                self.enrich_handshake_actor(
                    event,
                    &mut fields.image,
                    &mut fields.user,
                    &mut provenance,
                );
                Some(EventFields::TlsHandshake(fields))
            }
            RawPayload::SshHandshake(fields) => {
                let mut fields = fields.clone();
                self.enrich_handshake_actor(
                    event,
                    &mut fields.image,
                    &mut fields.user,
                    &mut provenance,
                );
                Some(EventFields::SshHandshake(fields))
            }
        }?;

        let normalized = NormalizedEvent {
            timestamp: format_timestamp(event.timestamp),
            source_seq: event.source_seq,
            ingest_seq: self.state.next_ingest_seq(),
            platform: event.platform,
            provider: event.provider.to_string(),
            category: event.category(),
            event_id: event.normalization.event_id,
            event_id_string: event.normalization.event_id.to_string(),
            opcode: event.normalization.action_code,
            fields,
            process_name: event.process_name.clone(),
            provenance,
            process_context: None,
        };

        // Decoder contracts are checked at the shared boundary, so every
        // decoder test that normalizes its output fails if an `Always` field
        // disappears. Keep release telemetry flowing without paying for the
        // `Always` scan or `Vec` allocations that only debug assertions use.
        #[cfg(debug_assertions)]
        {
            let missing_always = crate::field_availability::missing_always_fields(&normalized);
            let populated_never = crate::field_availability::populated_never_fields(&normalized);
            self.state
                .record_field_contract_violations(populated_never.len());
            debug_assert!(
                missing_always.is_empty(),
                "decoder omitted Always field(s) for {}: {:?}",
                crate::field_availability::category_name(normalized.category),
                missing_always
            );
            debug_assert!(
                populated_never.is_empty(),
                "decoder populated Never field(s) for {}: {:?}",
                crate::field_availability::category_name(normalized.category),
                populated_never
            );
        }
        #[cfg(not(debug_assertions))]
        {
            let violations = crate::field_availability::count_populated_never_fields(&normalized);
            self.state.record_field_contract_violations(violations);
        }

        debug_assert!(
            normalized.validate_provenance().is_ok(),
            "{:?}",
            normalized.validate_provenance()
        );
        self.state.record_provenance(&normalized.provenance);
        Some(normalized)
    }

    fn normalize_process_access(
        &self,
        event: &RawEvent,
        access: &RawProcessAccess,
        provenance: &mut Provenance,
    ) -> EventFields {
        let mut fields = access.fields.clone();
        let cache = self.state.processes();
        // A user the sensor measured at the access beats the one the process
        // started with.
        let measured_user = fields.source_user.is_some();
        #[cfg(unix)]
        if let Some(name) = fields
            .source_user
            .as_deref()
            .and_then(|user| user.parse::<u32>().ok())
            .and_then(|uid| self.state.users().resolve_uid(uid))
        {
            fields.source_user = Some(name);
            provenance.mark_derived("SourceUser");
        }
        if let Some((image, user)) = event
            .process_start_key
            .and_then(|key| cache.access_identity(key))
        {
            if !image.is_empty() {
                fields.source_image = Some(image);
                provenance.mark_derived("SourceImage");
            }
            if user.is_some() && !measured_user {
                fields.source_user = user;
                provenance.mark_derived("SourceUser");
            }
        }
        if let Some((image, user)) = access
            .target_start_key
            .and_then(|key| cache.access_identity(key))
        {
            if !image.is_empty() {
                fields.target_image = Some(image);
                provenance.mark_derived("TargetImage");
            }
            if user.is_some() {
                fields.target_user = user;
                provenance.mark_derived("TargetUser");
            }
        }
        if event.platform == Platform::Windows {
            self.state.record_process_access_attribution(&fields);
        }
        EventFields::ProcessAccess(fields)
    }

    fn normalize_process(
        &self,
        event: &RawEvent,
        raw: &RawProcessEvent,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        let pid = raw.process_id;

        if event.action == SensorAction::Stop {
            if let Some(key) = event.process_start_key {
                if self
                    .state
                    .processes()
                    .get_metadata_by_key(key.pid, key.start_time)
                    .is_none()
                {
                    self.state.record_attribution_loss();
                }
                self.state.processes().remove(key.pid, key.start_time);
            } else {
                self.state.record_attribution_loss();
            }
            return None;
        }

        let mut fields = raw.compatibility_fields();
        if fields.image.is_some() {
            if fields.image_source.as_deref() == Some("proc") {
                provenance.mark_derived("Image");
            }
            if fields.image_truncated == Some(true) {
                provenance.mark("Image", Fidelity::Truncated);
            }
        }
        if fields.command_line.is_some()
            && fields.windows.as_ref().is_some_and(|metadata| {
                metadata.command_line_may_be_truncated
                    && metadata.command_line_source.as_deref() != Some("live_query")
            })
        {
            provenance.mark("CommandLine", Fidelity::Truncated);
        }

        self.resolve_actor_user(
            event.platform,
            &mut fields.user,
            fields.linux_identity.effective_user_id.as_deref(),
            provenance,
        );
        #[cfg(target_os = "linux")]
        if event.platform == Platform::Linux && event.action == SensorAction::Start {
            self.resolve_container(raw, &mut fields);
        }
        if fields.process_start_time.is_none() {
            fields.process_start_time = event.process_start_key.map(|key| key.start_time);
            if fields.process_start_time.is_some()
                && event.platform == Platform::Linux
                && event.provider == "ebpf"
            {
                provenance.mark_derived("ProcessStartTime");
            }
        }
        if fields
            .windows
            .as_ref()
            .is_some_and(|metadata| metadata.conflicting_live_command_line.is_some())
        {
            provenance.mark_derived("WindowsProcessMetadata.conflicting_live_command_line");
        }
        if fields
            .windows
            .as_ref()
            .is_some_and(|metadata| metadata.command_line_source.as_deref() == Some("live_query"))
            && fields.command_line.is_some()
        {
            provenance.mark_derived("CommandLine");
        }
        // Kernel-Process never carries the working directory, so on Windows it
        // can only be the live back-fill.
        if event.platform == Platform::Windows
            && event.action == SensorAction::Start
            && fields.current_directory.is_some()
        {
            provenance.mark_derived("CurrentDirectory");
        }
        if fields.parent_process_id_derived && fields.parent_process_id.is_some() {
            provenance.mark_derived("ParentProcessId");
        }

        if event.action == SensorAction::Start
            && fields.command_line.is_none()
            && pid != 0
            && !(event.platform == Platform::Windows && event.provider == "etw")
        {
            if let Some(command_line) = query_process_command_line(pid) {
                fields.command_line = Some(command_line);
                if event.platform == Platform::Windows {
                    fields
                        .windows
                        .get_or_insert_with(Default::default)
                        .command_line_source = Some("live_query".into());
                }
                provenance.mark_derived("CommandLine");
            }
        }

        if event.platform == Platform::Windows && event.action == SensorAction::Start {
            self.state
                .record_command_line(fields.command_line.is_some());
        }

        if event.action == SensorAction::Start {
            if let Some(image) = fields.image.clone() {
                let parent_pid = parse_optional_u32(fields.parent_process_id.as_deref());

                if let Some(parent) = event.parent_process_start_key.and_then(|key| {
                    self.state
                        .processes()
                        .get_metadata_by_key(key.pid, key.start_time)
                }) {
                    if fields.parent_image.is_none() {
                        fields.parent_image = Some(convert_nt_to_dos(&parent.image_name));
                        provenance.mark_derived("ParentImage");
                        provenance.inherit(&parent.provenance, "Image", "ParentImage");
                    }
                    if let Some(exec_path) = parent.exec_path {
                        fields
                            .exec
                            .get_or_insert_with(Default::default)
                            .parent_exec_path = Some(exec_path);
                        provenance.mark_derived("ParentExecPath");
                        provenance.inherit(&parent.provenance, "ExecPath", "ParentExecPath");
                    }
                    if fields.parent_command_line.is_none() {
                        if let Some(command_line) = parent.command_line {
                            fields.parent_command_line = Some(command_line);
                            provenance.mark_derived("ParentCommandLine");
                            provenance.inherit(
                                &parent.provenance,
                                "CommandLine",
                                "ParentCommandLine",
                            );
                        }
                    }
                    if event.platform == Platform::Windows && fields.parent_user.is_none() {
                        if let Some(user) = parent.user {
                            fields.parent_user = Some(user);
                            provenance.mark_derived("ParentUser");
                            provenance.inherit(&parent.provenance, "User", "ParentUser");
                        }
                    }
                    // On Linux, loginuid is inherited across fork/exec and stays
                    // immutable across `sudo` and `su`. If a short-lived process
                    // exited before `/proc/<pid>/loginuid` could be read, inherit
                    // the parent's login session ID when it had one.
                    if event.platform == Platform::Linux && fields.logon_id.is_none() {
                        if let Some(logon_id) = parent
                            .logon_id
                            .filter(|id| !id.is_empty() && id != "4294967295")
                        {
                            fields.logon_id = Some(logon_id);
                            provenance.mark_derived("LogonId");
                            provenance.inherit(&parent.provenance, "LogonId", "LogonId");
                        }
                    }
                }

                if let Some(key) = event.process_start_key.filter(|key| key.pid == pid) {
                    let processes = self.state.processes();
                    let parent = event.parent_process_start_key.filter(|parent| {
                        parent.pid != key.pid
                            && Some(parent.pid) == parent_pid
                            && parent.start_time != 0
                    });
                    let observed_at = SystemTime::now();
                    processes.insert(
                        pid,
                        ProcessMetadata {
                            creation_time: key.start_time,
                            image_name: image,
                            command_line: fields.command_line.clone(),
                            user: fields.user.clone(),
                            logon_id: fields.logon_id.clone(),
                            parent_pid,
                            parent_start_time: parent
                                .and_then(|key| NonZeroU64::new(key.start_time)),
                            parent_image: fields.parent_image.clone(),
                            exec_path: fields.exec.as_ref().and_then(|exec| exec.exec_path.clone()),
                            parent_exec_path: fields
                                .exec
                                .as_ref()
                                .and_then(|exec| exec.parent_exec_path.clone()),
                            parent_command_line: fields.parent_command_line.clone(),
                            original_filename: fields.original_file_name.clone(),
                            product: fields.product.clone(),
                            description: fields.description.clone(),
                            company: fields.company.clone(),
                            file_version: fields.file_version.clone(),
                            current_directory: fields.current_directory.clone(),
                            integrity_level: fields.integrity_level.clone(),
                            provenance: provenance.clone(),
                        },
                        observed_at,
                    );
                    if let Some(parent) = parent {
                        fields.ancestry =
                            self.process_ancestry(key, parent, observed_at, provenance);
                    }
                } else {
                    self.state.record_attribution_loss();
                }
            } else {
                self.state.record_attribution_loss();
            }
        }

        Some(EventFields::ProcessCreation(fields))
    }

    fn process_ancestry(
        &self,
        child: ProcessStartKey,
        parent: ProcessStartKey,
        observed_at: SystemTime,
        provenance: &mut Provenance,
    ) -> Option<Box<ProcessAncestry>> {
        let mut ancestry = ProcessAncestry::default();
        self.state
            .processes()
            .visit_ancestors(child, parent, observed_at, |depth, ancestor| {
                if !ancestor.image_name.is_empty() {
                    ancestry.images.push(ancestor.image_name.clone());
                    provenance.inherit(&ancestor.provenance, "Image", "AncestorImages");
                    if depth == 1 {
                        ancestry.grandparent_image = Some(ancestor.image_name.clone());
                        provenance.mark_derived("GrandparentImage");
                        provenance.inherit(&ancestor.provenance, "Image", "GrandparentImage");
                    }
                }
                if depth == 1 {
                    if let Some(command_line) =
                        ancestor.command_line.as_ref().filter(|cmd| !cmd.is_empty())
                    {
                        ancestry.grandparent_command_line = Some(command_line.clone());
                        provenance.mark_derived("GrandparentCommandLine");
                        provenance.inherit(
                            &ancestor.provenance,
                            "CommandLine",
                            "GrandparentCommandLine",
                        );
                    }
                }
            });
        if !ancestry.images.is_empty() {
            provenance.mark_derived("AncestorImages");
        }
        (!ancestry.images.is_empty() || ancestry.grandparent_command_line.is_some())
            .then(|| Box::new(ancestry))
    }

    fn normalize_file(
        &self,
        event: &RawEvent,
        mut fields: FileEventFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);
        match fields.path_truncated.as_deref() {
            Some("target" | "source,target") if fields.target_filename.is_some() => {
                provenance.mark("TargetFilename", Fidelity::Truncated)
            }
            _ => {}
        }
        match fields.path_truncated.as_deref() {
            Some("source" | "source,target") if fields.source_filename.is_some() => {
                provenance.mark("SourceFilename", Fidelity::Truncated)
            }
            _ => {}
        }

        Some(EventFields::FileEvent(fields))
    }

    fn normalize_registry(
        &self,
        event: &RawEvent,
        mut fields: RegistryEventFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);

        Some(EventFields::RegistryEvent(fields))
    }

    fn normalize_network(
        &self,
        event: &RawEvent,
        mut fields: NetworkConnectionFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);

        if fields.destination_hostname.is_none() {
            if let Some(destination_ip) = fields.destination_ip.as_deref() {
                if let Ok(ip) = destination_ip.parse::<IpAddr>() {
                    if let Some(hostname) = self.state.dns().lookup(&ip) {
                        fields.destination_hostname = Some(hostname);
                        provenance.mark_derived("DestinationHostname");
                    }
                }
            }
        }

        Some(EventFields::NetworkConnection(fields))
    }

    fn normalize_dns(
        &self,
        event: &RawEvent,
        mut fields: DnsQueryFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);

        if let (Some(query_name), Some(query_results)) = (
            fields.query_name.as_deref(),
            fields.query_results.as_deref(),
        ) {
            for ip in extract_ips_from_query_results(query_results) {
                self.state.dns().update(ip, query_name.to_string());
            }
        }

        Some(EventFields::DnsQuery(fields))
    }

    fn normalize_image_load(
        &self,
        event: &RawEvent,
        mut fields: ImageLoadFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);
        #[cfg(target_os = "linux")]
        if let Some(module) = fields.kernel_module.as_deref_mut() {
            module.container = container_context(self.state.resolve_container(
                event.pid.unwrap_or(0),
                None,
                module.cgroup_id,
            ));
        }
        Some(EventFields::ImageLoad(fields))
    }

    fn normalize_powershell(
        &self,
        event: &RawEvent,
        mut fields: PowerShellScriptFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);
        Some(EventFields::PowerShellScript(fields))
    }

    fn normalize_powershell_module(
        &self,
        event: &RawEvent,
        mut fields: PowerShellModuleFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);
        Some(EventFields::PowerShellModule(fields))
    }

    fn normalize_wmi(
        &self,
        event: &RawEvent,
        mut fields: WmiEventFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        Some(EventFields::WmiEvent(fields))
    }

    fn normalize_service(
        &self,
        event: &RawEvent,
        mut fields: ServiceCreationFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        self.enrich_image(event, &mut fields.image, provenance);

        Some(EventFields::ServiceCreation(fields))
    }

    fn normalize_task(
        &self,
        event: &RawEvent,
        mut fields: TaskCreationFields,
        provenance: &mut Provenance,
    ) -> Option<EventFields> {
        self.resolve_actor_user(event.platform, &mut fields.user, None, provenance);
        // Task Scheduler 106 is emitted by the service, so the header PID is
        // not the registering actor. Image stays absent (`Never`), as in #668.

        Some(EventFields::TaskCreation(fields))
    }

    /// Container lookup reads cgroupfs, so it stays downstream of the ring drain.
    #[cfg(target_os = "linux")]
    fn resolve_container(&self, raw: &RawProcessEvent, fields: &mut ProcessCreationFields) {
        let crate::sensor::RawProcessPlatform::Linux(source) = raw.platform.as_ref() else {
            return;
        };
        let resolution =
            self.state
                .resolve_container(raw.process_id, raw.parent_process_id, source.cgroup_id);
        apply_container_resolution(fields, resolution);
    }

    fn enrich_handshake_actor(
        &self,
        event: &RawEvent,
        image: &mut Option<String>,
        user: &mut Option<String>,
        provenance: &mut Provenance,
    ) {
        self.resolve_actor_user(event.platform, user, None, provenance);
        if user.is_none() {
            if let Some(metadata) = self.metadata_for_event(event) {
                if let Some(cached_user) = metadata.user.as_deref() {
                    *user = Some(cached_user.to_string());
                    provenance.mark_derived("User");
                    provenance.inherit(&metadata.provenance, "User", "User");
                }
            }
        }
        self.enrich_image(event, image, provenance);
    }

    fn enrich_image(
        &self,
        event: &RawEvent,
        image: &mut Option<String>,
        provenance: &mut Provenance,
    ) {
        if image.is_some() {
            return;
        }
        let Some(metadata) = self.metadata_for_event(event) else {
            return;
        };

        *image = Some(convert_nt_to_dos(&metadata.image_name));
        provenance.mark_derived("Image");
        provenance.inherit(&metadata.provenance, "Image", "Image");
    }

    fn metadata_for_event(&self, event: &RawEvent) -> Option<ProcessMetadata> {
        let key = event.process_start_key?;
        self.state
            .processes()
            .get_metadata_by_key(key.pid, key.start_time)
    }

    fn resolve_actor_user(
        &self,
        platform: Platform,
        user: &mut Option<String>,
        effective_uid: Option<&str>,
        provenance: &mut Provenance,
    ) {
        let measured_user = user.clone();
        self.resolve_user_field(user);
        if *user != measured_user {
            provenance.mark_derived("User");
        }

        // Account lookup stays downstream of the sensor callbacks and ring drain.
        #[cfg(unix)]
        if matches!(platform, Platform::Linux | Platform::MacOS) {
            let uid = effective_uid
                .or(user.as_deref())
                .and_then(|value| value.parse::<u32>().ok());
            if let Some(name) = uid.and_then(|uid| self.state.users().resolve_uid(uid)) {
                *user = Some(name);
                provenance.mark_derived("User");
            }
        }
        #[cfg(not(unix))]
        let _ = (platform, effective_uid);
    }

    fn resolve_user_field(&self, user: &mut Option<String>) {
        let sid = match user.as_deref() {
            Some(value) if value.starts_with("S-1-") => value.to_string(),
            _ => return,
        };

        if let Some(resolved) = self.state.users().resolve(&sid) {
            *user = Some(resolved);
        }
    }

    /// Build and attach process context lazily for alert enrichment.
    pub fn enrich_process_context(
        &self,
        event: &mut NormalizedEvent,
        process_start_key: Option<ProcessStartKey>,
    ) {
        if event.process_context.is_some() {
            return;
        }
        let Some(key) = process_start_key else {
            return;
        };
        let Some((context, provenance)) = self.build_process_context(&event.fields, key) else {
            return;
        };
        mark_process_context_provenance(event, &context, &provenance);
        event.process_context = Some(context);
        debug_assert!(
            event.validate_provenance().is_ok(),
            "{:?}",
            event.validate_provenance()
        );
    }

    fn build_process_context(
        &self,
        fields: &EventFields,
        process_start_key: ProcessStartKey,
    ) -> Option<(ProcessContext, Provenance)> {
        if matches!(fields, EventFields::ProcessCreation(_)) {
            return None;
        }

        let meta = self
            .state
            .processes()
            .get_metadata_by_key(process_start_key.pid, process_start_key.start_time)?;

        Some((
            ProcessContext {
                image: Some(meta.image_name),
                command_line: meta.command_line,
                process_id: Some(process_start_key.pid.to_string()),
                process_start_time: Some(meta.creation_time),
                parent_process_id: meta.parent_pid.map(|value| value.to_string()),
                parent_image: meta.parent_image,
                exec_path: meta.exec_path,
                parent_exec_path: meta.parent_exec_path,
                parent_command_line: meta.parent_command_line,
                original_file_name: meta.original_filename,
                product: meta.product,
                description: meta.description,
                company: meta.company,
                file_version: meta.file_version,
                current_directory: meta.current_directory,
                integrity_level: meta.integrity_level,
                user: meta.user,
                logon_id: meta.logon_id,
            },
            meta.provenance,
        ))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn apply_container_resolution(fields: &mut ProcessCreationFields, resolution: ContainerResolution) {
    *fields.container = container_context(resolution);
}

fn container_context(resolution: ContainerResolution) -> LinuxContainerContext {
    let container = resolution.container;
    LinuxContainerContext {
        cgroup_path: resolution.cgroup_path,
        container_runtime: container
            .as_ref()
            .and_then(|c| c.runtime)
            .map(str::to_string),
        container_id: container.map(|c| c.id),
    }
}

fn parse_optional_u32(value: Option<&str>) -> Option<u32> {
    value.and_then(|value| value.parse::<u32>().ok())
}

fn format_timestamp(timestamp: SystemTime) -> String {
    DateTime::<Utc>::from(timestamp).to_rfc3339_opts(SecondsFormat::Nanos, true)
}

fn mark_process_context_provenance(
    event: &mut NormalizedEvent,
    context: &ProcessContext,
    provenance: &Provenance,
) {
    let derived_fields = [
        ("Image", context.image.is_some()),
        ("CommandLine", context.command_line.is_some()),
        ("ProcessId", context.process_id.is_some()),
        ("ProcessStartTime", context.process_start_time.is_some()),
        ("ParentProcessId", context.parent_process_id.is_some()),
        ("ParentImage", context.parent_image.is_some()),
        ("ExecPath", context.exec_path.is_some()),
        ("ParentExecPath", context.parent_exec_path.is_some()),
        ("ParentCommandLine", context.parent_command_line.is_some()),
        ("OriginalFileName", context.original_file_name.is_some()),
        ("Product", context.product.is_some()),
        ("Description", context.description.is_some()),
        ("Company", context.company.is_some()),
        ("FileVersion", context.file_version.is_some()),
        ("CurrentDirectory", context.current_directory.is_some()),
        ("IntegrityLevel", context.integrity_level.is_some()),
        ("User", context.user.is_some()),
        ("LogonId", context.logon_id.is_some()),
    ];

    for (field, present) in derived_fields {
        if present && event.get_field(field).is_none() {
            event.provenance.mark_derived(field);
            event.provenance.inherit(provenance, field, field);
        }
    }
}

fn extract_ips_from_query_results(value: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let mut token = String::new();

    for ch in value.chars() {
        if ch.is_ascii_hexdigit() || ch == '.' || ch == ':' {
            token.push(ch);
        } else if !token.is_empty() {
            if let Ok(ip) = token.parse::<IpAddr>() {
                ips.push(ip);
            }
            token.clear();
        }
    }

    if !token.is_empty() {
        if let Ok(ip) = token.parse::<IpAddr>() {
            ips.push(ip);
        }
    }

    ips
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use super::*;
    use crate::sensor::{Platform, ProcessStartKey, SensorNormalization};

    fn build_normalizer() -> Normalizer {
        Normalizer::new(Arc::new(HostState::default()))
    }

    #[test]
    fn populated_never_field_fails_and_increments_telemetry() {
        let event = RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform: Platform::Windows,
            provider: "etw",
            action: SensorAction::Load,
            normalization: SensorNormalization {
                event_id: 7,
                action_code: 10,
            },
            pid: Some(42),
            timestamp: SystemTime::UNIX_EPOCH,
            source_seq: None,
            process_start_key: None,
            parent_process_start_key: None,
            payload: RawPayload::ImageLoad(ImageLoadFields {
                hashes: None,
                imphash: None,
                image_loaded: Some(r"C:\Windows\System32\kernel32.dll".into()),
                process_id: Some("42".into()),
                image: None,
                original_file_name: None,
                product: None,
                description: None,
                company: None,
                file_version: None,
                signed: None,
                signature: None,
                signature_status: None,
                user: Some("Fake User".into()),
                kernel_module: None,
            }),
        };
        let host = Arc::new(HostState::default());
        let probes = crate::telemetry::PipelineProbes::default();
        probes.attach_host(&host);
        let normalizer = Normalizer::new(Arc::clone(&host));
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            normalizer.normalize(&event)
        }));

        assert!(result.is_err(), "a populated Never field must fail tests");
        assert_eq!(
            crate::telemetry::TelemetrySnapshot::capture(&probes).field_contract_violations,
            1
        );
    }

    #[test]
    fn container_resolution_maps_cgroup_identity_and_clears_unresolved_context() {
        use crate::state::container::{ContainerIdentity, ContainerResolution};
        const ID: &str = "4f0a3c1b2d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8";
        let event = process_start_event(Platform::Linux, "ebpf", 4242);
        let RawPayload::Process(raw) = &event.payload else {
            unreachable!()
        };
        let mut fields = raw.compatibility_fields();
        apply_container_resolution(
            &mut fields,
            ContainerResolution {
                cgroup_path: Some(format!("/system.slice/docker-{ID}.scope")),
                container: Some(ContainerIdentity {
                    id: ID.to_string(),
                    runtime: Some("docker"),
                }),
            },
        );
        assert_eq!(fields.container.container_id.as_deref(), Some(ID));
        assert_eq!(
            fields.container.container_runtime.as_deref(),
            Some("docker")
        );
        apply_container_resolution(&mut fields, ContainerResolution::default());
        assert_eq!(*fields.container, LinuxContainerContext::default());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shared_or_recycled_pid_namespaces_do_not_override_cgroup_identity() {
        use crate::sensor::RawProcessPlatform;
        use crate::state::container::ContainerResolver;
        use std::os::unix::fs::MetadataExt;

        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("cgroup");
        let proc_root = temp.path().join("proc");
        let normalizer = build_normalizer();
        assert!(normalizer
            .state
            .containers
            .set(std::sync::Mutex::new(ContainerResolver::new(
                Some(root.clone()),
                proc_root.clone(),
            )))
            .is_ok());
        let a = format!("/system.slice/docker-{}.scope", "a".repeat(64));
        let b = format!("/system.slice/docker-{}.scope", "b".repeat(64));
        // Both containers share a PID namespace. The host-cgroup process
        // entered it, or later acquired the same recycled namespace inode.
        for (pid, path, expected) in [
            (42, a.as_str(), Some("a".repeat(64))),
            (43, "/host", None),
            (44, b.as_str(), Some("b".repeat(64))),
            (45, "/host", None),
        ] {
            let cgroup = root.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(&cgroup).unwrap();
            std::fs::create_dir_all(proc_root.join(pid.to_string())).unwrap();
            std::fs::write(
                proc_root.join(format!("{pid}/cgroup")),
                format!("0::{path}\n"),
            )
            .unwrap();
            let mut event = process_start_event(Platform::Linux, "test", pid);
            let RawPayload::Process(raw) = &mut event.payload else {
                unreachable!()
            };
            let RawProcessPlatform::Linux(source) = raw.platform.as_mut() else {
                unreachable!()
            };
            source.cgroup_id = Some(std::fs::metadata(&cgroup).unwrap().ino());
            source.identity.pid_namespace = Some(4026532500);
            let normalized = normalizer.normalize(&event).unwrap();
            assert_eq!(normalized.get_field("CgroupPath"), Some(path));
            assert_eq!(normalized.get_field("ContainerId"), expected.as_deref());
        }
    }

    #[test]
    fn legacy_markers_preserve_sigma_values_and_generalize_fidelity() {
        let normalizer = build_normalizer();
        let mut event = process_start_event(Platform::Linux, "test", 4242);
        if let RawPayload::Process(fields) = &mut event.payload {
            let crate::sensor::RawProcessPlatform::Linux(source) = fields.platform.as_mut() else {
                unreachable!()
            };
            source.image_source = Some("proc".into());
            source.image_truncated = Some(true);
        }
        let normalized = normalizer.normalize(&event).unwrap();
        assert!(normalized.provenance.has("Image", Fidelity::Derived));
        assert!(normalized.provenance.has("Image", Fidelity::Truncated));
        assert_eq!(normalized.get_field("ImageSource"), Some("proc"));
        assert_eq!(normalized.get_field("ImageTruncated"), Some("true"));

        for marker in [None, Some("target"), Some("source"), Some("source,target")] {
            let mut event = file_event(Platform::Linux, "test", 4242);
            if let RawPayload::File(fields) = &mut event.payload {
                fields.source_filename = Some("/tmp/source".into());
                fields.path_truncated = marker.map(str::to_string);
            }
            let normalized = normalizer.normalize(&event).unwrap();
            assert_eq!(normalized.get_field("PathTruncated"), marker);
            assert_eq!(
                normalized
                    .provenance
                    .has("TargetFilename", Fidelity::Truncated),
                marker.is_some_and(|m| m.contains("target"))
            );
            assert_eq!(
                normalized
                    .provenance
                    .has("SourceFilename", Fidelity::Truncated),
                marker.is_some_and(|m| m.contains("source"))
            );
        }
    }

    #[test]
    fn cache_enrichment_preserves_truncation_in_image_and_parent_fields() {
        let normalizer = build_normalizer();
        let mut parent = process_start_with_identity(4242, 100, "/usr/bin/truncated");
        if let RawPayload::Process(fields) = &mut parent.payload {
            let crate::sensor::RawProcessPlatform::Linux(source) = fields.platform.as_mut() else {
                unreachable!()
            };
            source.image_truncated = Some(true);
        }
        parent.provenance.mark("CommandLine", Fidelity::Truncated);
        normalizer.normalize(&parent).unwrap();
        let mut file = file_event(Platform::Linux, "ebpf", 4242);
        file.process_start_key = parent.process_start_key;
        let normalized = normalizer.normalize(&file).unwrap();
        assert!(normalized.provenance.has("Image", Fidelity::Derived));
        assert!(normalized.provenance.has("Image", Fidelity::Truncated));

        let mut child = process_start_with_identity(4243, 200, "/usr/bin/child");
        child.parent_process_start_key = parent.process_start_key;
        let normalized = normalizer.normalize(&child).unwrap();
        for field in ["ParentImage", "ParentCommandLine"] {
            assert!(normalized.provenance.has(field, Fidelity::Derived));
            assert!(normalized.provenance.has(field, Fidelity::Truncated));
        }
    }

    #[test]
    fn dns_cache_hostname_is_derived_but_native_hostname_is_measured() {
        let normalizer = build_normalizer();
        let mut event = network_event(Platform::Linux, "test", 4242);
        let RawPayload::Network(fields) = &mut event.payload else {
            unreachable!()
        };
        normalizer.state.dns.update(
            fields.destination_ip.as_ref().unwrap().parse().unwrap(),
            "cached.test".into(),
        );
        let normalized = normalizer.normalize(&event).unwrap();
        assert_eq!(
            normalized.get_field("DestinationHostname"),
            Some("cached.test")
        );
        assert!(normalized
            .provenance
            .has("DestinationHostname", Fidelity::Derived));
        let RawPayload::Network(fields) = &mut event.payload else {
            unreachable!()
        };
        fields.destination_hostname = Some("native.test".into());
        let normalized = normalizer.normalize(&event).unwrap();
        assert!(!normalized
            .provenance
            .has("DestinationHostname", Fidelity::Derived));
    }

    #[test]
    fn unknown_and_missing_fields_do_not_become_false_or_measured_values() {
        let normalizer = build_normalizer();
        let mut event = network_event(Platform::MacOS, "test", 4242);
        if let RawPayload::Network(fields) = &mut event.payload {
            fields.initiated = None;
            fields.image = None;
        }
        event.provenance.mark("EventID", Fidelity::BestEffort);
        let normalized = normalizer.normalize(&event).unwrap();
        assert_eq!(normalized.get_field("Initiated"), None);
        assert_eq!(normalized.get_field("Image"), None);
        assert!(!normalized.provenance.has("Image", Fidelity::Derived));
        assert!(normalized.provenance.has("EventID", Fidelity::BestEffort));
    }

    #[cfg(unix)]
    #[test]
    fn unix_actor_users_resolve_consistently_and_match_rules() {
        for platform in [Platform::Linux, Platform::MacOS] {
            // Synthetic inputs exercise optional identities independently of
            // each live collector's required-field contract.
            let provider = "test";
            let mut dns = file_event(platform, provider, 4242);
            dns.payload = RawPayload::Dns(DnsQueryFields {
                query_truncated: None,
                user: None,
                query_name: Some("example.test".into()),
                query_results: None,
                record_type: Some("A".into()),
                query_status: None,
                process_id: None,
                image: None,
            });
            dns.normalization.event_id = 22;
            for (mut event, category) in [
                (
                    process_start_event(platform, provider, 4242),
                    "process_creation",
                ),
                (file_event(platform, provider, 4242), "file_event"),
                (
                    network_event(platform, provider, 4242),
                    "network_connection",
                ),
                (dns, "dns_query"),
            ] {
                let rules = tempfile::tempdir().unwrap();
                std::fs::write(rules.path().join("root.yml"), format!(
                    "title: Root actor\nlogsource:\n  category: {category}\ndetection:\n  selection:\n    User: 'root'\n  condition: selection\n"
                )).unwrap();
                let mut engine = crate::engine::Engine::new_for_platform(platform);
                engine.load_rules(rules.path()).unwrap();
                for user in [Some("0"), Some("4294967295"), Some("alice"), None] {
                    match &mut event.payload {
                        RawPayload::Process(fields) => {
                            fields.user = user.map(|value| {
                                value
                                    .parse()
                                    .map(crate::sensor::RawUserId::Unix)
                                    .unwrap_or_else(|_| {
                                        crate::sensor::RawUserId::Name(value.into())
                                    })
                            });
                            if let crate::sensor::RawProcessPlatform::Linux(source) =
                                fields.platform.as_mut()
                            {
                                source.identity.effective_user_id =
                                    user.and_then(|value| value.parse().ok());
                            }
                        }
                        RawPayload::File(fields) => fields.user = user.map(str::to_string),
                        RawPayload::Network(fields) => fields.user = user.map(str::to_string),
                        RawPayload::Dns(fields) => fields.user = user.map(str::to_string),
                        _ => unreachable!(),
                    }
                    let normalized = build_normalizer().normalize(&event).unwrap();
                    let resolved = user == Some("0");
                    assert_eq!(
                        normalized.get_field("User"),
                        if resolved { Some("root") } else { user }
                    );
                    assert_eq!(
                        normalized
                            .provenance
                            .entries()
                            .iter()
                            .any(|entry| entry.field == "User"
                                && entry.fidelity == Fidelity::Derived),
                        resolved
                    );
                    let alerts = engine.evaluate_event(&normalized);
                    assert_eq!(!alerts.is_empty(), resolved, "{platform:?} {category}");
                    if resolved {
                        let ecs = crate::models::ecs::EcsAlert::from(&alerts[0]);
                        assert_eq!(ecs.user_name.as_deref(), Some("root"));
                    }
                    let recorded = serde_json::to_vec(&normalized).unwrap();
                    let replayed: NormalizedEvent = serde_json::from_slice(&recorded).unwrap();
                    assert_eq!(replayed.get_field("User"), normalized.get_field("User"));
                    assert_eq!(replayed.provenance, normalized.provenance);
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn windows_numeric_user_is_not_resolved_as_unix_uid() {
        let mut user = Some("0".to_string());
        let mut provenance = Provenance::default();
        build_normalizer().resolve_actor_user(Platform::Windows, &mut user, None, &mut provenance);
        assert_eq!(user.as_deref(), Some("0"));
        assert!(provenance.is_empty());
    }

    #[test]
    fn windows_current_directory_is_marked_derived() {
        let normalizer = build_normalizer();
        let mut event = process_start_event(Platform::Windows, "etw", 4242);
        if let RawPayload::Process(fields) = &mut event.payload {
            fields.current_directory = Some(r"C:\Users\analyst\".into());
        }
        let normalized = normalizer.normalize(&event).unwrap();
        assert_eq!(
            normalized.get_field("CurrentDirectory"),
            Some(r"C:\Users\analyst\")
        );
        assert!(normalized
            .provenance
            .entries()
            .iter()
            .any(|entry| entry.field == "CurrentDirectory" && entry.fidelity == Fidelity::Derived));
    }

    #[test]
    fn windows_live_command_line_provenance_survives_recording() {
        let normalizer = build_normalizer();
        let mut event = process_start_event(Platform::Windows, "etw", 4242);
        if let RawPayload::Process(fields) = &mut event.payload {
            fields.command_line = Some("cmd.exe /c test".into());
            fields
                .windows_mut()
                .expect("Windows test event")
                .command_line_source = Some("live_query".into());
        }
        let normalized = normalizer.normalize(&event).unwrap();
        assert!(normalized
            .provenance
            .entries()
            .iter()
            .any(|entry| entry.field == "CommandLine" && entry.fidelity == Fidelity::Derived));
        let json = serde_json::to_vec(&normalized).unwrap();
        let replayed: NormalizedEvent = serde_json::from_slice(&json).unwrap();
        assert_eq!(replayed.provenance, normalized.provenance);
        if let RawPayload::Process(fields) = &mut event.payload {
            fields
                .windows_mut()
                .expect("Windows test event")
                .command_line_source = Some("classic".into());
        }
        let measured = normalizer.normalize(&event).unwrap();
        assert!(!measured
            .provenance
            .entries()
            .iter()
            .any(|entry| entry.field == "CommandLine"));
    }

    #[test]
    fn task_creation_does_not_borrow_emitter_image() {
        let normalizer = build_normalizer();
        let start = process_start_event(Platform::Windows, "etw", 4242);
        normalizer.normalize(&start).unwrap();
        let mut task = process_start_event(Platform::Windows, "etw", 4242);
        task.action = SensorAction::Register;
        task.payload = RawPayload::Task(TaskCreationFields {
            task_name: Some(r"\RustinelFixtureTask".into()),
            task_content: None,
            user_name: Some(r"lab\theo".into()),
            user: None,
            process_id: None,
            image: None,
        });
        let normalized = normalizer.normalize(&task).unwrap();
        let EventFields::TaskCreation(fields) = &normalized.fields else {
            panic!("not a task event");
        };
        assert_eq!(fields.image, None);
    }

    #[test]
    fn canonical_events_keep_nanoseconds_and_distinct_ordering() {
        let normalizer = build_normalizer();
        #[cfg(not(windows))]
        const EVENT_NANOS: u32 = 123_456_789;
        #[cfg(not(windows))]
        const EXPECTED_TIMESTAMP: &str = "1970-01-01T00:00:10.123456789Z";
        // Windows SystemTime uses FILETIME's native 100 ns resolution.
        #[cfg(windows)]
        const EVENT_NANOS: u32 = 123_456_700;
        #[cfg(windows)]
        const EXPECTED_TIMESTAMP: &str = "1970-01-01T00:00:10.123456700Z";

        for expected_ingest_seq in 1..=1_000 {
            let mut event = process_start_event(Platform::Linux, "ebpf", expected_ingest_seq);
            event.timestamp = SystemTime::UNIX_EPOCH + Duration::new(10, EVENT_NANOS);
            event.source_seq = Some(10_000 + u64::from(expected_ingest_seq));

            let normalized = normalizer.normalize(&event).expect("event normalizes");
            assert_eq!(normalized.timestamp, EXPECTED_TIMESTAMP);
            assert_eq!(
                normalized.source_seq,
                Some(10_000 + u64::from(expected_ingest_seq))
            );
            assert_eq!(normalized.ingest_seq, u64::from(expected_ingest_seq));
        }
    }

    #[test]
    fn windows_etw_ingest_order_does_not_flatten_session_time_skew() {
        let normalizer = build_normalizer();
        let mut process_session = process_start_event(Platform::Windows, "etw", 41);
        process_session.timestamp = SystemTime::UNIX_EPOCH + Duration::from_millis(10_005);
        let mut main_session = process_start_event(Platform::Windows, "etw", 42);
        main_session.timestamp = SystemTime::UNIX_EPOCH + Duration::from_millis(10_000);

        let first = normalizer
            .normalize(&process_session)
            .expect("process-session event normalizes");
        let second = normalizer
            .normalize(&main_session)
            .expect("main-session event normalizes");

        assert!(first.timestamp > second.timestamp);
        assert_eq!((first.ingest_seq, second.ingest_seq), (1, 2));
        assert!(first.source_seq.is_none());
        assert!(second.source_seq.is_none());
    }

    fn process_payload(platform: Platform, pid: u32, fields: ProcessCreationFields) -> RawPayload {
        RawPayload::Process(RawProcessEvent::from_compatibility(
            fields,
            platform,
            Some(pid),
        ))
    }

    fn process_start_event(platform: Platform, provider: &'static str, pid: u32) -> RawEvent {
        RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform,
            provider,
            action: SensorAction::Start,
            normalization: SensorNormalization {
                event_id: 1,
                action_code: 1,
            },
            pid: Some(pid),
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(10),
            source_seq: None,
            process_start_key: Some(ProcessStartKey {
                pid,
                start_time: 123_456,
            }),
            parent_process_start_key: None,
            payload: process_payload(
                platform,
                pid,
                ProcessCreationFields {
                    hashes: None,
                    imphash: None,
                    container: Default::default(),
                    linux_identity: Box::new(LinuxProcessIdentity {
                        real_group_id: Some("1000".to_string()),
                        ..Default::default()
                    }),
                    cgroup_id: None,
                    exec: Some(Box::new(ExecMetadata {
                        real_user_id: Some("1000".to_string()),
                        ..Default::default()
                    })),
                    parent_process_id_derived: false,
                    windows: Default::default(),
                    image: Some("/usr/bin/curl".to_string()),
                    image_source: (platform == Platform::Linux).then(|| "execve".to_string()),
                    image_truncated: None,
                    original_file_name: None,
                    product: None,
                    description: None,
                    company: None,
                    file_version: None,
                    target_image: None,
                    command_line: Some("/usr/bin/curl https://example.test".to_string()),
                    process_id: Some(pid.to_string()),
                    process_start_time: None,
                    parent_process_id: Some("7".to_string()),
                    parent_image: None,
                    parent_command_line: None,
                    ancestry: None,
                    parent_user: None,
                    current_directory: (platform != Platform::Windows).then(|| "/tmp".to_string()),
                    integrity_level: None,
                    logon_id: None,
                    user: Some("alice".to_string()),
                },
            ),
        }
    }

    fn process_stop_event(
        platform: Platform,
        provider: &'static str,
        pid: u32,
        with_start_key: bool,
    ) -> RawEvent {
        RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform,
            provider,
            action: SensorAction::Stop,
            normalization: SensorNormalization {
                event_id: 5,
                action_code: 2,
            },
            pid: Some(pid),
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(20),
            source_seq: None,
            process_start_key: with_start_key.then_some(ProcessStartKey {
                pid,
                start_time: 123_456,
            }),
            parent_process_start_key: None,
            payload: process_payload(
                platform,
                pid,
                ProcessCreationFields {
                    hashes: None,
                    imphash: None,
                    container: Default::default(),
                    linux_identity: Default::default(),
                    cgroup_id: None,
                    exec: Default::default(),
                    parent_process_id_derived: false,
                    windows: Default::default(),
                    image: None,
                    image_source: None,
                    image_truncated: None,
                    original_file_name: None,
                    product: None,
                    description: None,
                    company: None,
                    file_version: None,
                    target_image: None,
                    command_line: None,
                    process_id: Some(pid.to_string()),
                    process_start_time: None,
                    parent_process_id: None,
                    parent_image: None,
                    parent_command_line: None,
                    ancestry: None,
                    parent_user: None,
                    current_directory: None,
                    integrity_level: None,
                    logon_id: None,
                    user: Some("alice".to_string()),
                },
            ),
        }
    }

    fn network_event(platform: Platform, provider: &'static str, pid: u32) -> RawEvent {
        RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform,
            provider,
            action: SensorAction::Connect,
            normalization: SensorNormalization {
                event_id: 3,
                action_code: 12,
            },
            pid: Some(pid),
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(30),
            source_seq: None,
            process_start_key: Some(ProcessStartKey {
                pid,
                start_time: 123_456,
            }),
            parent_process_start_key: None,
            payload: RawPayload::Network(NetworkConnectionFields {
                destination_ip: Some("198.51.100.10".to_string()),
                source_ip: (platform == Platform::Windows).then(|| "10.0.0.5".to_string()),
                destination_port: Some("443".to_string()),
                source_port: (platform == Platform::Windows).then(|| "51324".to_string()),
                process_id: Some(pid.to_string()),
                image: None,
                user: Some("alice".to_string()),
                destination_hostname: None,
                protocol: Some("tcp".to_string()),
                initiated: (platform != Platform::MacOS).then_some(true),
                http: None,
            }),
        }
    }

    fn file_event(platform: Platform, provider: &'static str, pid: u32) -> RawEvent {
        RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform,
            provider,
            action: SensorAction::Create,
            normalization: SensorNormalization {
                event_id: 11,
                action_code: 64,
            },
            pid: Some(pid),
            timestamp: SystemTime::UNIX_EPOCH + Duration::from_secs(40),
            source_seq: None,
            process_start_key: Some(ProcessStartKey {
                pid,
                start_time: 123_456,
            }),
            parent_process_start_key: None,
            payload: RawPayload::File(FileEventFields {
                link_type: None,
                link_target: None,
                source_filename: None,
                target_filename: Some("/tmp/sample.txt".to_string()),
                process_id: Some(pid.to_string()),
                image: None,
                creation_utc_time: None,
                previous_creation_utc_time: None,
                user: Some("alice".to_string()),
                file_identity: None,
                path_truncated: None,
            }),
        }
    }

    fn assert_shared_fields_equal(left: &NormalizedEvent, right: &NormalizedEvent, keys: &[&str]) {
        assert_eq!(left.category, right.category);
        for key in keys {
            assert_eq!(
                left.get_field(key),
                right.get_field(key),
                "normalized field mismatch for key {key}",
            );
        }
    }

    #[test]
    fn process_stop_events_only_maintain_cache() {
        let normalizer = build_normalizer();

        normalizer.state.processes.add(
            42,
            99,
            "C:\\test.exe".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );

        let event = RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform: Platform::Windows,
            provider: "etw",
            action: SensorAction::Stop,
            normalization: SensorNormalization {
                event_id: 5,
                action_code: 2,
            },
            pid: Some(42),
            timestamp: SystemTime::UNIX_EPOCH,
            source_seq: None,
            process_start_key: Some(ProcessStartKey {
                pid: 42,
                start_time: 99,
            }),
            parent_process_start_key: None,
            payload: process_payload(
                Platform::Windows,
                42,
                ProcessCreationFields {
                    hashes: None,
                    imphash: None,
                    container: Default::default(),
                    linux_identity: Default::default(),
                    cgroup_id: None,
                    exec: Default::default(),
                    parent_process_id_derived: false,
                    windows: Default::default(),
                    image: None,
                    image_source: None,
                    image_truncated: None,
                    original_file_name: None,
                    product: None,
                    description: None,
                    company: None,
                    file_version: None,
                    target_image: None,
                    command_line: None,
                    process_id: Some("42".to_string()),
                    process_start_time: None,
                    parent_process_id: None,
                    parent_image: None,
                    parent_command_line: None,
                    ancestry: None,
                    parent_user: None,
                    current_directory: None,
                    integrity_level: None,
                    logon_id: None,
                    user: None,
                },
            ),
        };

        assert!(normalizer.normalize(&event).is_none());
        assert_eq!(normalizer.state.processes.count(), 0);
    }

    #[test]
    fn process_stop_without_identity_does_not_evict_by_pid() {
        let normalizer = build_normalizer();

        let start = process_start_event(Platform::Linux, "ebpf", 42);
        let stop = process_stop_event(Platform::Linux, "ebpf", 42, false);

        let start_normalized = normalizer
            .normalize(&start)
            .expect("linux process start should normalize");
        assert_eq!(start_normalized.get_field("Image"), Some("/usr/bin/curl"));

        assert!(normalizer.normalize(&stop).is_none());
        assert_eq!(normalizer.state.processes.count(), 1);
    }

    #[test]
    fn repeated_network_connections_stay_visible_to_detection() {
        let normalizer = build_normalizer();
        normalizer.state.processes.add(
            7,
            1,
            "C:\\curl.exe".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );

        let build_event = || RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform: Platform::Windows,
            provider: "etw",
            action: SensorAction::Connect,
            normalization: SensorNormalization {
                event_id: 3,
                action_code: 12,
            },
            pid: Some(7),
            timestamp: SystemTime::UNIX_EPOCH,
            source_seq: None,
            process_start_key: None,
            parent_process_start_key: None,
            payload: RawPayload::Network(NetworkConnectionFields {
                destination_ip: Some("198.51.100.10".to_string()),
                source_ip: Some("10.0.0.5".to_string()),
                destination_port: Some("443".to_string()),
                source_port: Some("51324".to_string()),
                process_id: Some("7".to_string()),
                image: Some("C:\\curl.exe".to_string()),
                user: None,
                destination_hostname: None,
                protocol: Some("tcp".to_string()),
                initiated: Some(true),
                http: None,
            }),
        };

        assert!(normalizer.normalize(&build_event()).is_some());
        assert!(normalizer.normalize(&build_event()).is_some());

        let mut restarted = build_event();
        restarted.pid = Some(8);
        if let RawPayload::Network(fields) = &mut restarted.payload {
            fields.process_id = Some("8".to_string());
            fields.user = Some("bob".to_string());
            fields.destination_hostname = Some("new.example.test".to_string());
        }

        let normalized = normalizer
            .normalize(&restarted)
            .expect("connection from a restarted process should remain visible");
        assert_eq!(normalized.get_field("ProcessId"), Some("8"));
        assert_eq!(normalized.get_field("User"), Some("bob"));
        assert_eq!(
            normalized.get_field("DestinationHostname"),
            Some("new.example.test")
        );
    }

    #[test]
    fn normalizer_preserves_sensor_supplied_compat_metadata() {
        let normalizer = build_normalizer();
        let event = RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform: Platform::Linux,
            provider: "ebpf",
            action: SensorAction::Create,
            normalization: SensorNormalization {
                event_id: 11,
                action_code: 64,
            },
            pid: Some(9),
            timestamp: SystemTime::UNIX_EPOCH,
            source_seq: None,
            process_start_key: None,
            parent_process_start_key: None,
            payload: RawPayload::File(FileEventFields {
                link_type: None,
                link_target: None,
                source_filename: None,
                target_filename: Some("/tmp/test".to_string()),
                process_id: Some("9".to_string()),
                image: Some("/usr/bin/touch".to_string()),
                creation_utc_time: None,
                previous_creation_utc_time: None,
                user: Some("alice".to_string()),
                file_identity: None,
                path_truncated: None,
            }),
        };

        let normalized = normalizer
            .normalize(&event)
            .expect("file event should normalize");
        assert_eq!(normalized.event_id, 11);
        assert_eq!(normalized.event_id_string, "11");
        assert_eq!(normalized.opcode, 64);
    }

    #[test]
    fn sensor_measured_file_image_is_not_overwritten() {
        let normalizer = build_normalizer();
        normalizer.state.processes.add(
            9,
            1,
            "/usr/bin/touch".to_string(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );

        let event = RawEvent {
            process_name: None,
            provenance: Default::default(),
            platform: Platform::Linux,
            provider: "ebpf",
            action: SensorAction::Create,
            normalization: SensorNormalization {
                event_id: 11,
                action_code: 64,
            },
            pid: Some(9),
            timestamp: SystemTime::UNIX_EPOCH,
            source_seq: None,
            process_start_key: None,
            parent_process_start_key: None,
            payload: RawPayload::File(FileEventFields {
                link_type: None,
                link_target: None,
                source_filename: None,
                target_filename: Some("/tmp/test".to_string()),
                process_id: Some("9".to_string()),
                image: Some("touch".to_string()),
                creation_utc_time: None,
                previous_creation_utc_time: None,
                user: Some("alice".to_string()),
                file_identity: None,
                path_truncated: None,
            }),
        };

        let normalized = normalizer
            .normalize(&event)
            .expect("file event should normalize");

        match normalized.fields {
            EventFields::FileEvent(fields) => {
                assert_eq!(fields.image.as_deref(), Some("touch"));
            }
            other => panic!("unexpected fields: {:?}", other),
        }
        assert!(normalized.provenance.is_empty());
    }

    #[test]
    fn linux_process_start_primes_cache_for_follow_on_network_enrichment() {
        let normalizer = build_normalizer();

        let start = process_start_event(Platform::Linux, "ebpf", 4242);
        let network = network_event(Platform::Linux, "ebpf", 4242);

        normalizer
            .normalize(&start)
            .expect("linux process start should normalize");

        let normalized = normalizer
            .normalize(&network)
            .expect("linux network event should normalize");

        match normalized.fields {
            EventFields::NetworkConnection(fields) => {
                assert_eq!(fields.image.as_deref(), Some("/usr/bin/curl"));
                assert_eq!(fields.process_id.as_deref(), Some("4242"));
                assert_eq!(fields.destination_ip.as_deref(), Some("198.51.100.10"));
            }
            other => panic!("unexpected fields: {:?}", other),
        }
        assert_eq!(
            normalized.provenance.entries(),
            &[FieldProvenance {
                field: "Image".into(),
                fidelity: Fidelity::Derived,
            }]
        );
    }

    fn process_start_with_identity(pid: u32, start_time: u64, image: &str) -> RawEvent {
        let mut event = process_start_event(Platform::Linux, "ebpf", pid);
        event.process_start_key = Some(ProcessStartKey { pid, start_time });
        if let RawPayload::Process(fields) = &mut event.payload {
            fields.image = Some(image.to_string());
        }
        event
    }

    #[test]
    fn inventory_attributes_first_file_network_and_dns_event_on_every_platform() {
        for platform in [Platform::Linux, Platform::MacOS, Platform::Windows] {
            let state = Arc::new(HostState::default());
            let image = if platform == Platform::Windows {
                r"C:\Program Files\service.exe"
            } else {
                "/usr/local/bin/service"
            };
            // Inventory seeds metadata without synthesizing a process-start event.
            state.processes.add(
                4242,
                100,
                image.into(),
                Some("service --daemon".into()),
                Some("service-user".into()),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
            );
            let normalizer = Normalizer::new(state);
            let mut dns = file_event(platform, "test", 4242);
            dns.payload = RawPayload::Dns(DnsQueryFields {
                query_truncated: None,
                query_name: Some("example.test".into()),
                query_results: None,
                record_type: Some("A".into()),
                query_status: None,
                process_id: Some("4242".into()),
                image: None,
                user: None,
            });
            for mut event in [
                file_event(platform, "test", 4242),
                network_event(platform, "test", 4242),
                dns,
            ] {
                event.process_start_key = Some(ProcessStartKey {
                    pid: 4242,
                    start_time: 100,
                });
                let mut normalized = normalizer.normalize(&event).unwrap();
                assert_eq!(normalized.get_field("Image"), Some(image));
                normalizer.enrich_process_context(&mut normalized, event.process_start_key);
                assert_eq!(
                    normalized.process_context.unwrap().command_line.as_deref(),
                    Some("service --daemon")
                );
                event.process_start_key.as_mut().unwrap().start_time = 101;
                assert!(normalizer
                    .normalize(&event)
                    .unwrap()
                    .get_field("Image")
                    .is_none());
            }
        }
    }

    #[test]
    fn image_load_and_powershell_take_image_from_exact_identity() {
        let state = Arc::new(HostState::default());
        state.processes.add(
            4242,
            100,
            r"C:\Windows\System32\powershell.exe".into(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let normalizer = Normalizer::new(state);
        let payloads = [
            RawPayload::ImageLoad(ImageLoadFields {
                hashes: None,
                imphash: None,
                image_loaded: Some(r"C:\Windows\System32\amsi.dll".into()),
                process_id: Some("4242".into()),
                image: None,
                original_file_name: None,
                product: None,
                description: None,
                company: None,
                file_version: None,
                signed: None,
                signature: None,
                signature_status: None,
                user: None,
                kernel_module: None,
            }),
            RawPayload::Scripting(PowerShellScriptFields {
                script_block_text: Some("Get-Process".into()),
                script_block_id: None,
                message_number: None,
                message_total: None,
                path: None,
                process_id: Some("4242".into()),
                image: None,
                user: None,
            }),
            RawPayload::PowerShellModule(PowerShellModuleFields {
                context_info: Some("Host Application = powershell.exe".into()),
                payload: None,
                process_id: Some("4242".into()),
                image: None,
                user: None,
            }),
        ];
        for payload in payloads {
            let mut event = file_event(Platform::Windows, "etw", 4242);
            event.payload = payload;
            event.process_start_key = Some(ProcessStartKey {
                pid: 4242,
                start_time: 100,
            });
            let normalized = normalizer.normalize(&event).unwrap();
            assert_eq!(normalized.get_field("ProcessId"), Some("4242"));
            assert_eq!(
                normalized.get_field("Image"),
                Some(r"C:\Windows\System32\powershell.exe")
            );

            // A reused PID resolves to a different generation, so no image is
            // borrowed from the earlier process.
            event.process_start_key.as_mut().unwrap().start_time = 101;
            assert!(normalizer
                .normalize(&event)
                .unwrap()
                .get_field("Image")
                .is_none());
        }
    }

    #[test]
    fn unknown_process_state_updates_count_attribution_loss() {
        let normalizer = build_normalizer();
        let unknown_stop = process_stop_event(Platform::Linux, "test", 4242, true);
        assert!(normalizer.normalize(&unknown_stop).is_none());
        let mut missing_key = process_start_with_identity(4242, 100, "/bin/service");
        missing_key.provider = "test";
        missing_key.process_start_key = None;
        assert!(normalizer.normalize(&missing_key).is_some());
        assert_eq!(normalizer.state.snapshot().attribution_loss, 2);
    }

    /// A host with only the caches the normalizer reads, and no `HostState`.
    struct StubHost {
        processes: ProcessCache,
        users: SidCache,
        dns: DnsCache,
        ingest_seq: std::sync::atomic::AtomicU64,
        attribution_loss: std::sync::atomic::AtomicU64,
    }

    impl StubHost {
        fn new() -> Self {
            Self {
                processes: ProcessCache::with_max_entries(16),
                users: SidCache::with_max_entries(16),
                dns: DnsCache::with_limits(16, 60),
                ingest_seq: Default::default(),
                attribution_loss: Default::default(),
            }
        }
    }

    impl NormalizerHost for StubHost {
        fn processes(&self) -> &ProcessCache {
            &self.processes
        }

        fn users(&self) -> &SidCache {
            &self.users
        }

        fn dns(&self) -> &DnsCache {
            &self.dns
        }

        fn next_ingest_seq(&self) -> u64 {
            self.ingest_seq.fetch_add(1, Ordering::Relaxed) + 1
        }

        fn record_attribution_loss(&self) {
            self.attribution_loss.fetch_add(1, Ordering::Relaxed);
        }

        #[cfg(target_os = "linux")]
        fn resolve_container(
            &self,
            _pid: u32,
            _parent_pid: Option<u32>,
            _cgroup_id: Option<u64>,
        ) -> ContainerResolution {
            ContainerResolution::default()
        }
    }

    #[test]
    fn normalizer_runs_over_a_host_that_is_not_host_state() {
        let host = StubHost::new();
        let normalizer = Normalizer::new(&host);
        let start = process_start_with_identity(4242, 100, "/usr/bin/service");

        let first = normalizer.normalize(&start).expect("process normalizes");
        let second = normalizer.normalize(&start).expect("process normalizes");

        assert_eq!(first.ingest_seq, 1);
        assert_eq!(second.ingest_seq, 2);
        assert_eq!(host.processes.count(), 1);

        let mut unknown_stop = process_stop_event(Platform::Linux, "ebpf", 9999, true);
        unknown_stop.process_start_key = Some(ProcessStartKey {
            pid: 9999,
            start_time: 1,
        });
        assert!(normalizer.normalize(&unknown_stop).is_none());
        assert_eq!(host.attribution_loss.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn delayed_file_event_uses_original_identity_after_pid_reuse() {
        let normalizer = build_normalizer();
        let pid = 4242;
        let old_start = process_start_with_identity(pid, 100, "/usr/bin/old");
        let mut old_stop = process_stop_event(Platform::Linux, "ebpf", pid, true);
        old_stop.process_start_key = Some(ProcessStartKey {
            pid,
            start_time: 100,
        });
        let new_start = process_start_with_identity(pid, 200, "/usr/bin/new");
        let mut delayed = file_event(Platform::Linux, "ebpf", pid);
        delayed.process_start_key = Some(ProcessStartKey {
            pid,
            start_time: 100,
        });

        normalizer
            .normalize(&old_start)
            .expect("old process starts");
        assert!(normalizer.normalize(&old_stop).is_none());
        normalizer
            .normalize(&new_start)
            .expect("new process starts");

        let normalized = normalizer.normalize(&delayed).expect("file normalizes");
        assert_eq!(normalized.get_field("Image"), Some("/usr/bin/old"));
        assert_eq!(
            normalized.provenance.entries()[0].fidelity,
            Fidelity::Derived
        );
    }

    #[test]
    fn delayed_event_keeps_pre_exec_identity() {
        let normalizer = build_normalizer();
        let pid = 4242;
        let before_exec = process_start_with_identity(pid, 100, "/usr/bin/old");
        let after_exec = process_start_with_identity(pid, 200, "/usr/bin/new");
        let mut delayed = network_event(Platform::Linux, "ebpf", pid);
        delayed.process_start_key = Some(ProcessStartKey {
            pid,
            start_time: 100,
        });

        normalizer
            .normalize(&before_exec)
            .expect("first execution starts");
        normalizer
            .normalize(&after_exec)
            .expect("second execution starts");

        let normalized = normalizer
            .normalize(&delayed)
            .expect("network event normalizes");
        assert_eq!(normalized.get_field("Image"), Some("/usr/bin/old"));
    }

    #[test]
    fn process_parent_fields_use_exact_parent_identity() {
        let normalizer = build_normalizer();
        let parent_pid = 4000;
        let child_pid = 4001;
        let parent = process_start_with_identity(parent_pid, 100, "/usr/bin/parent");
        let mut child = process_start_with_identity(child_pid, 200, "/usr/bin/child");
        child.parent_process_start_key = Some(ProcessStartKey {
            pid: parent_pid,
            start_time: 100,
        });
        if let RawPayload::Process(fields) = &mut child.payload {
            fields.parent_process_id = Some(parent_pid);
        }

        normalizer.normalize(&parent).expect("parent starts");
        let normalized = normalizer.normalize(&child).expect("child starts");

        assert_eq!(normalized.get_field("ParentImage"), Some("/usr/bin/parent"));
        assert_eq!(
            normalized.get_field("ParentCommandLine"),
            Some("/usr/bin/curl https://example.test")
        );
        assert_eq!(
            normalized.provenance.entries(),
            &[
                FieldProvenance {
                    field: "ProcessStartTime".into(),
                    fidelity: Fidelity::Derived,
                },
                FieldProvenance {
                    field: "ParentImage".into(),
                    fidelity: Fidelity::Derived,
                },
                FieldProvenance {
                    field: "ParentCommandLine".into(),
                    fidelity: Fidelity::Derived,
                },
                FieldProvenance {
                    field: "AncestorImages".into(),
                    fidelity: Fidelity::Derived,
                },
            ]
        );
    }

    fn ancestry_start(
        platform: Platform,
        provider: &'static str,
        pid: u32,
        image: &str,
        parent: Option<ProcessStartKey>,
    ) -> RawEvent {
        let mut event = process_start_event(platform, provider, pid);
        event.process_start_key = Some(ProcessStartKey {
            pid,
            start_time: u64::from(pid) * 100,
        });
        event.parent_process_start_key = parent;
        let RawPayload::Process(raw) = &mut event.payload else {
            unreachable!();
        };
        raw.parent_process_id = parent.map(|key| key.pid);
        raw.image = Some(image.to_string());
        raw.command_line = Some(format!("{image} --fixture"));
        if let crate::sensor::RawProcessPlatform::MacOS(mac) = raw.platform.as_mut() {
            let exec = mac.exec.as_mut().unwrap();
            exec.signed = Some(false);
            exec.signature_status = Some("unsigned".into());
            exec.codesigning_flags = Some(0);
            exec.is_platform_binary = Some(false);
        }
        event
    }

    #[test]
    fn three_hop_ancestry_survives_recording_and_matches_sigma_rules() {
        let rules = tempfile::tempdir().unwrap();
        let detections = [
            ("Grandparent image", "GrandparentImage|endswith: w3wp.exe"),
            (
                "Grandparent command",
                "GrandparentCommandLine|endswith: 'w3wp.exe --fixture'",
            ),
            ("Ancestor suffix", "AncestorImages|endswith: SERVICES.EXE"),
            (
                "Ancestor list",
                "AncestorImages|contains: [missing.exe, w3wp.exe]",
            ),
            (
                "Across ancestors",
                "AncestorImages|contains|all: [services.exe, cmd.exe]",
            ),
            (
                "One ancestor",
                "AncestorImages[any]:\n      .|contains: services.exe",
            ),
            (
                "Child is excluded",
                "AncestorImages|contains: powershell.exe",
            ),
            (
                "All values required",
                "AncestorImages|contains|all: [w3wp.exe, missing.exe]",
            ),
            (
                "Predicates on the same member",
                "AncestorImages[any]:\n      .|contains|all: [services.exe, cmd.exe]",
            ),
        ];
        for (index, (title, detection)) in detections.into_iter().enumerate() {
            let version = if detection.contains("[any]") {
                "sigma-version: 3\n"
            } else {
                ""
            };
            std::fs::write(
                rules.path().join(format!("{index}.yml")),
                format!(
                    "title: {title}\n{version}logsource: {{category: process_creation}}\n\
                     detection:\n  selection:\n    {detection}\n  condition: selection\n"
                ),
            )
            .unwrap();
        }

        for (platform, provider, prefix) in [
            (Platform::Windows, "etw", r"C:\Windows\System32\"),
            (Platform::Linux, "ebpf", "/usr/bin/"),
            (Platform::MacOS, "esf", "/usr/bin/"),
        ] {
            let normalizer = build_normalizer();
            let mut parent = None;
            let mut normalized = None;
            for (index, name) in ["services.exe", "w3wp.exe", "cmd.exe", "powershell.exe"]
                .into_iter()
                .enumerate()
            {
                let event = ancestry_start(
                    platform,
                    provider,
                    40_000 + index as u32,
                    &format!("{prefix}{name}"),
                    parent,
                );
                normalized = normalizer.normalize(&event);
                assert!(normalized.is_some());
                parent = event.process_start_key;
            }
            let event = normalized.unwrap();
            let serialized = serde_json::to_value(&event).unwrap();
            let paths =
                ["cmd.exe", "w3wp.exe", "services.exe"].map(|name| format!("{prefix}{name}"));
            assert_eq!(
                serialized["fields"]["AncestorImages"],
                serde_json::json!(paths)
            );
            assert_eq!(serialized["fields"]["GrandparentImage"], paths[1]);
            let replayed: NormalizedEvent = serde_json::from_value(serialized).unwrap();
            assert_eq!(
                replayed
                    .field_view(FieldViewName::SYSMON)
                    .get("AncestorImages"),
                Some(CanonicalValue::StringList(&paths))
            );
            for field in [
                "GrandparentImage",
                "GrandparentCommandLine",
                "AncestorImages",
            ] {
                assert!(replayed.provenance.has(field, Fidelity::Derived));
                assert!(replayed
                    .field_view(FieldViewName::AUDITD)
                    .get(field)
                    .is_none());
            }
            let mut engine = crate::engine::Engine::new_for_platform(platform)
                .with_sigma_match_mode(crate::engine::SigmaMatchMode::All);
            engine.load_rules(rules.path()).unwrap();
            let mut matched: Vec<_> = engine
                .evaluate_event(&replayed)
                .into_iter()
                .map(|alert| alert.rule_name)
                .collect();
            matched.sort();
            assert_eq!(
                matched,
                [
                    "Across ancestors",
                    "Ancestor list",
                    "Ancestor suffix",
                    "Grandparent command",
                    "Grandparent image",
                    "One ancestor",
                ],
                "{platform:?}"
            );
        }
    }

    #[test]
    fn ancestry_at_startup_ends_at_pid_only_inventory_links() {
        let host = StubHost::new();
        let normalizer = Normalizer::new(&host);
        let old_parent = ancestry_start(Platform::Linux, "ebpf", 10, "/bin/unrelated", None);
        normalizer.normalize(&old_parent).unwrap();
        host.processes.add(
            20,
            2_000,
            "/bin/seeded".into(),
            None,
            None,
            Some(10),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        );
        let parent = ProcessStartKey {
            pid: 20,
            start_time: 2_000,
        };
        let child = ancestry_start(Platform::Linux, "ebpf", 30, "/bin/child", Some(parent));
        let event = normalizer.normalize(&child).unwrap();
        let output = serde_json::to_value(&event).unwrap();
        assert_eq!(
            output["fields"]["AncestorImages"],
            serde_json::json!(["/bin/seeded"])
        );
        assert!(output["fields"].get("GrandparentImage").is_none());
        assert!(output["fields"].get("GrandparentCommandLine").is_none());

        let grandchild = ancestry_start(
            Platform::Linux,
            "ebpf",
            40,
            "/bin/grandchild",
            child.process_start_key,
        );
        let event = normalizer.normalize(&grandchild).unwrap();
        let output = serde_json::to_value(&event).unwrap();
        assert_eq!(
            output["fields"]["AncestorImages"],
            serde_json::json!(["/bin/child", "/bin/seeded"])
        );
        assert_eq!(output["fields"]["GrandparentImage"], "/bin/seeded");
        assert!(output["fields"].get("GrandparentCommandLine").is_none());

        let mut missing_key = child;
        missing_key.parent_process_start_key = None;
        let event = normalizer.normalize(&missing_key).unwrap();
        assert!(event
            .field_view(FieldViewName::SYSMON)
            .get("AncestorImages")
            .is_none());
    }

    #[test]
    fn windows_user_and_parent_user_resolve_from_stable_identities() {
        let normalizer = build_normalizer();
        let parent_pid = 4000;

        let mut system_parent = process_start_event(Platform::Windows, "etw", parent_pid);
        system_parent.process_start_key = Some(ProcessStartKey {
            pid: parent_pid,
            start_time: 100,
        });
        if let RawPayload::Process(fields) = &mut system_parent.payload {
            fields.user = Some(crate::sensor::RawUserId::WindowsSid("S-1-5-18".into()));
        }
        let normalized_parent = normalizer
            .normalize(&system_parent)
            .expect("SYSTEM parent starts");
        assert_eq!(
            normalized_parent.get_field("User"),
            Some("NT AUTHORITY\\SYSTEM")
        );
        assert!(normalized_parent.provenance.has("User", Fidelity::Derived));

        let mut reused_parent = process_start_event(Platform::Windows, "etw", parent_pid);
        reused_parent.process_start_key = Some(ProcessStartKey {
            pid: parent_pid,
            start_time: 150,
        });
        if let RawPayload::Process(fields) = &mut reused_parent.payload {
            fields.user = Some(crate::sensor::RawUserId::Name("LAB\\other".into()));
        }
        normalizer
            .normalize(&reused_parent)
            .expect("reused parent starts");

        let child_pid = 4001;
        let mut child = process_start_event(Platform::Windows, "etw", child_pid);
        child.process_start_key = Some(ProcessStartKey {
            pid: child_pid,
            start_time: 200,
        });
        child.parent_process_start_key = Some(ProcessStartKey {
            pid: parent_pid,
            start_time: 100,
        });
        if let RawPayload::Process(fields) = &mut child.payload {
            fields.parent_process_id = Some(parent_pid);
        }

        let normalized = normalizer.normalize(&child).expect("child starts");
        assert_eq!(
            normalized.get_field("ParentUser"),
            Some("NT AUTHORITY\\SYSTEM")
        );
        assert!(normalized.provenance.has("ParentUser", Fidelity::Derived));
    }

    #[test]
    fn equivalent_windows_and_linux_process_events_normalize_same_shared_fields() {
        let windows = build_normalizer()
            .normalize(&process_start_event(Platform::Windows, "etw", 9001))
            .expect("windows process start should normalize");
        let linux = build_normalizer()
            .normalize(&process_start_event(Platform::Linux, "ebpf", 9001))
            .expect("linux process start should normalize");

        assert_shared_fields_equal(
            &windows,
            &linux,
            &["Image", "CommandLine", "ProcessId", "ParentProcessId"],
        );
    }

    #[test]
    fn equivalent_windows_and_linux_network_events_normalize_same_shared_fields() {
        let windows_normalizer = build_normalizer();
        let linux_normalizer = build_normalizer();

        windows_normalizer
            .normalize(&process_start_event(Platform::Windows, "etw", 9002))
            .expect("windows process start should normalize");
        linux_normalizer
            .normalize(&process_start_event(Platform::Linux, "ebpf", 9002))
            .expect("linux process start should normalize");

        let windows = windows_normalizer
            .normalize(&network_event(Platform::Windows, "etw", 9002))
            .expect("windows network event should normalize");
        let linux = linux_normalizer
            .normalize(&network_event(Platform::Linux, "ebpf", 9002))
            .expect("linux network event should normalize");

        assert_shared_fields_equal(
            &windows,
            &linux,
            &[
                "DestinationIp",
                "DestinationPort",
                "ProcessId",
                "Image",
                "User",
                "DestinationHostname",
                "Protocol",
                "Initiated",
            ],
        );
    }

    #[test]
    fn equivalent_windows_and_linux_file_events_normalize_same_shared_fields() {
        let windows_normalizer = build_normalizer();
        let linux_normalizer = build_normalizer();

        windows_normalizer
            .normalize(&process_start_event(Platform::Windows, "etw", 9003))
            .expect("windows process start should normalize");
        linux_normalizer
            .normalize(&process_start_event(Platform::Linux, "ebpf", 9003))
            .expect("linux process start should normalize");

        let windows = windows_normalizer
            .normalize(&file_event(Platform::Windows, "etw", 9003))
            .expect("windows file event should normalize");
        let linux = linux_normalizer
            .normalize(&file_event(Platform::Linux, "ebpf", 9003))
            .expect("linux file event should normalize");

        assert_shared_fields_equal(
            &windows,
            &linux,
            &["TargetFilename", "ProcessId", "Image", "User"],
        );
    }
}
