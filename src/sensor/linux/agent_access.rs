//! Alerts when another process reaches for the agent's eBPF objects or memory.
//!
//! A process with `CAP_SYS_ADMIN` can open any of the agent's maps, programs
//! or links by ID: to read or rewrite a map, or to detach a link and blind a
//! hook. A process with ptrace rights over the agent can copy its descriptors
//! with `pidfd_getfd` or rewrite its memory. This module turns both into
//! `agent::tamper::*` alerts that go straight to the alert sink.
//!
//! The first comes from probes of its own, in `ebpf/src/agent_access.rs`. The
//! second is a process access like any other, from `ebpf/src/process_access.rs`,
//! whose target is the agent. The alert is raised where the event is read from
//! the kernel, so it depends neither on a Sigma rule nor on the event queue.
//!
//! The agent's own requests are not reported. Neither are attempts the kernel
//! turns down before it looks the object up or reaches the LSM hook, such as a
//! ptrace attach by an unprivileged user that does not own the agent.
//!
//! One process can open dozens of objects in a burst, as `bpftool prog show`
//! does, so attempts are grouped per process and kind for a second.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use aya::Ebpf;
use tracing::warn;

use super::events::BootTimeConverter;
use crate::models::ecs::{AccessActor, AgentAccess, EcsAlert};
use crate::vocab::Platform;
use rustinel_ebpf_common::agent_access_abi::{
    object_key, AgentAccessEvent, ACCESS_BPF_LINK, ACCESS_BPF_MAP, ACCESS_BPF_PROG,
};
use rustinel_ebpf_common::process_access_abi::ProcessAccessEvent;

/// How long attempts by one process are grouped before the alert goes out.
const GROUP_FOR: Duration = Duration::from_secs(1);
/// Objects or operations named in one alert; the rest are counted.
const MAX_TARGETS: usize = 16;
/// Processes grouped at once. Past this, a new process flushes them all.
const MAX_PENDING: usize = 256;

const BPF_OBJECT_ACCESS: &str = "bpf_object_access";
const PTRACE_ACCESS: &str = "ptrace_access";

/// The agent's maps, programs and links, named by `object_key`.
#[derive(Debug, Default)]
pub(super) struct AgentObjects {
    names: HashMap<u64, String>,
}

impl AgentObjects {
    /// Every loaded program of `bpf`, the maps they use, and the links that
    /// attach them. Run after the last program is attached.
    pub(super) fn collect(bpf: &Ebpf) -> Self {
        let mut names = HashMap::new();
        let mut programs = HashMap::new();
        let mut maps = BTreeSet::new();
        for (name, program) in bpf.programs() {
            // Programs that never loaded have no ID.
            let Ok(info) = program.info() else {
                continue;
            };
            names.insert(
                object_key(ACCESS_BPF_PROG, info.id()),
                format!("program {name} (id {})", info.id()),
            );
            programs.insert(info.id(), name.to_string());
            if let Ok(Some(ids)) = info.map_ids() {
                maps.extend(ids);
            }
        }
        for id in maps {
            let info = aya::maps::MapInfo::from_id(id).ok();
            let name = info
                .as_ref()
                .and_then(|info| info.name_as_str())
                .filter(|name| !name.is_empty())
                .unwrap_or("unnamed");
            names.insert(
                object_key(ACCESS_BPF_MAP, id),
                format!("map {name} (id {id})"),
            );
        }
        for link in aya::programs::loaded_links().flatten() {
            if let Some(program) = programs.get(&link.program_id()) {
                names.insert(
                    object_key(ACCESS_BPF_LINK, link.id()),
                    format!("link of {program} (id {})", link.id()),
                );
            }
        }
        Self { names }
    }

    /// Store the IDs for the probes. The map must still be writable.
    pub(super) fn store(&self, bpf: &mut Ebpf) -> Result<()> {
        let mut ids = aya::maps::HashMap::<_, u64, u8>::try_from(
            bpf.map_mut("AGENT_OBJECT_IDS")
                .context("missing agent object ID map")?,
        )?;
        for key in self.names.keys() {
            ids.insert(key, &1, 0)?;
        }
        Ok(())
    }

    pub(super) fn count(&self, kind: u32) -> usize {
        self.names
            .keys()
            .filter(|key| (*key >> 32) as u32 == kind)
            .count()
    }

    fn name(&self, kind: u32, id: u32) -> String {
        self.names
            .get(&object_key(kind, id))
            .cloned()
            .unwrap_or_else(|| {
                let kind = match kind {
                    ACCESS_BPF_MAP => "map",
                    ACCESS_BPF_PROG => "program",
                    _ => "link",
                };
                format!("{kind} (id {id})")
            })
    }
}

/// The thread behind an attempt.
struct Caller {
    pid: u32,
    tid: u32,
    uid: u32,
    /// Sensor-minted identity of the process; zero when unknown.
    process_start_time: u64,
    comm: [u8; 16],
}

struct Pending {
    since: Instant,
    timestamp: String,
    attempts: u64,
    allowed: u64,
    /// The objects asked for, or the operations tried on the agent's process.
    details: BTreeSet<String>,
    details_omitted: u64,
    actor: AccessActor,
}

/// Groups access events and writes them as alerts.
pub(super) struct AgentAccessReporter {
    objects: AgentObjects,
    host: Arc<crate::state::HostState>,
    agent_pid: u32,
    pending: HashMap<(u32, &'static str), Pending>,
}

impl AgentAccessReporter {
    pub(super) fn new(objects: AgentObjects, host: Arc<crate::state::HostState>) -> Self {
        Self {
            objects,
            host,
            agent_pid: std::process::id(),
            pending: HashMap::new(),
        }
    }

    pub(super) fn record_object(
        &mut self,
        event: &AgentAccessEvent,
        clock: BootTimeConverter,
        now: Instant,
    ) {
        let target = self.objects.name(event.kind, event.target_id);
        let caller = Caller {
            pid: event.pid,
            tid: event.tid,
            uid: event.uid,
            process_start_time: event.process_start_time,
            comm: event.comm,
        };
        let time = clock.system_time(event.event_time_ns);
        self.record(BPF_OBJECT_ACCESS, &caller, event.ret, target, time, now);
    }

    /// Record a process access when its target is the agent.
    pub(super) fn record_process_access(
        &mut self,
        event: &ProcessAccessEvent,
        clock: BootTimeConverter,
        now: Instant,
    ) {
        if event.target_pid != self.agent_pid {
            return;
        }
        let operation = super::ebpf::access_method_name(event.method).unwrap_or("other");
        let caller = Caller {
            pid: event.pid,
            tid: event.tid,
            uid: event.uid,
            process_start_time: event.process_start_time,
            comm: event.comm,
        };
        let time = clock.system_time(event.event_time_ns);
        let operation = operation.to_string();
        self.record(PTRACE_ACCESS, &caller, event.ret, operation, time, now);
    }

    fn record(
        &mut self,
        kind: &'static str,
        caller: &Caller,
        ret: i32,
        detail: String,
        time: std::time::SystemTime,
        now: Instant,
    ) {
        let key = (caller.pid, kind);
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            self.flush_all();
        }
        let pending = self.pending.entry(key).or_insert_with(|| Pending {
            since: now,
            timestamp: chrono::DateTime::<chrono::Utc>::from(time)
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            attempts: 0,
            allowed: 0,
            details: BTreeSet::new(),
            details_omitted: 0,
            actor: actor(&self.host, caller),
        });
        pending.attempts += 1;
        if ret >= 0 {
            pending.allowed += 1;
        }
        if pending.details.len() < MAX_TARGETS {
            pending.details.insert(detail);
        } else if !pending.details.contains(&detail) {
            pending.details_omitted += 1;
        }
    }

    /// Write the alerts whose grouping time is over.
    pub(super) fn flush(&mut self, now: Instant) {
        let due: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, pending)| now.duration_since(pending.since) >= GROUP_FOR)
            .map(|(key, _)| *key)
            .collect();
        for key in due {
            if let Some(pending) = self.pending.remove(&key) {
                self.write(key.1, pending);
            }
        }
    }

    pub(super) fn flush_all(&mut self) {
        for ((_, kind), pending) in std::mem::take(&mut self.pending) {
            self.write(kind, pending);
        }
    }

    fn write(&self, kind: &'static str, pending: Pending) {
        let details = pending.details.into_iter().collect();
        let (targets, operations) = if kind == PTRACE_ACCESS {
            (Vec::new(), details)
        } else {
            (details, Vec::new())
        };
        let alert = EcsAlert::agent_access(
            Platform::Linux,
            pending.timestamp,
            AgentAccess {
                kind,
                attempts: pending.attempts,
                allowed: pending.allowed,
                targets,
                targets_omitted: pending.details_omitted,
                operations,
                actor: pending.actor,
            },
        );
        warn!(
            rule = %alert.rule_name,
            description = alert.rule_description.as_deref().unwrap_or_default(),
            "Agent tamper attempt"
        );
        match self.host.agent_alert_writer() {
            Some(write) => write(&alert),
            None => warn!("No alert sink for agent alerts; the attempt is only logged"),
        }
    }
}

/// Ancestors listed in an alert, like the agent's process cache keeps.
const MAX_ANCESTORS: usize = 8;

/// The accessing process: from the agent's process cache when it knows the
/// process, which also covers one that has exited, and from `/proc` otherwise.
fn actor(host: &crate::state::HostState, caller: &Caller) -> AccessActor {
    let end = caller.comm.iter().position(|&b| b == 0).unwrap_or(16);
    let mut actor = AccessActor {
        pid: caller.pid,
        tid: caller.tid,
        uid: caller.uid,
        thread_name: String::from_utf8_lossy(&caller.comm[..end]).into_owned(),
        user: crate::utils::lookup_username_by_uid(caller.uid),
        ..AccessActor::default()
    };
    let cached = (caller.process_start_time != 0)
        .then(|| {
            host.processes
                .get_metadata_by_key(caller.pid, caller.process_start_time)
        })
        .flatten();
    // A fork the cache knows without an executable still has its parent.
    if let Some(meta) = cached {
        actor.executable = Some(meta.image_name).filter(|image| !image.is_empty());
        actor.command_line = meta.command_line;
        actor.working_directory = meta.current_directory;
        actor.parent_pid = meta.parent_pid;
        actor.parent_executable = meta.parent_image;
        actor.parent_command_line = meta.parent_command_line;
        actor.logon_id = meta.logon_id;
    }
    if actor.executable.is_none() {
        if let Some(details) = crate::utils::query_process_details(caller.pid) {
            actor.executable = details.image;
            actor.command_line = details.command_line;
            actor.working_directory = details.current_directory;
            actor.parent_pid = details.parent_process_id;
            actor.parent_executable = details.parent_image;
            actor.parent_command_line = details.parent_command_line;
            actor.logon_id = details.login_uid.map(|id| id.to_string());
        }
    }
    actor.ancestors = proc_ancestors(actor.parent_pid);
    // A process seeded from the startup inventory has its parent's PID only.
    if actor.parent_executable.is_none() {
        actor.parent_executable = actor.ancestors.first().cloned();
    }
    // `(uid_t)-1` is the kernel's "no login session", as for services. The
    // login UID names the person behind `sudo` or `su`.
    actor.logon_id = actor.logon_id.filter(|id| id != &u32::MAX.to_string());
    actor.logon_user = actor
        .logon_id
        .as_deref()
        .and_then(|id| id.parse().ok())
        .and_then(crate::utils::lookup_username_by_uid);
    actor
}

/// Ancestor executables read from `/proc`, parent first, up to `init`.
fn proc_ancestors(mut pid: Option<u32>) -> Vec<String> {
    let mut ancestors = Vec::new();
    while let Some(current) = pid.filter(|pid| *pid != 0) {
        if ancestors.len() == MAX_ANCESTORS {
            break;
        }
        let Some(details) = crate::utils::query_process_details(current) else {
            break;
        };
        ancestors.push(details.image.unwrap_or_else(|| format!("(pid {current})")));
        if current == 1 {
            break;
        }
        pid = details.parent_process_id;
    }
    ancestors
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustinel_ebpf_common::process_access_abi::{
        METHOD_PROC_MEM_READ, METHOD_PTRACE_ATTACH, METHOD_PTRACE_SEIZE, METHOD_UNKNOWN,
    };
    use std::sync::Mutex;

    /// Above the kernel's highest PID, so `/proc` never has it. A small number
    /// can belong to a process or thread of the test run.
    const NO_SUCH_PID: u32 = u32::MAX - 1;

    fn event(kind: u32, pid: u32, target_id: u32, mode: u32) -> AgentAccessEvent {
        answered(kind, pid, target_id, mode, 0)
    }

    fn answered(kind: u32, pid: u32, target_id: u32, mode: u32, ret: i32) -> AgentAccessEvent {
        let mut comm = [0u8; 16];
        comm[..7].copy_from_slice(b"bpftool");
        AgentAccessEvent {
            kind,
            pid,
            tid: pid,
            uid: 0,
            target_id,
            mode,
            ret,
            _pad: 0,
            event_time_ns: 1_000_000_000,
            process_start_time: 0,
            comm,
        }
    }

    fn caller(pid: u32, process_start_time: u64, comm: &[u8; 16]) -> Caller {
        Caller {
            pid,
            tid: pid,
            uid: 0,
            process_start_time,
            comm: *comm,
        }
    }

    fn accessed(pid: u32, method: u32, ret: i32) -> ProcessAccessEvent {
        let mut comm = [0u8; 16];
        comm[..3].copy_from_slice(b"gdb");
        ProcessAccessEvent {
            event_time_ns: 1_000_000_000,
            source_seq: 1,
            process_start_time: 0,
            target_start_time: 0,
            pid,
            target_pid: std::process::id(),
            uid: 0,
            method,
            ret,
            vectors: 0,
            range: Default::default(),
            tid: pid,
            repeated: 0,
            comm,
        }
    }

    fn reporter() -> (AgentAccessReporter, Arc<Mutex<Vec<serde_json::Value>>>) {
        let host = Arc::new(crate::state::HostState::default());
        let alerts = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&alerts);
        host.set_agent_alert_writer(Arc::new(move |alert| {
            sink.lock()
                .unwrap()
                .push(serde_json::to_value(alert).unwrap());
        }));
        let mut objects = AgentObjects::default();
        objects.names.insert(
            object_key(ACCESS_BPF_MAP, 12),
            "map PROCESS_RING (id 12)".into(),
        );
        (AgentAccessReporter::new(objects, host), alerts)
    }

    #[test]
    fn a_burst_from_one_process_is_one_alert() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let start = Instant::now();
        for _ in 0..3 {
            reporter.record_object(&event(ACCESS_BPF_MAP, NO_SUCH_PID, 12, 0), clock, start);
        }
        reporter.record_object(&event(ACCESS_BPF_PROG, NO_SUCH_PID, 99, 0), clock, start);
        reporter.flush(start + Duration::from_millis(500));
        assert!(alerts.lock().unwrap().is_empty(), "still grouping");

        reporter.flush(start + GROUP_FOR);
        let alerts = alerts.lock().unwrap();
        assert_eq!(alerts.len(), 1);
        let alert = &alerts[0];
        assert_eq!(alert["rule.name"], "agent::tamper::bpf_object_access");
        assert_eq!(alert["edr.agent.access.attempts"], 4);
        assert_eq!(
            alert["edr.agent.access.targets"],
            serde_json::json!(["map PROCESS_RING (id 12)", "program (id 99)"])
        );
        assert_eq!(alert["process.pid"], NO_SUCH_PID);
        assert_eq!(alert["process.name"], "bpftool");
        assert_eq!(alert["event.severity"], 75);
    }

    #[test]
    fn ptrace_and_bpf_access_are_separate_alerts() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let now = Instant::now();
        reporter.record_process_access(&accessed(7, METHOD_PTRACE_SEIZE, 0), clock, now);
        reporter.record_object(&event(ACCESS_BPF_MAP, 7, 12, 0), clock, now);
        reporter.flush_all();
        let alerts = alerts.lock().unwrap();
        let ptrace = alerts
            .iter()
            .find(|alert| alert["rule.name"] == "agent::tamper::ptrace_access")
            .expect("ptrace alert");
        assert_eq!(
            ptrace["edr.agent.access.operations"],
            serde_json::json!(["ptrace_seize"])
        );
        assert!(ptrace.get("edr.agent.access.targets").is_none());
        assert_eq!(alerts.len(), 2);
    }

    #[test]
    fn long_target_lists_are_counted_not_listed() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let now = Instant::now();
        for id in 0..(MAX_TARGETS as u32 + 5) {
            reporter.record_object(&event(ACCESS_BPF_PROG, 1, id, 0), clock, now);
        }
        reporter.flush_all();
        let alerts = alerts.lock().unwrap();
        assert_eq!(
            alerts[0]["edr.agent.access.targets"]
                .as_array()
                .unwrap()
                .len(),
            MAX_TARGETS
        );
        assert_eq!(alerts[0]["edr.agent.access.targets_omitted"], 5);
    }

    #[test]
    fn repeated_attempts_count_and_each_operation_is_listed_once() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let now = Instant::now();
        // gdb: the attach, then reads of /proc/<pid>/mem, then its `stack`.
        for (method, repeated) in [
            (METHOD_PTRACE_ATTACH, 0),
            (METHOD_PROC_MEM_READ, 0),
            (METHOD_PROC_MEM_READ, 1),
            (METHOD_UNKNOWN, 0),
        ] {
            let mut event = accessed(9, method, 0);
            event.repeated = repeated;
            reporter.record_process_access(&event, clock, now);
        }
        reporter.flush_all();
        let alerts = alerts.lock().unwrap();
        assert_eq!(alerts[0]["edr.agent.access.attempts"], 4);
        assert_eq!(
            alerts[0]["edr.agent.access.operations"],
            serde_json::json!(["other", "proc_mem_read", "ptrace_attach"])
        );
    }

    #[test]
    fn access_to_another_process_is_not_tampering() {
        let (mut reporter, alerts) = reporter();
        let mut event = accessed(9, METHOD_PTRACE_ATTACH, 0);
        event.target_pid = NO_SUCH_PID;
        reporter.record_process_access(&event, BootTimeConverter::capture(), Instant::now());
        reporter.flush_all();
        assert!(alerts.lock().unwrap().is_empty());
    }

    #[test]
    fn the_kernel_answer_sets_the_outcome() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let now = Instant::now();
        // Refused by the capability check, then allowed once.
        reporter.record_object(&answered(ACCESS_BPF_MAP, 3, 12, 0, -1), clock, now);
        reporter.record_process_access(&accessed(3, METHOD_PTRACE_ATTACH, -1), clock, now);
        reporter.flush_all();
        reporter.record_object(&answered(ACCESS_BPF_MAP, 3, 12, 0, -1), clock, now);
        reporter.record_object(&answered(ACCESS_BPF_MAP, 3, 12, 0, 7), clock, now);
        reporter.flush_all();
        let alerts = alerts.lock().unwrap();
        for refused in &alerts[..2] {
            assert_eq!(refused["event.outcome"], "failure");
            assert_eq!(refused["edr.agent.access.allowed"], 0);
            assert!(refused["rule.description"]
                .as_str()
                .unwrap()
                .ends_with("the kernel refused"));
        }
        let mixed = &alerts[2];
        assert_eq!(mixed["event.outcome"], "success");
        assert_eq!(mixed["edr.agent.access.allowed"], 1);
        assert!(mixed["rule.description"]
            .as_str()
            .unwrap()
            .ends_with("the kernel allowed 1 of 2 attempts"));
    }

    #[test]
    fn a_cached_process_brings_its_command_line_and_parent() {
        let host = crate::state::HostState::default();
        host.processes.add(
            4242,
            77,
            "/usr/sbin/bpftool".into(),
            Some("bpftool prog show".into()),
            None,
            Some(4100),
            Some("/usr/bin/sudo".into()),
            Some("sudo bpftool prog show".into()),
            None,
            None,
            None,
            None,
            None,
            Some("/root".into()),
            None,
        );
        let access = caller(4242, 77, b"tokio-worker\0\0\0\0");
        let actor = actor(&host, &access);
        assert_eq!(actor.executable.as_deref(), Some("/usr/sbin/bpftool"));
        assert_eq!(actor.command_line.as_deref(), Some("bpftool prog show"));
        assert_eq!(actor.working_directory.as_deref(), Some("/root"));
        assert_eq!(actor.parent_pid, Some(4100));
        assert_eq!(actor.parent_executable.as_deref(), Some("/usr/bin/sudo"));
        assert_eq!(actor.thread_name, "tokio-worker");
    }

    #[test]
    fn an_exited_fork_without_an_executable_keeps_its_parent() {
        let host = crate::state::HostState::default();
        let parent = std::process::id();
        host.processes.add(
            NO_SUCH_PID,
            77,
            String::new(),
            None,
            None,
            Some(parent),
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
        let access = caller(NO_SUCH_PID, 77, &[0; 16]);
        let actor = actor(&host, &access);
        assert_eq!(actor.executable, None);
        assert_eq!(actor.parent_pid, Some(parent));
        assert_eq!(
            actor.parent_executable.as_deref(),
            std::env::current_exe().unwrap().to_str()
        );
    }

    #[test]
    fn the_process_is_named_by_its_executable_and_the_login_user_is_kept() {
        let actor = AccessActor {
            pid: 4242,
            tid: 4250,
            thread_name: "tokio-worker".into(),
            executable: Some("/usr/sbin/bpftool".into()),
            command_line: Some("bpftool prog show".into()),
            parent_pid: Some(4100),
            parent_executable: Some("/usr/bin/sudo".into()),
            user: Some("root".into()),
            logon_id: Some("1000".into()),
            logon_user: Some("alice".into()),
            ancestors: vec!["/usr/bin/sudo".into(), "/usr/bin/zsh".into()],
            ..AccessActor::default()
        };
        let alert = serde_json::to_value(EcsAlert::agent_access(
            Platform::Linux,
            String::new(),
            AgentAccess {
                kind: BPF_OBJECT_ACCESS,
                attempts: 1,
                allowed: 1,
                targets: vec!["program (id 1)".into()],
                targets_omitted: 0,
                operations: Vec::new(),
                actor,
            },
        ))
        .unwrap();
        assert_eq!(alert["process.name"], "bpftool");
        assert_eq!(alert["process.thread.name"], "tokio-worker");
        assert_eq!(alert["process.thread.id"], 4250);
        assert_eq!(alert["process.parent.name"], "sudo");
        assert_eq!(alert["process.command_line"], "bpftool prog show");
        assert_eq!(alert["user.name"], "root");
        assert_eq!(alert["edr.process.logon_id"], "1000");
        assert_eq!(alert["edr.process.logon_user"], "alice");
        assert_eq!(
            alert["related.user"],
            serde_json::json!(["0", "alice", "root"])
        );
        assert_eq!(
            alert["edr.agent.access.ancestors"],
            serde_json::json!(["/usr/bin/sudo", "/usr/bin/zsh"])
        );
        assert!(alert["rule.description"].as_str().unwrap().starts_with(
            "bpftool (PID 4242, root, logged in as alice), started by sudo (PID 4100), asked"
        ));
    }

    #[test]
    fn an_unknown_process_is_read_from_proc() {
        let host = crate::state::HostState::default();
        let own = caller(std::process::id(), 0, &[0; 16]);
        let actor = actor(&host, &own);
        assert_eq!(
            actor.executable.as_deref(),
            std::env::current_exe().unwrap().to_str()
        );
        assert!(!actor.ancestors.is_empty(), "{actor:#?}");
    }
}
