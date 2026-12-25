//! Alerts when another process reaches for the agent's eBPF objects or memory.
//!
//! A process with `CAP_SYS_ADMIN` can open any of the agent's maps, programs
//! or links by ID: to read or rewrite a map, or to detach a link and blind a
//! hook. A process with ptrace rights over the agent can copy its descriptors
//! with `pidfd_getfd` or rewrite its memory. The probes in
//! `ebpf/src/agent_access.rs` report both, and this module turns their events
//! into `agent::tamper::*` alerts that go straight to the alert sink.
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
    object_key, AgentAccessEvent, ACCESS_BPF_LINK, ACCESS_BPF_MAP, ACCESS_BPF_PROG, ACCESS_PTRACE,
};

/// How long attempts by one process are grouped before the alert goes out.
const GROUP_FOR: Duration = Duration::from_secs(1);
/// Objects named in one alert; the rest are counted.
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

struct Pending {
    since: Instant,
    timestamp: String,
    attempts: u64,
    allowed: u64,
    targets: BTreeSet<String>,
    targets_omitted: u64,
    modes: BTreeSet<u32>,
    actor: AccessActor,
}

/// Groups access events and writes them as alerts.
pub(super) struct AgentAccessReporter {
    objects: AgentObjects,
    host: Arc<crate::state::HostState>,
    pending: HashMap<(u32, &'static str), Pending>,
}

impl AgentAccessReporter {
    pub(super) fn new(objects: AgentObjects, host: Arc<crate::state::HostState>) -> Self {
        Self {
            objects,
            host,
            pending: HashMap::new(),
        }
    }

    pub(super) fn record(
        &mut self,
        event: &AgentAccessEvent,
        clock: BootTimeConverter,
        now: Instant,
    ) {
        let kind = if event.kind == ACCESS_PTRACE {
            PTRACE_ACCESS
        } else {
            BPF_OBJECT_ACCESS
        };
        let key = (event.pid, kind);
        if !self.pending.contains_key(&key) && self.pending.len() >= MAX_PENDING {
            self.flush_all();
        }
        let pending = self.pending.entry(key).or_insert_with(|| Pending {
            since: now,
            timestamp: chrono::DateTime::<chrono::Utc>::from(
                clock.system_time(event.event_time_ns),
            )
            .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            attempts: 0,
            allowed: 0,
            targets: BTreeSet::new(),
            targets_omitted: 0,
            modes: BTreeSet::new(),
            actor: actor(event),
        });
        pending.attempts += 1;
        if event.ret >= 0 {
            pending.allowed += 1;
        }
        if kind == BPF_OBJECT_ACCESS {
            let target = self.objects.name(event.kind, event.target_id);
            if pending.targets.len() < MAX_TARGETS {
                pending.targets.insert(target);
            } else if !pending.targets.contains(&target) {
                pending.targets_omitted += 1;
            }
        } else {
            pending.modes.insert(event.mode);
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
        let alert = EcsAlert::agent_access(
            Platform::Linux,
            pending.timestamp,
            AgentAccess {
                kind,
                attempts: pending.attempts,
                allowed: pending.allowed,
                targets: pending.targets.into_iter().collect(),
                targets_omitted: pending.targets_omitted,
                ptrace_modes: pending.modes.into_iter().map(ptrace_mode).collect(),
                actor: pending.actor,
            },
        );
        warn!(
            rule = %alert.rule_name,
            description = alert.rule_description.as_deref().unwrap_or_default(),
            "agent tamper attempt"
        );
        match self.host.agent_alert_writer() {
            Some(write) => write(&alert),
            None => warn!("no alert sink for agent alerts; the attempt is only logged"),
        }
    }
}

fn actor(event: &AgentAccessEvent) -> AccessActor {
    let end = event.comm.iter().position(|&b| b == 0).unwrap_or(16);
    let details = crate::utils::query_process_details(event.pid);
    AccessActor {
        pid: event.pid,
        tid: event.tid,
        uid: event.uid,
        name: String::from_utf8_lossy(&event.comm[..end]).into_owned(),
        executable: details.as_ref().and_then(|details| details.image.clone()),
        user: crate::utils::lookup_username_by_uid(event.uid),
        logon_id: details
            .and_then(|details| details.login_uid)
            .filter(|id| *id != u32::MAX)
            .map(|id| id.to_string()),
    }
}

/// The credential bits of a `PTRACE_MODE_ATTACH` check as a name, such as
/// `attach_realcreds`. The probe reports attach mode only.
fn ptrace_mode(mode: u32) -> String {
    let mut name = String::from("attach");
    if mode & 0x08 != 0 {
        name.push_str("_fscreds");
    }
    if mode & 0x10 != 0 {
        name.push_str("_realcreds");
    }
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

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
            reporter.record(&event(ACCESS_BPF_MAP, 4242, 12, 0), clock, start);
        }
        reporter.record(&event(ACCESS_BPF_PROG, 4242, 99, 0), clock, start);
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
        assert_eq!(alert["process.pid"], 4242);
        assert_eq!(alert["process.name"], "bpftool");
        assert_eq!(alert["event.severity"], 75);
    }

    #[test]
    fn ptrace_and_bpf_access_are_separate_alerts() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let now = Instant::now();
        reporter.record(&event(ACCESS_PTRACE, 7, 1, 0x02 | 0x10), clock, now);
        reporter.record(&event(ACCESS_BPF_MAP, 7, 12, 0), clock, now);
        reporter.flush_all();
        let alerts = alerts.lock().unwrap();
        let ptrace = alerts
            .iter()
            .find(|alert| alert["rule.name"] == "agent::tamper::ptrace_access")
            .expect("ptrace alert");
        assert_eq!(
            ptrace["edr.agent.access.ptrace_modes"],
            serde_json::json!(["attach_realcreds"])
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
            reporter.record(&event(ACCESS_BPF_PROG, 1, id, 0), clock, now);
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
    fn distinct_ptrace_checks_are_listed_separately() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let now = Instant::now();
        // gdb: the attach itself, then reads of /proc/<pid>/mem.
        for mode in [0x02 | 0x10, 0x02 | 0x08, 0x02 | 0x08] {
            reporter.record(&event(ACCESS_PTRACE, 9, 1, mode), clock, now);
        }
        reporter.flush_all();
        let alerts = alerts.lock().unwrap();
        assert_eq!(alerts[0]["edr.agent.access.attempts"], 3);
        assert_eq!(
            alerts[0]["edr.agent.access.ptrace_modes"],
            serde_json::json!(["attach_fscreds", "attach_realcreds"])
        );
    }

    #[test]
    fn the_kernel_answer_sets_the_outcome() {
        let (mut reporter, alerts) = reporter();
        let clock = BootTimeConverter::capture();
        let now = Instant::now();
        // Refused by the capability check, then allowed once.
        reporter.record(&answered(ACCESS_BPF_MAP, 3, 12, 0, -1), clock, now);
        reporter.record(&answered(ACCESS_PTRACE, 3, 1, 0x12, -1), clock, now);
        reporter.flush_all();
        reporter.record(&answered(ACCESS_BPF_MAP, 3, 12, 0, -1), clock, now);
        reporter.record(&answered(ACCESS_BPF_MAP, 3, 12, 0, 7), clock, now);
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
    fn ptrace_modes_are_named() {
        assert_eq!(ptrace_mode(0x02 | 0x08), "attach_fscreds");
        assert_eq!(ptrace_mode(0x02), "attach");
    }
}
