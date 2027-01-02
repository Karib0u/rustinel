//! Live network inspection health.
//!
//! Loss before userspace is in the `network_inspection` family of the eBPF
//! section. This covers what happens after it.

use serde::{Deserialize, Serialize};
use std::sync::Mutex;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInspectionSnapshot {
    /// Connections being read now.
    pub flows_active: u64,
    /// Bytes held for them.
    pub buffered_bytes: u64,
    /// TLS handshakes read, complete or refused.
    pub tls_handshakes: u64,
    /// SSH handshakes read.
    pub ssh_handshakes: u64,
    /// Connections that opened as TLS or SSH and were read only in part.
    pub incomplete: u64,
    /// Connections dropped at a memory limit before they were read.
    pub evicted: u64,
    /// Stream pieces the full worker queue refused.
    pub queue_dropped: u64,
    /// Events offered to the sensor channel.
    pub events_offered: u64,
}

impl NetworkInspectionSnapshot {
    /// Handshakes lost after the kernel delivered them.
    pub fn lost(&self) -> u64 {
        self.queue_dropped.saturating_add(self.evicted)
    }
}

/// Live health for one runtime.
#[derive(Debug, Default)]
pub struct NetworkInspectionHealth {
    state: Mutex<Option<NetworkInspectionSnapshot>>,
}

impl NetworkInspectionHealth {
    pub(crate) fn update(&self, change: impl FnOnce(&mut NetworkInspectionSnapshot)) {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        change(state.get_or_insert_with(Default::default));
    }

    /// `None` when inspection never started on this runtime.
    pub(crate) fn snapshot(&self) -> Option<NetworkInspectionSnapshot> {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
