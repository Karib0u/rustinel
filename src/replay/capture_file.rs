//! Replaying the conversations of a `pcap` or `pcapng` file.

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::models::CanonicalEvent;
use crate::netinspect::capture_file::{is_capture_file, CaptureReader};
use crate::netinspect::event::{capture_file_event, timestamp};
use crate::netinspect::flow::{Conversation, FlowTable, Limits, Stats};
use crate::vocab::Platform;

/// The platform this build runs on.
pub(super) fn host_platform() -> Platform {
    if cfg!(windows) {
        Platform::Windows
    } else if cfg!(target_os = "macos") {
        Platform::MacOS
    } else {
        Platform::Linux
    }
}

/// A capture file with a readable header.
pub(super) struct CaptureFile {
    path: PathBuf,
    started_at: String,
}

impl CaptureFile {
    /// Whether the file starts like a capture file. The name is not trusted.
    pub fn recognizes(path: &Path) -> bool {
        let mut magic = [0; 4];
        File::open(path)
            .and_then(|mut file| file.read_exact(&mut magic))
            .is_ok_and(|()| is_capture_file(magic))
    }

    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let first = reader(path)?
            .next()
            .with_context(|| format!("capture file {} has no packets", path.display()))?
            .with_context(|| format!("failed to read {}", path.display()))?;
        Ok(Self {
            path: path.to_path_buf(),
            started_at: timestamp(first.time_ns),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn name(&self) -> String {
        self.path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// The time of the first packet.
    pub fn started_at(&self) -> &str {
        &self.started_at
    }

    /// Hand every conversation to `evaluate`, and describe what was read.
    pub fn replay(
        &self,
        platform: Platform,
        mut evaluate: impl FnMut(CanonicalEvent) -> anyhow::Result<()>,
    ) -> anyhow::Result<Vec<String>> {
        let mut table = FlowTable::new(Limits::default());
        let mut finished = Vec::new();
        let mut sequence = 0;
        let mut emit = |finished: &mut Vec<Conversation>| -> anyhow::Result<()> {
            for conversation in finished.drain(..) {
                sequence += 1;
                let event = capture_file_event(&conversation, platform, sequence);
                evaluate(CanonicalEvent::from_normalized(event))?;
            }
            Ok(())
        };

        let mut packets = reader(&self.path)?;
        for packet in packets.by_ref() {
            let packet =
                packet.with_context(|| format!("failed to read {}", self.path.display()))?;
            table.push_frame(
                packet.time_ns,
                packet.link_type,
                &packet.data,
                packet.wire_len,
                &mut finished,
            );
            emit(&mut finished)?;
        }
        table.finish(&mut finished);
        emit(&mut finished)?;
        Ok(describe(table.stats(), packets.cut_short()))
    }
}

fn reader(path: &Path) -> anyhow::Result<CaptureReader<BufReader<File>>> {
    let file = File::open(path).with_context(|| format!("failed to open {}", path.display()))?;
    CaptureReader::new(BufReader::new(file))
        .with_context(|| format!("failed to read {}", path.display()))
}

/// What was read, and everything that kept a conversation from being read.
fn describe(stats: Stats, cut_short: bool) -> Vec<String> {
    let mut lines = vec![format!(
        "{} packets read: {} TLS and {} SSH handshakes, {} HTTP connections, {} DNS messages",
        stats.packets, stats.tls, stats.ssh, stats.http, stats.dns
    )];
    if cut_short {
        lines.push("Warning: the capture file ends in the middle of a packet.".to_string());
    }
    if stats.cut_packets > 0 {
        lines.push(format!(
            "Warning: {} packets were cut by the capture's snap length; capture whole packets with `tcpdump -s 0`.",
            stats.cut_packets
        ));
    }
    if stats.incomplete > 0 {
        lines.push(format!(
            "Warning: {} connections were read only in part, because the capture missed or cut some of their packets.",
            stats.incomplete
        ));
    }
    if stats.evicted > 0 {
        lines.push(format!(
            "Warning: {} connections were dropped at a memory limit before their start was read.",
            stats.evicted
        ));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_loss_is_reported() {
        assert_eq!(describe(Stats::default(), false).len(), 1);
        let stats = Stats {
            cut_packets: 1,
            incomplete: 1,
            evicted: 1,
            ..Stats::default()
        };
        assert_eq!(describe(stats, true).len(), 5);
    }
}
