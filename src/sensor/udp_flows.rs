//! Bounded deduplication and rate limiting for high-volume UDP datagram flows.
//!
//! Both Windows ETW (`Microsoft-Windows-Kernel-Network`) and macOS `/dev/bpf`
//! observe individual UDP datagrams. Without a bounded flow gate, a DNS
//! resolver, QUIC stream, video call, or UDP flood would overwhelm the sensor
//! pipeline (and on macOS, trigger a `libproc` socket-scan storm).
//!
//! Policy (matching Linux eBPF's unconnected UDP window):
//! - Deduplicate repeated datagrams for the same flow key within a 10-second
//!   window.
//! - Bound novel flow emissions to 128 events per 1-second window.
//! - Cap tracked flow state at 4,096 entries with deterministic FIFO eviction
//!   so memory stays strictly O(1) under random-destination floods.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;

/// 10 seconds in Windows FILETIME 100-nanosecond ticks.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const UDP_FLOW_DEDUP_WINDOW_100NS: u64 = 10 * 10_000_000;

/// 1 second in Windows FILETIME 100-nanosecond ticks.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
pub(crate) const UDP_FLOW_RATE_WINDOW_100NS: u64 = 10_000_000;

/// 10 seconds in nanoseconds (used by macOS BPF timestamps).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) const UDP_FLOW_DEDUP_WINDOW_NS: u64 = 10 * 1_000_000_000;

/// 1 second in nanoseconds (used by macOS BPF timestamps).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(crate) const UDP_FLOW_RATE_WINDOW_NS: u64 = 1_000_000_000;

/// Maximum novel UDP flow events admitted per second.
pub(crate) const UDP_FLOW_MAX_EVENTS_PER_SEC: u64 = 128;

/// Maximum distinct UDP flows retained in the deduplication table.
pub(crate) const UDP_FLOW_MAX_TRACKED: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum UdpDirection {
    Send,
    Receive,
}

/// Windows ETW flow identity used to collapse repeated datagrams within a window.
///
/// For sends, `peer_ip` and `port` are the remote destination (`daddr`, `dport`),
/// so ephemeral local source-port rotation still deduplicates per process and
/// remote endpoint. For receives, `peer_ip` is the remote sender (`saddr`) and
/// `port` is the local receiving port (`dport`), so inbound floods from one
/// peer using rotating source ports collapse to one flow per local port.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct UdpFlowKey {
    pub(crate) direction: UdpDirection,
    pub(crate) pid: Option<u32>,
    pub(crate) peer_ip: Option<IpAddr>,
    pub(crate) port: Option<u16>,
}

/// macOS `/dev/bpf` flow identity used to collapse repeated datagrams before
/// allocating a `RawEvent` or queuing a `libproc` socket-table attribution job.
///
/// Keying on the full 4-tuple plus direction ensures repeated datagrams on the
/// same UDP socket never trigger repeated `proc_pidinfo` lookups while distinct
/// local sockets (potentially owned by different processes) each get one
/// best-effort attribution pass.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct MacosUdpFlowKey {
    pub(crate) direction: UdpDirection,
    pub(crate) local_ip: IpAddr,
    pub(crate) local_port: u16,
    pub(crate) remote_ip: IpAddr,
    pub(crate) remote_port: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UdpFlowDecision {
    Emit { tracked_flows: usize, evicted: u64 },
    Deduplicated,
    RateLimited,
}

/// Bounded flow deduplicator and per-second rate limiter driven by monotonic
/// or sensor-native timestamps (100 ns FILETIME ticks on Windows, nanoseconds
/// on macOS).
pub(crate) struct UdpFlowLimiter<K = UdpFlowKey> {
    dedup_window: u64,
    rate_window: u64,
    max_events_per_sec: u64,
    max_tracked: usize,
    flows: HashMap<K, i64>,
    order: VecDeque<(K, i64)>,
    rate_window_start: Option<i64>,
    rate_window_count: u64,
}

impl Default for UdpFlowLimiter<UdpFlowKey> {
    fn default() -> Self {
        Self::new(
            UDP_FLOW_DEDUP_WINDOW_100NS,
            UDP_FLOW_RATE_WINDOW_100NS,
            UDP_FLOW_MAX_EVENTS_PER_SEC,
            UDP_FLOW_MAX_TRACKED,
        )
    }
}

impl<K: Copy + Eq + Hash> UdpFlowLimiter<K> {
    pub(crate) fn new(
        dedup_window: u64,
        rate_window: u64,
        max_events_per_sec: u64,
        max_tracked: usize,
    ) -> Self {
        Self {
            dedup_window,
            rate_window,
            max_events_per_sec,
            max_tracked: max_tracked.max(1),
            flows: HashMap::new(),
            order: VecDeque::new(),
            rate_window_start: None,
            rate_window_count: 0,
        }
    }

    /// Construct a limiter using nanosecond timestamps with the standard
    /// 10s deduplication window, 128 novel flows/s cap, and 4,096 tracked cap.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn new_nanos() -> Self {
        Self::new(
            UDP_FLOW_DEDUP_WINDOW_NS,
            UDP_FLOW_RATE_WINDOW_NS,
            UDP_FLOW_MAX_EVENTS_PER_SEC,
            UDP_FLOW_MAX_TRACKED,
        )
    }

    /// Decide whether a UDP datagram at timestamp `now` should be emitted,
    /// deduplicated, or rate-limited.
    pub(crate) fn admit(&mut self, key: K, now: i64) -> UdpFlowDecision {
        if let Some(&seen_at) = self.flows.get(&key) {
            if seen_at.abs_diff(now) <= self.dedup_window {
                return UdpFlowDecision::Deduplicated;
            }
        }

        match self.rate_window_start {
            Some(start) if now >= start && ((now - start) as u64) < self.rate_window => {
                if self.rate_window_count >= self.max_events_per_sec {
                    return UdpFlowDecision::RateLimited;
                }
            }
            Some(start) if now < start && start.abs_diff(now) < self.rate_window => {
                // Slight cross-buffer or cross-interface timestamp reorder
                // within the current 1-second window.
                if self.rate_window_count >= self.max_events_per_sec {
                    return UdpFlowDecision::RateLimited;
                }
            }
            _ => {
                self.rate_window_start = Some(now);
                self.rate_window_count = 0;
            }
        }

        self.expire_stale(now);

        let mut evicted = 0u64;
        if !self.flows.contains_key(&key) {
            while self.flows.len() >= self.max_tracked {
                if self.evict_oldest() {
                    evicted += 1;
                } else {
                    break;
                }
            }
        }

        self.flows.insert(key, now);
        self.order.push_back((key, now));
        self.rate_window_count += 1;

        UdpFlowDecision::Emit {
            tracked_flows: self.flows.len(),
            evicted,
        }
    }

    fn expire_stale(&mut self, now: i64) {
        while let Some(&(key, recorded_at)) = self.order.front() {
            let is_current = self
                .flows
                .get(&key)
                .is_some_and(|&latest| latest == recorded_at);
            if !is_current {
                self.order.pop_front();
                continue;
            }
            if now > recorded_at && (now - recorded_at) as u64 > self.dedup_window {
                self.order.pop_front();
                self.flows.remove(&key);
            } else {
                break;
            }
        }
    }

    fn evict_oldest(&mut self) -> bool {
        while let Some((key, recorded_at)) = self.order.pop_front() {
            let is_current = self
                .flows
                .get(&key)
                .is_some_and(|&latest| latest == recorded_at);
            if is_current {
                self.flows.remove(&key);
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4_key(direction: UdpDirection, pid: Option<u32>, ip: [u8; 4], port: u16) -> UdpFlowKey {
        UdpFlowKey {
            direction,
            pid,
            peer_ip: Some(IpAddr::V4(Ipv4Addr::from(ip))),
            port: Some(port),
        }
    }

    #[test]
    fn deduplicates_repeats_within_window_and_emits_after_expiry() {
        let mut limiter = UdpFlowLimiter::default();
        let key = v4_key(UdpDirection::Send, Some(1234), [8, 8, 8, 8], 53);
        let t0 = 134_000_000_000_000_000i64;

        assert_eq!(
            limiter.admit(key, t0),
            UdpFlowDecision::Emit {
                tracked_flows: 1,
                evicted: 0
            }
        );
        assert_eq!(
            limiter.admit(key, t0 + 5 * 10_000_000),
            UdpFlowDecision::Deduplicated
        );
        assert_eq!(
            limiter.admit(key, t0 + UDP_FLOW_DEDUP_WINDOW_100NS as i64),
            UdpFlowDecision::Deduplicated
        );
        assert_eq!(
            limiter.admit(key, t0 + UDP_FLOW_DEDUP_WINDOW_100NS as i64 + 1),
            UdpFlowDecision::Emit {
                tracked_flows: 1,
                evicted: 0
            }
        );
    }

    #[test]
    fn separates_send_and_receive_and_ipv6_flows() {
        let mut limiter = UdpFlowLimiter::default();
        let t0 = 134_000_000_000_000_000i64;

        let send = v4_key(UdpDirection::Send, Some(100), [127, 0, 0, 1], 44101);
        let recv = v4_key(UdpDirection::Receive, Some(200), [127, 0, 0, 1], 44101);
        let v6 = UdpFlowKey {
            direction: UdpDirection::Send,
            pid: Some(100),
            peer_ip: Some(IpAddr::V6(Ipv6Addr::LOCALHOST)),
            port: Some(44101),
        };

        assert!(matches!(
            limiter.admit(send, t0),
            UdpFlowDecision::Emit {
                tracked_flows: 1,
                ..
            }
        ));
        assert!(matches!(
            limiter.admit(recv, t0),
            UdpFlowDecision::Emit {
                tracked_flows: 2,
                ..
            }
        ));
        assert!(matches!(
            limiter.admit(v6, t0),
            UdpFlowDecision::Emit {
                tracked_flows: 3,
                ..
            }
        ));
    }

    #[test]
    fn rate_limits_novel_flows_per_second_and_resets_next_second() {
        let mut limiter = UdpFlowLimiter::new(
            UDP_FLOW_DEDUP_WINDOW_100NS,
            UDP_FLOW_RATE_WINDOW_100NS,
            3,
            100,
        );
        let t0 = 134_000_000_000_000_000i64;

        for port in 1000..1003u16 {
            let key = v4_key(UdpDirection::Send, Some(42), [192, 0, 2, 1], port);
            assert!(matches!(
                limiter.admit(key, t0),
                UdpFlowDecision::Emit { .. }
            ));
        }

        let fourth = v4_key(UdpDirection::Send, Some(42), [192, 0, 2, 1], 1003);
        assert_eq!(
            limiter.admit(fourth, t0 + 1_000),
            UdpFlowDecision::RateLimited
        );

        // Next 1-second window admits again.
        assert!(matches!(
            limiter.admit(fourth, t0 + UDP_FLOW_RATE_WINDOW_100NS as i64),
            UdpFlowDecision::Emit { .. }
        ));
    }

    #[test]
    fn evicts_oldest_when_table_reaches_capacity() {
        let mut limiter = UdpFlowLimiter::new(
            UDP_FLOW_DEDUP_WINDOW_100NS,
            UDP_FLOW_RATE_WINDOW_100NS,
            100,
            2,
        );
        let t0 = 134_000_000_000_000_000i64;

        let k1 = v4_key(UdpDirection::Send, Some(1), [10, 0, 0, 1], 53);
        let k2 = v4_key(UdpDirection::Send, Some(1), [10, 0, 0, 2], 53);
        let k3 = v4_key(UdpDirection::Send, Some(1), [10, 0, 0, 3], 53);

        assert_eq!(
            limiter.admit(k1, t0),
            UdpFlowDecision::Emit {
                tracked_flows: 1,
                evicted: 0
            }
        );
        assert_eq!(
            limiter.admit(k2, t0 + 1),
            UdpFlowDecision::Emit {
                tracked_flows: 2,
                evicted: 0
            }
        );
        assert_eq!(
            limiter.admit(k3, t0 + 2),
            UdpFlowDecision::Emit {
                tracked_flows: 2,
                evicted: 1
            }
        );
        // k2 is still tracked, k1 was evicted.
        assert_eq!(limiter.admit(k2, t0 + 3), UdpFlowDecision::Deduplicated);
        assert_eq!(
            limiter.admit(k1, t0 + 4),
            UdpFlowDecision::Emit {
                tracked_flows: 2,
                evicted: 1
            }
        );
    }

    #[test]
    fn macos_nanos_limiter_deduplicates_and_rate_limits_4_tuples() {
        let mut limiter = UdpFlowLimiter::<MacosUdpFlowKey>::new_nanos();
        let t0 = 1_700_000_000_000_000_000i64;
        let key = MacosUdpFlowKey {
            direction: UdpDirection::Send,
            local_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            local_port: 51324,
            remote_ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            remote_port: 443,
        };
        assert_eq!(
            limiter.admit(key, t0),
            UdpFlowDecision::Emit {
                tracked_flows: 1,
                evicted: 0
            }
        );
        assert_eq!(
            limiter.admit(key, t0 + 9_999_999_999),
            UdpFlowDecision::Deduplicated
        );
        assert_eq!(
            limiter.admit(key, t0 + UDP_FLOW_DEDUP_WINDOW_NS as i64 + 1),
            UdpFlowDecision::Emit {
                tracked_flows: 1,
                evicted: 0
            }
        );
    }
}
