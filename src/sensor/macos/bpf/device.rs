//! `/dev/bpf` device configuration, ioctls, classic-BPF filters, and stats polling.

use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;
use std::time::Duration;

use anyhow::{anyhow, Result};

use crate::sensor::packet::{self, DLT_EN10MB, DLT_NULL, DLT_RAW};

use super::READ_TIMEOUT;

/// Requested BPF read-buffer size, set via `BIOCSBLEN` before binding. The
/// kernel may cap this; the effective size is read back and used for reads.
const BPF_BUFFER_LEN: u32 = 1 << 18; // 256 KiB

// BPF ioctl request codes for 64-bit macOS, from <net/bpf.h>. Encoded with the
// _IOW/_IOR/_IOWR macros; verified against the SDK headers.
const BIOCSBLEN: libc::c_ulong = 0xc004_4266; // _IOWR('B', 102, u_int)
const BIOCSETF: libc::c_ulong = 0x8010_4267; // _IOW('B', 103, struct bpf_program)
const BIOCGDLT: libc::c_ulong = 0x4004_426a; // _IOR('B', 106, u_int)
const BIOCSETIF: libc::c_ulong = 0x8020_426c; // _IOW('B', 108, struct ifreq)
const BIOCSRTIMEOUT: libc::c_ulong = 0x8010_426d; // _IOW('B', 109, struct timeval)
const BIOCGSTATS: libc::c_ulong = 0x4008_426f; // _IOR('B', 111, struct bpf_stat)
const BIOCIMMEDIATE: libc::c_ulong = 0x8004_4270; // _IOW('B', 112, u_int)

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; 16],
    ifr_ifru: [u8; 16],
}

/// A classic-BPF instruction (`struct bpf_insn`): opcode, two jump offsets, and
/// a generic operand. Eight bytes, matching the kernel layout.
#[repr(C)]
pub(super) struct BpfInsn {
    pub(super) code: u16,
    pub(super) jt: u8,
    pub(super) jf: u8,
    pub(super) k: u32,
}

/// A classic-BPF filter program (`struct bpf_program`) passed to `BIOCSETF`.
#[repr(C)]
struct BpfProgram {
    bf_len: u32,
    bf_insns: *const BpfInsn,
}

/// Coarse in-kernel pre-filter for Ethernet links: accept TCP connection
/// initiations (SYN set, ACK clear) over IPv4 and IPv6, TCP port-53 DNS
/// traffic, and UDP datagrams (bounded in userspace by [`UdpFlowLimiter`]
/// before any event allocation or `libproc` lookup), dropping bulk TCP data
/// frames before they cross into userspace. [`packet`] stays the precise tier,
/// so over-matching here is harmless. It must not *under*-match relative to
/// the parser, which is why the IPv6 SYN term is spelled out explicitly rather
/// than relying on `tcp[tcpflags]`.
///
/// Generated with libpcap against a dead `DLT_EN10MB` handle, equivalent to:
///   `(tcp[tcpflags] & (tcp-syn|tcp-ack) = tcp-syn)`
///   `  or (ip6 and ip6[6] = 6 and (ip6[53] & 0x12) = 2)`
///   `  or (ip6[6] == 0 or ip6[6] == 43 or ip6[6] == 44 or ip6[6] == 60)`
///   `  or udp`
///   `  or tcp port 53`
///   `  or (vlan and (...))`
/// Passing IPv6 packets whose first next-header is a standard extension header
/// (`Hop-by-Hop`, `Routing`, `Fragment`, `Destination Options`) lets userspace
/// `parse_ipv6` walk the chain rather than letting extension headers evade the
/// kernel pre-filter; the `vlan` branch keeps 802.1Q-tagged Ethernet frames
/// aligned with `strip_link_layer`.
/// Regenerate if the expression changes; the offsets are Ethernet-specific, so
/// it is only installed when `BIOCGDLT` reports `DLT_EN10MB`.
#[rustfmt::skip]
const BPF_FILTER_EN10MB: [BpfInsn; 74] = [
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x0000000c },
    BpfInsn { code: 0x0015, jt: 0,  jf: 12, k: 0x00000800 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000017 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 47, k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x00000014 },
    BpfInsn { code: 0x0045, jt: 67, jf: 0,  k: 0x00001fff },
    BpfInsn { code: 0x00b1, jt: 0,  jf: 0,  k: 0x0000000e },
    BpfInsn { code: 0x0050, jt: 0,  jf: 0,  k: 0x0000001b },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 62, jf: 0,  k: 0x00000002 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x0000000e },
    BpfInsn { code: 0x0015, jt: 60, jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x00000010 },
    BpfInsn { code: 0x0015, jt: 58, jf: 59, k: 0x00000035 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 19, k: 0x000086dd },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000014 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 3,  k: 0x00000006 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000043 },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 52, jf: 4,  k: 0x00000002 },
    BpfInsn { code: 0x0015, jt: 51, jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0015, jt: 50, jf: 0,  k: 0x0000002b },
    BpfInsn { code: 0x0015, jt: 49, jf: 0,  k: 0x0000002c },
    BpfInsn { code: 0x0015, jt: 48, jf: 0,  k: 0x0000003c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000014 },
    BpfInsn { code: 0x0015, jt: 46, jf: 0,  k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 2,  k: 0x0000002c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000036 },
    BpfInsn { code: 0x0015, jt: 43, jf: 44, k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 43, k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x00000036 },
    BpfInsn { code: 0x0015, jt: 40, jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x00000038 },
    BpfInsn { code: 0x0015, jt: 38, jf: 39, k: 0x00000035 },
    BpfInsn { code: 0x0015, jt: 2,  jf: 0,  k: 0x00008100 },
    BpfInsn { code: 0x0015, jt: 1,  jf: 0,  k: 0x000088a8 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 36, k: 0x00009100 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x00000010 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 13, k: 0x00000800 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x0000001b },
    BpfInsn { code: 0x0015, jt: 0,  jf: 10, k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x00000018 },
    BpfInsn { code: 0x0045, jt: 30, jf: 0,  k: 0x00001fff },
    BpfInsn { code: 0x00b1, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0050, jt: 0,  jf: 0,  k: 0x0000001f },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 25, jf: 0,  k: 0x00000002 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 23, jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x00000014 },
    BpfInsn { code: 0x0015, jt: 21, jf: 22, k: 0x00000035 },
    BpfInsn { code: 0x0015, jt: 20, jf: 21, k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 20, k: 0x000086dd },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000018 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 3,  k: 0x00000006 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000047 },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 14, jf: 4,  k: 0x00000002 },
    BpfInsn { code: 0x0015, jt: 13, jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0015, jt: 12, jf: 0,  k: 0x0000002b },
    BpfInsn { code: 0x0015, jt: 11, jf: 0,  k: 0x0000002c },
    BpfInsn { code: 0x0015, jt: 10, jf: 0,  k: 0x0000003c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000018 },
    BpfInsn { code: 0x0015, jt: 8,  jf: 0,  k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 2,  k: 0x0000002c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x0000003a },
    BpfInsn { code: 0x0015, jt: 5,  jf: 6,  k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 5,  k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x0000003a },
    BpfInsn { code: 0x0015, jt: 2,  jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x0000003c },
    BpfInsn { code: 0x0015, jt: 0,  jf: 1,  k: 0x00000035 },
    BpfInsn { code: 0x0006, jt: 0,  jf: 0,  k: 0x00040000 },
    BpfInsn { code: 0x0006, jt: 0,  jf: 0,  k: 0x00000000 },
];

/// Coarse in-kernel pre-filter for BSD loopback and `utun*` links (`DLT_NULL`):
/// same base expression as [`BPF_FILTER_EN10MB`], compiled with macOS `libpcap`
/// against a dead `DLT_NULL` handle (4-byte host-endian `AF_INET`/`AF_INET6`
/// prefix on little-endian macOS).
#[rustfmt::skip]
const BPF_FILTER_NULL: [BpfInsn; 37] = [
    BpfInsn { code: 0x0020, jt: 0,  jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 13, k: 0x02000000 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x0000000d },
    BpfInsn { code: 0x0015, jt: 0,  jf: 10, k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x0000000a },
    BpfInsn { code: 0x0045, jt: 30, jf: 0,  k: 0x00001fff },
    BpfInsn { code: 0x00b1, jt: 0,  jf: 0,  k: 0x00000004 },
    BpfInsn { code: 0x0050, jt: 0,  jf: 0,  k: 0x00000011 },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 25, jf: 0,  k: 0x00000002 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x00000004 },
    BpfInsn { code: 0x0015, jt: 23, jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x00000006 },
    BpfInsn { code: 0x0015, jt: 21, jf: 22, k: 0x00000035 },
    BpfInsn { code: 0x0015, jt: 20, jf: 21, k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 20, k: 0x1e000000 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x0000000a },
    BpfInsn { code: 0x0015, jt: 0,  jf: 3,  k: 0x00000006 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000039 },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 14, jf: 4,  k: 0x00000002 },
    BpfInsn { code: 0x0015, jt: 13, jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0015, jt: 12, jf: 0,  k: 0x0000002b },
    BpfInsn { code: 0x0015, jt: 11, jf: 0,  k: 0x0000002c },
    BpfInsn { code: 0x0015, jt: 10, jf: 0,  k: 0x0000003c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x0000000a },
    BpfInsn { code: 0x0015, jt: 8,  jf: 0,  k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 2,  k: 0x0000002c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x0000002c },
    BpfInsn { code: 0x0015, jt: 5,  jf: 6,  k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 5,  k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x0000002c },
    BpfInsn { code: 0x0015, jt: 2,  jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x0000002e },
    BpfInsn { code: 0x0015, jt: 0,  jf: 1,  k: 0x00000035 },
    BpfInsn { code: 0x0006, jt: 0,  jf: 0,  k: 0x00040000 },
    BpfInsn { code: 0x0006, jt: 0,  jf: 0,  k: 0x00000000 },
];

/// Coarse in-kernel pre-filter for raw IP tunnel links (`DLT_RAW`): same base
/// expression as [`BPF_FILTER_EN10MB`], compiled with macOS `libpcap` against
/// a dead `DLT_RAW` handle.
#[rustfmt::skip]
const BPF_FILTER_RAW: [BpfInsn; 40] = [
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x000000f0 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 13, k: 0x00000040 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000009 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 10, k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x00000006 },
    BpfInsn { code: 0x0045, jt: 32, jf: 0,  k: 0x00001fff },
    BpfInsn { code: 0x00b1, jt: 0,  jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0050, jt: 0,  jf: 0,  k: 0x0000000d },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 27, jf: 0,  k: 0x00000002 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0015, jt: 25, jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0048, jt: 0,  jf: 0,  k: 0x00000002 },
    BpfInsn { code: 0x0015, jt: 23, jf: 24, k: 0x00000035 },
    BpfInsn { code: 0x0015, jt: 22, jf: 23, k: 0x00000011 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x000000f0 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 20, k: 0x00000060 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000006 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 3,  k: 0x00000006 },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0054, jt: 0,  jf: 0,  k: 0x00000012 },
    BpfInsn { code: 0x0015, jt: 14, jf: 4,  k: 0x00000002 },
    BpfInsn { code: 0x0015, jt: 13, jf: 0,  k: 0x00000000 },
    BpfInsn { code: 0x0015, jt: 12, jf: 0,  k: 0x0000002b },
    BpfInsn { code: 0x0015, jt: 11, jf: 0,  k: 0x0000002c },
    BpfInsn { code: 0x0015, jt: 10, jf: 0,  k: 0x0000003c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000006 },
    BpfInsn { code: 0x0015, jt: 8,  jf: 0,  k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 2,  k: 0x0000002c },
    BpfInsn { code: 0x0030, jt: 0,  jf: 0,  k: 0x00000028 },
    BpfInsn { code: 0x0015, jt: 5,  jf: 6,  k: 0x00000011 },
    BpfInsn { code: 0x0015, jt: 0,  jf: 5,  k: 0x00000006 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x00000028 },
    BpfInsn { code: 0x0015, jt: 2,  jf: 0,  k: 0x00000035 },
    BpfInsn { code: 0x0028, jt: 0,  jf: 0,  k: 0x0000002a },
    BpfInsn { code: 0x0015, jt: 0,  jf: 1,  k: 0x00000035 },
    BpfInsn { code: 0x0006, jt: 0,  jf: 0,  k: 0x00040000 },
    BpfInsn { code: 0x0006, jt: 0,  jf: 0,  k: 0x00000000 },
];

pub(super) fn filter_for_link_type(link_type: u32) -> Option<&'static [BpfInsn]> {
    match link_type {
        DLT_EN10MB => Some(&BPF_FILTER_EN10MB),
        DLT_NULL => Some(&BPF_FILTER_NULL),
        DLT_RAW => Some(&BPF_FILTER_RAW),
        _ => None,
    }
}

#[repr(C)]
#[derive(Default)]
struct BpfStats {
    bs_recv: u32,
    bs_drop: u32,
}

pub(super) fn poll_stats(
    device: &BpfDevice,
    tracker: &mut crate::telemetry::macos::BpfStatsTracker,
    collectors: &crate::telemetry::MacosCollectors,
) {
    let mut stats = BpfStats::default();
    // SAFETY: the device fd is open, and `stats` is a writable repr(C) struct of
    // the layout BIOCGSTATS fills in.
    let rc = unsafe { libc::ioctl(device.fd, BIOCGSTATS, &mut stats as *mut BpfStats) };
    let mut counters = collectors.lock().unwrap();
    let counters = counters.bpf.get_or_insert_with(Default::default);
    if rc < 0 {
        counters.stats_errors += 1;
        counters
            .interfaces
            .entry(device.interface.clone())
            .or_default()
            .stats_errors += 1;
    } else {
        tracker.observe_interface(counters, &device.interface, stats.bs_recv, stats.bs_drop);
    }
}

/// An open, configured bpf capture device. Closes its fd on drop.
pub(super) struct BpfDevice {
    pub(super) interface: String,
    pub(super) fd: RawFd,
    pub(super) link_type: u32,
    pub(super) buffer_len: u32,
}

impl BpfDevice {
    pub(super) fn open(interface: &str, inspect_payloads: bool) -> Result<Self> {
        let fd = open_bpf_device()?;
        // BIOCSBLEN must be set before binding the interface; the kernel may
        // adjust the requested size, so use the value it reports back.
        let buffer_len = match set_buffer_len(fd, BPF_BUFFER_LEN) {
            Ok(len) => len,
            Err(e) => {
                close_fd(fd);
                return Err(anyhow!("BIOCSBLEN failed: {e}"));
            }
        };
        let configure = || -> io::Result<u32> {
            bind_interface(fd, interface)?;
            let link_type = get_u32(fd, BIOCGDLT)?;
            if !packet::supports_link_type(link_type) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("unsupported BPF link type {link_type}"),
                ));
            }
            // When live L7 inspection is off, install the coarse SYN/port-53
            // kernel filter so the kernel drops bulk data before userspace.
            // When inspection is enabled, leave frames unfiltered so full
            // Ethernet frames and multi-segment PQ TLS ClientHellos arrive intact.
            if !inspect_payloads {
                if let Some(filter) = filter_for_link_type(link_type) {
                    set_filter(fd, filter)?;
                }
            }
            // Leave immediate mode disabled so the kernel batches frames in the
            // 256 KiB BPF buffer and flushes on `READ_TIMEOUT` (50 ms) instead
            // of waking the capture thread per packet.
            set_u32(fd, BIOCIMMEDIATE, 0)?;
            set_read_timeout(fd, READ_TIMEOUT)?;
            Ok(link_type)
        };
        match configure() {
            Ok(link_type) => Ok(Self {
                interface: interface.to_string(),
                fd,
                link_type,
                buffer_len,
            }),
            Err(e) => {
                close_fd(fd);
                Err(anyhow!(
                    "failed to configure bpf device for {interface}: {e}"
                ))
            }
        }
    }
}

impl Drop for BpfDevice {
    fn drop(&mut self) {
        close_fd(self.fd);
    }
}

/// Open the first available `/dev/bpfN` cloning device.
fn open_bpf_device() -> Result<RawFd> {
    let mut last_err = io::Error::new(io::ErrorKind::NotFound, "no /dev/bpf device available");
    for n in 0..256 {
        let path = CString::new(format!("/dev/bpf{n}")).expect("device path has no NUL");
        // SAFETY: `path` is a NUL-terminated C string that outlives the call.
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR) };
        if fd >= 0 {
            return Ok(fd);
        }
        let err = io::Error::last_os_error();
        // EBUSY means the device is taken by another client; try the next one.
        // Anything else (e.g. EACCES, ENOENT) is recorded and we keep trying a
        // few more in case only some nodes are restricted.
        last_err = err;
    }
    Err(anyhow!("could not open any /dev/bpf device: {last_err}"))
}

fn bind_interface(fd: RawFd, interface: &str) -> io::Result<()> {
    // SAFETY: IfReq is a plain C struct of integers and byte arrays, for which
    // all-zero bytes is a valid value.
    let mut req: IfReq = unsafe { std::mem::zeroed() };
    let bytes = interface.as_bytes();
    if bytes.len() >= req.ifr_name.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "interface name too long",
        ));
    }
    for (slot, byte) in req.ifr_name.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    // SAFETY: `fd` is an open bpf device, and `req` is a fully initialized
    // NUL-terminated ifreq that outlives the call.
    let rc = unsafe { libc::ioctl(fd, BIOCSETIF, &req as *const IfReq) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Install a classic-BPF filter program on the device via `BIOCSETF`.
fn set_filter(fd: RawFd, program: &[BpfInsn]) -> io::Result<()> {
    let prog = BpfProgram {
        bf_len: program.len() as u32,
        bf_insns: program.as_ptr(),
    };
    // SAFETY: `fd` is an open bpf device. `prog` points at `program`, which has
    // `bf_len` instructions and outlives the call; the kernel copies it.
    let rc = unsafe { libc::ioctl(fd, BIOCSETF, &prog as *const BpfProgram) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn set_buffer_len(fd: RawFd, len: u32) -> io::Result<u32> {
    let mut value: libc::c_uint = len;
    // SAFETY: `fd` is an open bpf device, and `value` is a writable c_uint, which
    // is what BIOCSBLEN reads and writes.
    let rc = unsafe { libc::ioctl(fd, BIOCSBLEN, &mut value as *mut libc::c_uint) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value as u32)
}

fn set_u32(fd: RawFd, request: libc::c_ulong, value: u32) -> io::Result<()> {
    let value: libc::c_uint = value;
    // SAFETY: `fd` is an open bpf device, and `value` is a readable c_uint, which
    // the u32-valued requests this helper is used with read.
    let rc = unsafe { libc::ioctl(fd, request, &value as *const libc::c_uint) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn get_u32(fd: RawFd, request: libc::c_ulong) -> io::Result<u32> {
    let mut value: libc::c_uint = 0;
    // SAFETY: `fd` is an open bpf device, and `value` is a writable c_uint, which
    // the u32-valued requests this helper is used with write.
    let rc = unsafe { libc::ioctl(fd, request, &mut value as *mut libc::c_uint) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value as u32)
}

fn set_read_timeout(fd: RawFd, timeout: Duration) -> io::Result<()> {
    let tv = libc::timeval {
        tv_sec: timeout.as_secs() as libc::time_t,
        tv_usec: timeout.subsec_micros() as libc::suseconds_t,
    };
    // SAFETY: `fd` is an open bpf device, and `tv` is a readable timeval.
    let rc = unsafe { libc::ioctl(fd, BIOCSRTIMEOUT, &tv as *const libc::timeval) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn close_fd(fd: RawFd) {
    // SAFETY: callers pass a descriptor they own and do not use again.
    unsafe {
        libc::close(fd);
    }
}
