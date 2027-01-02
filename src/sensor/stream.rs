//! Pieces of TCP streams a sensor copied, for `netinspect` to read.
//!
//! A packet sensor sees two hosts. A socket sensor sees one end, in the context
//! of the process that owns it, so a chunk says who sent it.

use std::net::IpAddr;

/// One socket, for as long as it is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SocketId {
    /// Kernel address, which the kernel reuses.
    pub address: u64,
    /// Tells two sockets at one address apart.
    pub generation: u64,
}

/// The process that made the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamProcess {
    pub pid: u32,
    /// Sensor-minted start time, 0 when it is not known.
    pub start_time: u64,
    /// Effective UID.
    pub uid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamAction {
    /// Bytes the process sent, at this position of the stream.
    Sent { offset: u32 },
    /// Bytes the process received, at this position of the stream.
    Received { offset: u32 },
    /// The socket was closed.
    Closed,
    /// A single outbound UDP datagram (for example a QUIC Initial packet).
    UdpDatagram,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamChunk {
    pub socket: SocketId,
    /// Nanoseconds since the Unix epoch.
    pub time_ns: u64,
    pub local: (IpAddr, u16),
    pub remote: (IpAddr, u16),
    pub process: StreamProcess,
    pub action: StreamAction,
    pub payload: Vec<u8>,
}

/// One link-layer frame captured by a live packet sensor (Windows PktMon or macOS BPF).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFrame {
    /// Nanoseconds since the Unix epoch.
    pub time_ns: u64,
    /// Link-layer header type (`DLT_EN10MB`, `DLT_RAW`, `DLT_NULL`, etc.).
    pub link_type: u32,
    /// Original wire length before any capture truncation.
    pub wire_len: usize,
    /// Captured link-layer bytes.
    pub payload: Vec<u8>,
    /// Owning process when known synchronously by the sensor.
    pub process: Option<StreamProcess>,
    /// Whether this host transmitted (`Some(true)`) or received (`Some(false)`) the frame.
    pub outbound: Option<bool>,
}

/// Stream pieces or raw frames handed from a live sensor to the inspection worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkInput {
    Chunk(StreamChunk),
    Frame(PacketFrame),
}
