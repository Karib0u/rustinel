//! Bounded inspection of network conversations.
//!
//! Packets go in and one record per conversation comes out. Everything here
//! reads untrusted bytes in a process that aborts on panic, so parsers read
//! through checked slices, hold no `unsafe`, and have a fuzz target in `fuzz/`.
//!
//! - [`capture_file`] reads `pcap` and `pcapng` files.
//! - [`flow`] follows TCP connections and reassembles the start of each one.
//! - [`tls`] and [`ssh`] parse the unencrypted part of a handshake.
//! - [`http`] finds the host a cleartext request names.
//! - [`event`] turns what was read into a normalized event.

pub mod capture_file;
pub mod event;
pub mod flow;
pub mod http;
pub mod quic;
pub mod ssh;
pub mod tls;
pub mod wire;
