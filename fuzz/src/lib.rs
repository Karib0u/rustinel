//! The packet parsers alone, compiled from the agent's own source files.
//!
//! Depending on the `rustinel` crate would build the whole agent for each run,
//! and its YARA engine does not link with a sanitizer on macOS.
//! `netinspect::event` is left out, because it needs the event model.
#![allow(dead_code)]

pub mod netinspect;
mod sensor;
#[path = "../../src/suricata/parser.rs"]
pub mod suricata_parser;
