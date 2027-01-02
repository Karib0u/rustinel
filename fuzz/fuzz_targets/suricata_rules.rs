#![no_main]

use libfuzzer_sys::fuzz_target;
use rustinel_fuzz::suricata_parser::{decode_content_bytes, parse_rules, ParsedPcre};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let (rules, _errors) = parse_rules(text);
        for rule in &rules {
            for opt in &rule.options {
                if opt.key == "content" {
                    if let Some(raw) = &opt.value {
                        let _ = decode_content_bytes(raw);
                    }
                } else if opt.key == "pcre" {
                    if let Some(raw) = &opt.value {
                        let _ = ParsedPcre::parse(raw);
                    }
                }
            }
        }
    }
});
