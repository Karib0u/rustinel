//! Kernel-side argv packing shared between the eBPF program and host tests.

use crate::events::{ARGV_ARG_MAX, ARGV_CAPACITY, ARGV_MAX_ARGS, ARGV_SCRATCH_CAPACITY};

const _: () = assert!(ARGV_CAPACITY.is_power_of_two());

/// Result of walking a userspace argv vector into a scratch buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgvCapture {
    /// Valid bytes in the leading [`ARGV_CAPACITY`] bytes of the buffer.
    pub len: u16,
    /// Argv entries captured.
    pub count: u16,
    /// 1 when the argv vector did not fit the capture limits, 0 when complete.
    pub truncated: u8,
}

/// Walk an argv vector into `buf`, NUL-separating entries.
///
/// Stops at the argv terminator, at [`ARGV_MAX_ARGS`] entries, or when the
/// next argument no longer fits [`ARGV_CAPACITY`], flagging `truncated` in
/// the latter two cases (and whenever a single argument fills [`ARGV_ARG_MAX`]).
///
/// `read_arg_ptr(index)` reads `argv[index]`, returning `Ok(None)` for the
/// terminating NULL pointer, `Ok(Some(ptr))` for a non-null argument pointer,
/// or `Err(())` if reading userspace memory failed.
///
/// `read_arg_str(ptr, dest)` copies a NUL-terminated string into `dest`
/// (which is always [`ARGV_ARG_MAX`] bytes long) and returns the number of
/// bytes before the terminating NUL (`0..ARGV_ARG_MAX`), or `Err(())` on error.
///
/// `mask_offset(offset)` masks an offset already proven `< ARGV_CAPACITY` with
/// `ARGV_CAPACITY - 1` (the eBPF caller supplies an inline-asm mask so LLVM
/// cannot drop the bound before older verifiers check the map pointer).
#[inline(always)]
pub fn capture_argv<P, FPtr, FStr, FMask>(
    buf: &mut [u8; ARGV_SCRATCH_CAPACITY],
    mut read_arg_ptr: FPtr,
    mut read_arg_str: FStr,
    mut mask_offset: FMask,
) -> ArgvCapture
where
    FPtr: FnMut(usize) -> Result<Option<P>, ()>,
    FStr: FnMut(P, &mut [u8]) -> Result<usize, ()>,
    FMask: FnMut(usize) -> usize,
{
    let mut offset: usize = 0;
    let mut count: u16 = 0;
    let mut truncated: u8 = 0;

    for index in 0..ARGV_MAX_ARGS {
        let Ok(arg_ptr) = read_arg_ptr(index) else {
            return ArgvCapture {
                len: offset as u16,
                count,
                truncated: 1,
            };
        };

        let Some(arg_ptr) = arg_ptr else {
            // Argv terminator: the whole vector fit.
            return ArgvCapture {
                len: offset as u16,
                count,
                truncated,
            };
        };

        if offset >= ARGV_CAPACITY {
            return ArgvCapture {
                len: offset as u16,
                count,
                truncated: 1,
            };
        }

        let base = mask_offset(offset);
        // SAFETY: `base <= ARGV_CAPACITY - 1` and `buf` has
        // `ARGV_CAPACITY + ARGV_ARG_MAX` bytes, so `base..base + ARGV_ARG_MAX`
        // is strictly in bounds without emitting a Rust bounds-check panic path.
        let dest =
            unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr().add(base), ARGV_ARG_MAX) };
        let Ok(written_len) = read_arg_str(arg_ptr, dest) else {
            return ArgvCapture {
                len: offset as u16,
                count,
                truncated: 1,
            };
        };

        // `bpf_probe_read_user_str` writes the NUL; keep it as the separator.
        let next_offset = base + written_len + 1;
        if next_offset > ARGV_CAPACITY {
            return ArgvCapture {
                len: offset as u16,
                count,
                truncated: 1,
            };
        }

        // `bpf_probe_read_user_str` silently truncates an over-long argument
        // to the buffer size, NUL included, so a full buffer means the
        // argument was cut. Preserve that fidelity signal on the event.
        if written_len >= ARGV_ARG_MAX - 1 {
            truncated = 1;
        }

        offset = next_offset;
        count += 1;
    }

    ArgvCapture {
        len: offset as u16,
        count,
        truncated: 1,
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::{string::String, vec::Vec};

    use super::*;

    /// Simulate `bpf_probe_read_user` + `bpf_probe_read_user_str_bytes` on a
    /// slice of argument byte strings.
    fn run_capture(args: &[&[u8]]) -> ([u8; ARGV_CAPACITY], ArgvCapture) {
        let mut scratch = [0xAAu8; ARGV_SCRATCH_CAPACITY];
        scratch[..ARGV_CAPACITY].fill(0);

        let result = capture_argv(
            &mut scratch,
            |index| Ok(args.get(index).copied()),
            |arg, dest| {
                // `bpf_probe_read_user_str` copies up to `dest.len() - 1` bytes
                // (stopping at any embedded NUL) and always writes a NUL terminator.
                let nul_pos = arg.iter().position(|&b| b == 0).unwrap_or(arg.len());
                let copy_len = nul_pos.min(dest.len() - 1);
                dest[..copy_len].copy_from_slice(&arg[..copy_len]);
                dest[copy_len] = 0;
                Ok(copy_len)
            },
            |offset| offset & (ARGV_CAPACITY - 1),
        );

        let mut out = [0u8; ARGV_CAPACITY];
        out.copy_from_slice(&scratch[..ARGV_CAPACITY]);
        (out, result)
    }

    fn decode(args: &[u8; ARGV_CAPACITY], capture: ArgvCapture) -> Vec<String> {
        let len = (capture.len as usize).min(args.len());
        if capture.count == 0 || len == 0 {
            return Vec::new();
        }
        args[..len]
            .split(|&b| b == 0)
            .take(usize::from(capture.count))
            .map(|seg| String::from_utf8_lossy(seg).into_owned())
            .collect()
    }

    #[test]
    fn empty_argv_is_complete() {
        let (buf, cap) = run_capture(&[]);
        assert_eq!(
            cap,
            ArgvCapture {
                len: 0,
                count: 0,
                truncated: 0,
            }
        );
        assert!(decode(&buf, cap).is_empty());
    }

    #[test]
    fn short_argv_preserves_entries_and_empty_arguments() {
        let (buf, cap) = run_capture(&[b"/bin/sh", b"-c id", b"", b"x"]);
        assert_eq!(
            cap,
            ArgvCapture {
                len: 8 + 6 + 1 + 2,
                count: 4,
                truncated: 0,
            }
        );
        assert_eq!(decode(&buf, cap), ["/bin/sh", "-c id", "", "x"]);
    }

    #[test]
    fn argv_past_128_bytes_does_not_overwrite_start() {
        // Regression test: masking with 383 (0x17f) cleared bit 128, so once
        // offset reached 128..255 subsequent writes wrapped back to 0..127 and
        // corrupted earlier arguments.
        let arg0 = b"/usr/local/bin/python3";
        let arg1 = "a".repeat(60);
        let arg2 = "b".repeat(60);
        let arg3 = "c".repeat(60);
        let arg4 = "d".repeat(60);
        let arg5 = "--final-flag";

        let input: [&[u8]; 6] = [
            arg0,
            arg1.as_bytes(),
            arg2.as_bytes(),
            arg3.as_bytes(),
            arg4.as_bytes(),
            arg5.as_bytes(),
        ];
        let expected_len: usize = input.iter().map(|a| a.len() + 1).sum();
        assert!(expected_len > 128 && expected_len < ARGV_CAPACITY);

        let (buf, cap) = run_capture(&input);
        assert_eq!(
            cap,
            ArgvCapture {
                len: expected_len as u16,
                count: 6,
                truncated: 0,
            }
        );
        assert_eq!(
            decode(&buf, cap),
            [
                "/usr/local/bin/python3",
                arg1.as_str(),
                arg2.as_str(),
                arg3.as_str(),
                arg4.as_str(),
                "--final-flag",
            ]
        );
    }

    #[test]
    fn offset_exactly_128_writes_at_128_not_0() {
        // First arg is 127 bytes + NUL = 128 bytes. Second arg starts at offset 128.
        let arg0 = "x".repeat(127);
        let arg1 = "second-arg";
        let (buf, cap) = run_capture(&[arg0.as_bytes(), arg1.as_bytes()]);
        assert_eq!(
            cap,
            ArgvCapture {
                len: (128 + arg1.len() + 1) as u16,
                count: 2,
                // Single argument hit ARGV_ARG_MAX - 1, so truncated is 1.
                truncated: 1,
            }
        );
        assert_eq!(decode(&buf, cap), [arg0.as_str(), arg1]);
    }

    #[test]
    fn argv_fitting_exact_capacity_is_not_truncated() {
        // 8 arguments of 63 bytes each => 8 * 64 = 512 == ARGV_CAPACITY.
        let owned: Vec<String> = (0..8)
            .map(|i| {
                let ch = (b'a' + i as u8) as char;
                std::iter::repeat_n(ch, 63).collect()
            })
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(|s| s.as_bytes()).collect();

        let (buf, cap) = run_capture(&refs);
        assert_eq!(
            cap,
            ArgvCapture {
                len: ARGV_CAPACITY as u16,
                count: 8,
                truncated: 0,
            }
        );
        assert_eq!(decode(&buf, cap), owned);
    }

    #[test]
    fn argv_exceeding_exact_capacity_by_one_arg_sets_truncated() {
        let mut owned: Vec<String> = (0..8)
            .map(|i| {
                let ch = (b'a' + i as u8) as char;
                std::iter::repeat_n(ch, 63).collect()
            })
            .collect();
        let expected = owned.clone();
        owned.push(String::from("extra"));
        let refs: Vec<&[u8]> = owned.iter().map(|s| s.as_bytes()).collect();

        let (buf, cap) = run_capture(&refs);
        assert_eq!(
            cap,
            ArgvCapture {
                len: ARGV_CAPACITY as u16,
                count: 8,
                truncated: 1,
            }
        );
        assert_eq!(decode(&buf, cap), expected);
    }

    #[test]
    fn overflowing_argument_drops_partial_and_preserves_prior_args() {
        // 8 arguments of 62 bytes each => 8 * 63 = 504 bytes.
        // 9th argument is 20 bytes (+ NUL = 21 => 525 > 512), so it overflows
        // into the slack area and must be dropped without corrupting args[..504].
        let mut owned: Vec<String> = (0..8)
            .map(|i| {
                let ch = (b'a' + i as u8) as char;
                std::iter::repeat_n(ch, 62).collect()
            })
            .collect();
        let expected = owned.clone();
        owned.push("Z".repeat(20));
        let refs: Vec<&[u8]> = owned.iter().map(|s| s.as_bytes()).collect();

        let (buf, cap) = run_capture(&refs);
        assert_eq!(
            cap,
            ArgvCapture {
                len: 504,
                count: 8,
                truncated: 1,
            }
        );
        assert_eq!(decode(&buf, cap), expected);
    }

    #[test]
    fn empty_argument_at_last_capacity_byte_fits() {
        // 7 * 64 + 63 = 511 bytes, then one empty arg "" (+ NUL = 1 => 512).
        let mut owned: Vec<String> = (0..7).map(|_| "a".repeat(63)).collect();
        owned.push("b".repeat(62));
        owned.push(String::new());
        let refs: Vec<&[u8]> = owned.iter().map(|s| s.as_bytes()).collect();

        let (buf, cap) = run_capture(&refs);
        assert_eq!(
            cap,
            ArgvCapture {
                len: ARGV_CAPACITY as u16,
                count: 9,
                truncated: 0,
            }
        );
        assert_eq!(decode(&buf, cap), owned);
    }

    #[test]
    fn overlong_single_argument_truncates_to_arg_max_and_continues() {
        let long_arg = "m".repeat(200);
        let tail = "after-long";
        let (buf, cap) = run_capture(&[long_arg.as_bytes(), tail.as_bytes()]);
        assert_eq!(
            cap,
            ArgvCapture {
                len: (ARGV_ARG_MAX + tail.len() + 1) as u16,
                count: 2,
                truncated: 1,
            }
        );
        assert_eq!(
            decode(&buf, cap),
            ["m".repeat(ARGV_ARG_MAX - 1), String::from(tail)]
        );
    }

    #[test]
    fn max_args_limit_sets_truncated() {
        let owned: Vec<String> = (0..ARGV_MAX_ARGS + 2)
            .map(|i| std::format!("a{i}"))
            .collect();
        let refs: Vec<&[u8]> = owned.iter().map(|s| s.as_bytes()).collect();

        let (buf, cap) = run_capture(&refs);
        let expected = &owned[..ARGV_MAX_ARGS];
        let expected_len: usize = expected.iter().map(|s| s.len() + 1).sum();
        assert_eq!(
            cap,
            ArgvCapture {
                len: expected_len as u16,
                count: ARGV_MAX_ARGS as u16,
                truncated: 1,
            }
        );
        assert_eq!(decode(&buf, cap), expected);
    }

    #[test]
    fn read_error_mid_walk_preserves_captured_prefix_and_flags_truncated() {
        let mut scratch = [0u8; ARGV_SCRATCH_CAPACITY];
        let cap = capture_argv(
            &mut scratch,
            |index| match index {
                0 => Ok(Some(b"ok".as_slice())),
                _ => Err(()),
            },
            |arg, dest| {
                dest[..arg.len()].copy_from_slice(arg);
                dest[arg.len()] = 0;
                Ok(arg.len())
            },
            |offset| offset & (ARGV_CAPACITY - 1),
        );
        let mut out = [0u8; ARGV_CAPACITY];
        out.copy_from_slice(&scratch[..ARGV_CAPACITY]);
        assert_eq!(
            cap,
            ArgvCapture {
                len: 3,
                count: 1,
                truncated: 1,
            }
        );
        assert_eq!(decode(&out, cap), ["ok"]);
    }
}
