//! Ptrace-level access the kernel refuses before it asks a security module.
//!
//! | Program                         | Hook                             |
//! |---------------------------------|----------------------------------|
//! | `handle_ptrace_check`           | `kprobe/__ptrace_may_access`     |
//! | `handle_ptrace_check_exit`      | `kretprobe/__ptrace_may_access`  |
//! | `handle_ptrace_check_bool_exit` | `kretprobe/ptrace_may_access`    |
//!
//! The kernel compares user IDs, capabilities and the target's dumpable flag
//! first, and calls `security_ptrace_access_check` only when those allow the
//! access. The probes on that hook, in `process_access.rs`, report every
//! attempt that reaches it, and take the check off `PTRACE_CHECKS`. What is
//! still there when the check returns was refused before, and is reported here.
//! So an attempt is reported once, and allowed access never depends on these
//! probes.
//!
//! `__ptrace_may_access` is `static`. It has had this name and signature since
//! 2.6.27, but a compiler may inline it. Without its symbol the loader attaches
//! to `ptrace_may_access`, which calls it for everything except `ptrace(2)`
//! itself: refused attaches are missing then.
//!
//! Both also run for every read-mode check, such as those of `ps`, which are
//! dropped by their mode.

use aya_ebpf::{
    helpers::bpf_get_current_pid_tgid,
    macros::{kprobe, kretprobe, map},
    maps::LruHashMap,
    programs::{ProbeContext, RetProbeContext},
};

use crate::agent_access::other_than_agent;
use crate::process_access_abi::PTRACE_MODE_ATTACH;

const EPERM: i32 = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct Check {
    /// The target's `task_struct`. The caller holds a reference to it until
    /// the check has returned.
    task: u64,
    mode: u32,
    _pad: u32,
}

/// Attach-mode checks that no security module has been asked about, by thread.
/// LRU so an entry whose return probe was missed is evicted.
#[map]
static PTRACE_CHECKS: LruHashMap<u64, Check> = LruHashMap::with_max_entries(1024, 0);

#[kprobe]
pub fn handle_ptrace_check(ctx: ProbeContext) -> u32 {
    unsafe { try_check(&ctx) }.unwrap_or(0)
}

/// Returns 0, or a negative errno.
#[kretprobe]
pub fn handle_ptrace_check_exit(ctx: RetProbeContext) -> u32 {
    unsafe { try_checked(ctx.ret::<u64>() as i32) }.unwrap_or(0)
}

/// Returns `bool`, with the rest of the register not defined. Every refusal
/// before the security modules is `EPERM`.
#[kretprobe]
pub fn handle_ptrace_check_bool_exit(ctx: RetProbeContext) -> u32 {
    let allowed = ctx.ret::<u64>() as u8 != 0;
    unsafe { try_checked(if allowed { 0 } else { -EPERM }) }.unwrap_or(0)
}

/// Drop this thread's check: the security modules are asked about it, so the
/// probes on their hook report it.
#[inline(always)]
pub fn forget_check() {
    let _ = PTRACE_CHECKS.remove(&bpf_get_current_pid_tgid());
}

#[inline(always)]
unsafe fn try_check(ctx: &ProbeContext) -> Option<u32> {
    other_than_agent()?;
    let mode: u32 = ctx.arg(1)?;
    if mode & PTRACE_MODE_ATTACH == 0 {
        // An entry left by a missed return probe must not answer for this one.
        forget_check();
        return None;
    }
    let check = Check {
        task: ctx.arg(0)?,
        mode,
        _pad: 0,
    };
    PTRACE_CHECKS
        .insert(&bpf_get_current_pid_tgid(), &check, 0)
        .ok()?;
    Some(0)
}

#[inline(always)]
unsafe fn try_checked(ret: i32) -> Option<u32> {
    other_than_agent()?;
    let thread = bpf_get_current_pid_tgid();
    let check = *PTRACE_CHECKS.get(&thread)?;
    let _ = PTRACE_CHECKS.remove(&thread);
    if ret == 0 {
        return None;
    }
    crate::process_access::submit_refused(check.task, check.mode, ret)
}
