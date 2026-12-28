//! Rustinel eBPF programs — Linux sensor kernel side.
//!
//! This crate is compiled for the `bpfel-unknown-none` target (BPF little-endian,
//! no OS) and produces an ELF object containing all eBPF programs for the
//! Linux MVP sensor:
//!
//! | Program               | Hook                        | Purpose         |
//! |-----------------------|-----------------------------|-----------------|
//! | `handle_exec`         | `sched/sched_process_exec`  | Event 1         |
//! | `handle_fork`         | `sched/sched_process_fork`  | inherit image   |
//! | `handle_exit`         | `sched/sched_process_exit`  | cache cleanup   |
//! | `handle_execve`       | `syscalls/sys_enter_execve` | capture argv    |
//! | `handle_execveat`     | `syscalls/sys_enter_execveat`| capture argv   |
//! | `handle_clone*`       | `syscalls/sys_enter_clone*` | capture flags   |
//! | `handle_process_*fork`| `syscalls/sys_enter_*fork`  | capture flags   |
//! | `handle_connect`      | `syscalls/sys_enter_connect`| queue Event 3   |
//! | `handle_connect_exit` | `syscalls/sys_exit_connect` | emit Event 3    |
//! | `handle_open*`        | `sys_enter_open/openat/openat2` | queue file event |
//! | `handle_creat`        | `syscalls/sys_enter_creat`  | queue Event 11 |
//! | `handle_open*_exit`   | `sys_exit_open/openat/openat2` | emit file event |
//! | `handle_unlink*`      | `sys_enter_unlink/unlinkat` | queue Event 23 |
//! | `handle_unlink*_exit` | `sys_exit_unlink/unlinkat`  | emit Event 23 |
//! | `handle_rename*`      | `sys_enter_rename/renameat/renameat2` | queue rename |
//! | `handle_rename*_exit` | `sys_exit_rename/renameat/renameat2` | emit rename |
//! | `handle_link*`        | `sys_enter_link/linkat`               | queue hard link |
//! | `handle_link*_exit`   | `sys_exit_link/linkat`                | emit hard link |
//! | `handle_symlink*`     | `sys_enter_symlink/symlinkat`         | queue symbolic link |
//! | `handle_symlink*_exit`| `sys_exit_symlink/symlinkat`          | emit symbolic link |
//! | `handle_mkdir*`       | `sys_enter_mkdir/mkdirat` | queue directory create |
//! | `handle_mkdir*_exit`  | `sys_exit_mkdir/mkdirat` | emit directory create |
//! | `handle_rmdir`        | `syscalls/sys_enter_rmdir`  | queue directory delete |
//! | `handle_rmdir_exit`   | `syscalls/sys_exit_rmdir`   | emit directory delete |
//! | `handle_sendto`       | `syscalls/sys_enter_sendto`  | emit DNS query |
//! | `handle_sendmsg`      | `syscalls/sys_enter_sendmsg` | emit DNS query |
//! | `handle_sendmmsg`     | `syscalls/sys_enter_sendmmsg`| emit DNS query |
//! | `handle_dns_write`    | `fentry/ksys_write`          | emit DNS query |
//! | `handle_dns_connect`  | `syscalls/sys_enter_connect` | track DNS socket |
//! | `handle_dns_recvfrom*`| `sys_enter/exit_recvfrom`    | emit DNS response |
//! | `handle_dns_recvmsg*` | `sys_enter/exit_recvmsg`     | emit DNS response |
//! | `handle_dns_recvmmsg*`| `sys_enter/exit_recvmmsg`    | emit DNS response |
//! | `handle_dns_read`     | `fexit/ksys_read`            | emit DNS response |
//! | `handle_bpf_request`  | `kprobe/security_bpf`        | agent access   |
//! | `handle_ptrace_access`| `kprobe/security_ptrace_access_check` | process access, emit Event 10 |
//! | `handle_ptrace_check` | `kprobe/__ptrace_may_access` | refused access, see `refused_access.rs` |
//! | `handle_ptrace_request`, `handle_process_vm_*`, `handle_pidfd_getfd`, `handle_mem_open`, `handle_proc_mem_open` | see `process_access.rs` | name the access |
//! | `handle_exec_change`, `handle_exec_map` | see `self_injection.rs` | emit Event 25 |
//! | `handle_setns`, `handle_unshare`, `handle_ia32_*` | see `namespace.rs` | namespace change |
//! | `handle_module_*`     | `module/module_load`, kprobes | emit Event 6 |
//!
//! Requirements: Linux 5.8+; runtime BTF enables task identity fields.

#![no_std]
#![no_main]
#![allow(internal_features)]
#![feature(asm_experimental_arch, core_intrinsics)]

pub mod activity;
pub mod agent_access;
pub mod dns;
pub mod events;
pub mod exec_file;
pub mod file;
pub mod module_load;
pub mod namespace;
pub mod network;
pub mod process;
pub mod process_access;
pub mod refused_access;
pub mod self_injection;
pub mod socket_tuple;
pub mod task_identity;
pub mod telemetry;

// The ABI shared with the userspace loader lives in `rustinel-ebpf-common`.
pub use rustinel_ebpf_common::{
    agent_access_abi, exec_file_abi, file_identity_abi, module_load_abi, namespace_abi,
    process_access_abi, self_injection_abi, socket_tuple_abi, task_identity_abi,
};

/// Explicit eBPF ELF license string passed to the Linux kernel verifier.
///
/// Matches the `MIT OR GPL-2.0-only` dual license declared in `ebpf/Cargo.toml`
/// and satisfies the kernel's GPL-compatible license requirement for helpers
/// such as `bpf_probe_read_kernel`.
#[used]
#[no_mangle]
#[link_section = "license"]
pub static _license: [u8; 13] = *b"Dual MIT/GPL\0";

/// Ring-buffer and loader-global ABI implemented by this object.
///
/// Userspace reads this ELF symbol before asking the kernel to load any
/// program. Keep it in sync with `LINUX_EBPF_ABI_VERSION` in the loader.
#[used]
#[no_mangle]
pub static RUSTINEL_ABI_VERSION: u32 = 19;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
