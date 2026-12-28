#!/usr/bin/env bash
# Run the root-gated live Linux eBPF tests that are #[ignore]d for plain `cargo test`.
#
# Build as the invoking user, then run the test executables under sudo so the
# target directory never ends up root-owned. Needs the eBPF object in
# ebpf/rustinel-ebpf.o, root via sudo, kernel BTF, tracefs, and docker.
#
# RUSTINEL_LIVE_SUDO overrides the privilege wrapper; set it to an empty string
# when already running as root.
set -euo pipefail

read -ra sudo_cmd <<<"${RUSTINEL_LIVE_SUDO-sudo -E}"

cd "$(dirname "$0")/.."

cargo build --locked --example memory_target
declare -A bins
while read -r name executable; do
  bins[$name]=$executable
done < <(
  cargo test --locked --no-run --message-format=json \
    --test linux_task_identity --test linux_socket_tuple \
    --test linux_file_paths --test linux_container_context \
    --test linux_ebpf_hardening --test linux_module_load --test linux_links \
    --test linux_process_access --test linux_self_injection \
    --test linux_namespaces |
    jq -r 'select(.reason == "compiler-artifact" and .target.kind == ["test"] and .executable != null) | "\(.target.name) \(.executable)"'
)

run() {
  local target=$1
  shift
  echo "::group::$target $*"
  "${sudo_cmd[@]}" "${bins[$target]}" --ignored --exact --test-threads=1 "$@"
  echo "::endgroup::"
}

run linux_task_identity live_task_identity_matches_proc
run linux_task_identity live_exec_argv_handles_long_and_over_capacity_vectors
run linux_task_identity live_ebpf_process_reaches_yara_memory_scan
run linux_socket_tuple live_tuple_and_connection_churn
run linux_socket_tuple live_listen_udp_and_raw_sockets
run linux_file_paths bare_read_only_reuse_cannot_consume_an_old_directory_index_entry
run linux_file_paths chrooted_unshare_file_events_report_host_paths
run linux_container_context live_container_context_reaches_sigma
run linux_ebpf_hardening live_maps_are_frozen_and_offset_tables_read_only
run linux_ebpf_hardening live_access_to_the_agent_raises_alerts
run linux_module_load live_module_loads_name_their_source
run linux_links live_links_name_their_target_and_unnamed_files_are_creates
run linux_links live_links_report_the_paths_the_kernel_found
run linux_links live_renamed_symbolic_links_keep_their_target
run linux_process_access live_process_access_names_the_operation_once
run linux_process_access live_refused_process_access_is_reported_once
run linux_ebpf_hardening live_refused_access_to_the_agent_raises_an_alert
run linux_self_injection live_memory_made_executable_is_reported_once_per_kind
run linux_namespaces live_setns_names_the_host_and_repeats_are_dropped
run linux_namespaces live_new_namespaces_are_reported_for_clone_and_unshare
run linux_namespaces live_escape_from_a_container_is_reported_with_its_id
run linux_namespaces live_calls_blocked_by_seccomp_are_reported
if [[ $(uname -m) == x86_64 ]]; then
  run linux_namespaces live_32_bit_calls_are_reported
fi

# A tmpfs over /sys/kernel/btf in a private mount namespace hides kernel BTF
# from the test only; the host and later steps keep seeing it.
run_without_btf() {
  local target=$1
  shift
  echo "::group::$target (BTF hidden) $*"
  "${sudo_cmd[@]}" unshare --mount --propagation private bash -c '
    mount -t tmpfs none /sys/kernel/btf
    exec "$@"
  ' _ "${bins[$target]}" --ignored --exact --test-threads=1 "$@"
  echo "::endgroup::"
}

run_without_btf linux_task_identity live_without_btf_keeps_base_telemetry
run_without_btf linux_socket_tuple live_without_socket_btf_uses_syscall_fallback
