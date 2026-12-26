#!/usr/bin/env python3
"""Load Rustinel's embedded eBPF object and exercise every event family."""

import argparse
import hashlib
import json
import os
import re
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time

from fixtures.linux_file_coverage import activity


STARTUP_TIMEOUT = 30
SHUTDOWN_TIMEOUT = 30
EVENT_TIMEOUT = 15
WHOAMI_RULE = "Example - Whoami Execution (Linux)"
# Warnings after which the agent keeps running with a feature or hook missing.
# Each one is a regression on a kernel where the feature is expected to work.
DEGRADATION_MESSAGES = (
    "eBPF hook failed to attach",
    "eBPF hook is unavailable",
    "eBPF hook may miss syscalls on some CPUs",
    "kernel socket tuple unavailable",
    "kernel file identity unavailable",
    "executed file path unavailable",
    "DNS over read/write is not captured",
    "kernel process identity field disabled",
)
PROGRAM_FIELD = re.compile(r'\bprogram="?([A-Za-z0-9_]+)')
DIAGNOSTIC_FIELD = re.compile(r'\bdiagnostic="?([A-Za-z0-9_.:\-]+)')
MAP_FREEZE_SUMMARY = re.compile(r"eBPF maps frozen frozen=(\d+) failed=(\d+)")
MAP_FREEZE_FAILURE = "eBPF map left writable through bpf(2)"


def toml_string(path):
    return json.dumps(str(path))


def read_logs(logs_dir):
    chunks = []
    for path in sorted(logs_dir.glob("rustinel.log*")):
        chunks.append(path.read_text(encoding="utf-8", errors="replace"))
    return "\n".join(chunks)


def wait_for_startup(process, logs_dir):
    deadline = time.monotonic() + STARTUP_TIMEOUT
    while time.monotonic() < deadline:
        logs = read_logs(logs_dir)
        if "eBPF tracepoints attached" in logs:
            return
        if process.poll() is not None:
            raise AssertionError(f"agent exited during startup ({process.returncode})")
        time.sleep(0.1)
    raise AssertionError(
        f"agent did not attach its eBPF tracepoints within {STARTUP_TIMEOUT}s"
    )


def stop_agent(process):
    if process.poll() is None:
        process.send_signal(signal.SIGINT)
    try:
        returncode = process.wait(timeout=SHUTDOWN_TIMEOUT)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise AssertionError("agent did not stop after SIGINT")
    if returncode != 0:
        raise AssertionError(f"agent exited {returncode}")


def verify_embedded_object(binary, ebpf_object, artifacts_dir):
    expected = ebpf_object.read_bytes()
    executable = binary.read_bytes()
    offset = executable.find(expected)
    if offset < 0:
        raise AssertionError(
            f"{binary} does not contain the downloaded eBPF object {ebpf_object}"
        )

    expected_hash = hashlib.sha256(expected).hexdigest()
    embedded_hash = hashlib.sha256(executable[offset : offset + len(expected)]).hexdigest()
    if embedded_hash != expected_hash:
        raise AssertionError(
            f"embedded eBPF hash {embedded_hash} does not match artifact {expected_hash}"
        )
    (artifacts_dir / "ebpf-object.sha256").write_text(
        f"{expected_hash}  {ebpf_object.name}\n", encoding="utf-8"
    )
    print(f"embedded eBPF object matches artifact: {expected_hash}")


def write_config(config, rules_dir, logs_dir):
    config.write_text(
        "[scanner]\n"
        "sigma_enabled = true\n"
        f"sigma_rules_path = {toml_string(rules_dir)}\n"
        "yara_enabled = false\n"
        "\n[ioc]\n"
        "enabled = false\n"
        "\n[reload]\n"
        "enabled = false\n"
        "\n[dedup]\n"
        "enabled = false\n"
        "\n[logging]\n"
        'level = "info"\n'
        f"directory = {toml_string(logs_dir)}\n"
        'filename = "rustinel.log"\n'
        "console_output = false\n"
        "\n[alerts]\n"
        f"directory = {toml_string(logs_dir)}\n"
        'filename = "alerts.json"\n'
        "\n[telemetry]\n"
        "enabled = true\n"
        "snapshot_interval_secs = 1\n",
        encoding="utf-8",
    )


def generate_events(run_dir):
    subprocess.run(["whoami"], check=True, stdout=subprocess.DEVNULL)

    file_dir = run_dir / "file-events"
    file_dir.mkdir()
    original = file_dir / "created"
    renamed = file_dir / "renamed"
    subprocess.run(["touch", str(original)], check=True)
    subprocess.run(["mv", str(original), str(renamed)], check=True)
    subprocess.run(["rm", str(renamed)], check=True)

    subprocess.run(
        ["curl", "-sS", "--max-time", "15", "https://example.com", "-o", "/dev/null"],
        check=True,
    )


def wait_for_event_families(logs_dir):
    telemetry_path = logs_dir / "telemetry.json"
    deadline = time.monotonic() + EVENT_TIMEOUT
    last_counts = {}
    while time.monotonic() < deadline:
        if telemetry_path.exists():
            try:
                telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
                families = telemetry.get("linux_ebpf", {}).get("families", [])
                last_counts = {
                    family.get("ring"): family.get("canonical_emitted", 0)
                    for family in families
                }
                expected = ("process", "file", "network", "dns")
                if all(last_counts.get(name, 0) > 0 for name in expected):
                    return
            except (json.JSONDecodeError, OSError):
                pass
        time.sleep(0.2)
    raise AssertionError(
        f"not every eBPF family emitted a canonical event within {EVENT_TIMEOUT}s: {last_counts}"
    )


def find_degradations(logs):
    """Return the set of "message|subject" signatures for degraded features."""
    found = set()
    for line in logs.splitlines():
        for message in DEGRADATION_MESSAGES:
            if message not in line:
                continue
            match = PROGRAM_FIELD.search(line) or DIAGNOSTIC_FIELD.search(line)
            found.add(f"{message}|{match.group(1) if match else ''}")
    return found


def read_expected_degradations(path):
    if path is None:
        return set()
    return {
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }


def assert_degradations(logs, expected, run_dir):
    found = find_degradations(logs)
    (run_dir / "degradations.txt").write_text(
        "".join(f"{entry}\n" for entry in sorted(found)), encoding="utf-8"
    )
    unexpected = sorted(found - expected)
    assert not unexpected, f"unexpected degraded eBPF hooks: {unexpected}"
    missing = sorted(expected - found)
    if missing:
        print(f"note: expected degradations no longer reported: {missing}")


def assert_maps_frozen(logs):
    """The agent only warns when a freeze fails, so check that all succeeded."""
    failures = [line for line in logs.splitlines() if MAP_FREEZE_FAILURE in line]
    summary = MAP_FREEZE_SUMMARY.search(logs)
    assert summary, "agent did not report freezing its eBPF maps"
    frozen, failed = map(int, summary.groups())
    assert failed == 0 and not failures, f"{failed} eBPF maps not frozen: {failures}"
    assert frozen > 0, "agent froze no eBPF maps"
    print(f"eBPF maps frozen: {frozen}")


def assert_activity_capability(ebpf, feature_name, sample_kind, supported):
    feature = next(
        (feature for feature in ebpf.get("features", []) if feature["feature"] == feature_name),
        None,
    )
    assert feature is not None, f"missing capability report for {feature_name}"
    assert feature["active"] == supported, feature
    sample_kinds = {sample["kind"] for sample in ebpf.get("activity", [])}
    assert (sample_kind in sample_kinds) == supported, sample_kinds
    if not supported:
        assert feature.get("unavailable_hooks"), feature
    print(f"{feature_name}: {'active' if supported else 'prerequisites unavailable'}")


def tracepoint_format(category, name):
    for mount in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        event = Path(mount) / "events" / category / name
        if (event / "id").exists():
            return (event / "format").read_text(encoding="utf-8")
    return ""


def io_uring_submission_available():
    for name in ("io_uring_submit_req", "io_uring_submit_sqe"):
        layout = tracepoint_format("io_uring", name)
        if layout:
            return re.search(r"\bsq_thread;\s*offset:\d+;\s*size:1;", layout) is not None
    return False


def ia32_file_activity_available():
    if os.uname().machine != "x86_64" or not Path("/sys/kernel/btf/vmlinux").is_file():
        return False
    layout = tracepoint_format("raw_syscalls", "sys_exit")
    if not all(re.search(rf"\b{field};\s*offset:\d+;\s*size:8;", layout) for field in ("id", "ret")):
        return False
    with Path("/proc/kallsyms").open(encoding="utf-8") as symbols:
        return any(line.rstrip().endswith(" __ia32_sys_openat") for line in symbols)


def assert_results(logs_dir, expected_degradations, run_dir):
    telemetry_path = logs_dir / "telemetry.json"
    telemetry = json.loads(telemetry_path.read_text(encoding="utf-8"))
    families = {
        family["ring"]: family["canonical_emitted"]
        for family in telemetry["linux_ebpf"]["families"]
    }
    for name in ("process", "file", "network", "dns"):
        assert families.get(name, 0) > 0, (name, families)
    assert_activity_capability(
        telemetry["linux_ebpf"], "io_uring_activity", "io_uring_submissions",
        io_uring_submission_available(),
    )
    assert_activity_capability(
        telemetry["linux_ebpf"], "ia32_file_activity", "ia32_file_syscalls",
        ia32_file_activity_available(),
    )

    alerts = []
    for path in sorted(logs_dir.glob("alerts.json*")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                alerts.append(json.loads(line))
    assert any(alert.get("rule.name") == WHOAMI_RULE for alert in alerts), alerts

    logs = read_logs(logs_dir)
    assert "eBPF tracepoints attached" in logs
    forbidden = ("eBPF sensor failed to start", "eBPF object load failed")
    assert not any(message in logs for message in forbidden), logs
    assert_degradations(logs, expected_degradations, run_dir)
    assert_maps_frozen(logs)
    print(f"eBPF load smoke passed: {families}")


def write_doctor_output(binary, config, run_dir):
    result = subprocess.run(
        [str(binary), "--config", str(config), "doctor", "--json"],
        cwd=run_dir,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    (run_dir / "doctor.json").write_text(result.stdout, encoding="utf-8")
    (run_dir / "doctor.stderr.log").write_text(result.stderr, encoding="utf-8")


def make_artifacts_readable(root):
    for path in [root, *root.rglob("*")]:
        try:
            mode = path.stat().st_mode
            if path.is_dir():
                path.chmod(mode | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
            else:
                path.chmod(mode | stat.S_IRGRP | stat.S_IROTH)
        except OSError:
            pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--ebpf-object", type=Path, required=True)
    parser.add_argument("--rules-dir", type=Path, required=True)
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--fio", type=Path, help="fio executable for live activity counts")
    parser.add_argument("--busybox-i386", type=Path, help="static i386 BusyBox for live activity counts")
    parser.add_argument(
        "--expected-degradations",
        type=Path,
        help="file of 'message|program' lines for hooks this kernel may degrade; "
        "any other degradation fails the run (default: none allowed)",
    )
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("the eBPF load smoke test only supports Linux")
    if bool(args.fio) != bool(args.busybox_i386):
        parser.error("--fio and --busybox-i386 must be provided together")

    binary = args.binary.resolve()
    ebpf_object = args.ebpf_object.resolve()
    rules_dir = args.rules_dir.resolve()
    artifacts_dir = args.artifacts_dir.resolve()
    run_dir = artifacts_dir / f"run-{int(time.time())}-{os.getpid()}"
    logs_dir = run_dir / "logs"
    logs_dir.mkdir(parents=True)
    config = run_dir / "config.toml"
    stdout_path = run_dir / "agent.stdout.log"
    stderr_path = run_dir / "agent.stderr.log"
    process = None

    try:
        expected_degradations = read_expected_degradations(args.expected_degradations)
        write_config(config, rules_dir, logs_dir)
        verify_embedded_object(binary, ebpf_object, run_dir)
        with stdout_path.open("w", encoding="utf-8") as stdout, stderr_path.open(
            "w", encoding="utf-8"
        ) as stderr:
            process = subprocess.Popen(
                [str(binary), "--config", str(config), "run", "--no-console"],
                cwd=run_dir,
                stdout=stdout,
                stderr=stderr,
                text=True,
            )
            wait_for_startup(process, logs_dir)
            generate_events(run_dir)
            wait_for_event_families(logs_dir)
            if args.fio:
                activity.check(args.fio.resolve(), args.busybox_i386.resolve(), logs_dir, run_dir)
            stop_agent(process)
        assert_results(logs_dir, expected_degradations, run_dir)
    except BaseException:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait()
        write_doctor_output(binary, config, run_dir)
        raise
    finally:
        make_artifacts_readable(artifacts_dir)


if __name__ == "__main__":
    main()
