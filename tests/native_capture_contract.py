#!/usr/bin/env python3
"""Release-gating checks against the real Linux, Windows, and macOS capture sensors."""

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid


STARTUP_TIMEOUT = 30
SHUTDOWN_TIMEOUT = 30
READINESS_LINE = "Start the activity you want to record, then press Ctrl+C to finish."


def stderr_text(process):
    process.rustinel_stderr_thread.join(timeout=5)
    return "".join(process.rustinel_stderr_lines)


def start_capture(binary, root, payload):
    config = root / "config.toml"
    logs = json.dumps(str(root / "logs"))
    captures = json.dumps(str(root / "captures"))
    config.write_text(
        f'[logging]\nlevel = "warn"\ndirectory = {logs}\nfilename = "rustinel.log"\n'
        f"\n[capture]\ndirectory = {captures}\n",
        encoding="utf-8",
    )
    creationflags = 0
    if sys.platform == "win32":
        creationflags = subprocess.CREATE_NEW_PROCESS_GROUP
    process = subprocess.Popen(
        [str(binary), "capture", "--config", str(config), "--output", str(payload)],
        cwd=root,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=creationflags,
    )
    ready = threading.Event()
    stderr_lines = []

    def read_stderr():
        for line in process.stderr:
            stderr_lines.append(line)
            if line.rstrip() == READINESS_LINE:
                ready.set()

    stderr_thread = threading.Thread(target=read_stderr, name="capture-stderr", daemon=True)
    stderr_thread.start()
    process.rustinel_stderr_lines = stderr_lines
    process.rustinel_stderr_thread = stderr_thread
    manifest = payload.with_suffix(".manifest.json")
    try:
        deadline = time.monotonic() + STARTUP_TIMEOUT
        while not ready.wait(timeout=0.1):
            if process.poll() is not None:
                raise AssertionError(
                    f"capture exited during startup ({process.returncode})\n"
                    f"{stderr_text(process)}"
                )
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"capture did not report readiness within {STARTUP_TIMEOUT}s"
                )
        if not manifest.exists():
            raise AssertionError(
                f"capture reported readiness without creating {manifest}"
            )
    except BaseException:
        if process.poll() is None:
            process.kill()
        process.wait()
        raise AssertionError(
            f"capture failed during startup (exit {process.returncode})\n"
            f"{stderr_text(process)}"
        )
    return process, manifest


def stop_capture(process):
    if sys.platform == "win32":
        process.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        process.send_signal(signal.SIGTERM)
    try:
        process.wait(timeout=SHUTDOWN_TIMEOUT)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise AssertionError(f"capture did not stop after shutdown signal\n{stderr_text(process)}")
    stderr = stderr_text(process)
    if process.returncode != 0:
        raise AssertionError(f"capture exited {process.returncode}\n{stderr}")


def process_event(events, pid):
    matches = [
        event
        for event in events
        if event.get("category") == "Process"
        and event.get("fields", {}).get("ProcessId") == str(pid)
    ]
    if not matches:
        observed = [
            (
                event.get("fields", {}).get("ProcessId"),
                event.get("fields", {}).get("Image"),
            )
            for event in events
            if event.get("category") == "Process"
        ][-40:]
        raise AssertionError(
            f"no captured process creation for PID {pid}; recent process events: {observed}"
        )
    return matches[-1]


def spawn_descriptor(descriptor):
    """Execute an open file through its descriptor path, which names no program."""
    pid = os.fork()
    if pid == 0:
        try:
            os.execv(f"/proc/self/fd/{descriptor}", ["sleep", "0"])
        finally:
            os._exit(127)
    return pid


def run_executed_file_cases(events_expected, root):
    """Executions whose invoked path is not the file the kernel runs.

    Only the exec matters: a multicall `sleep` may refuse the name it is given.
    """
    sleep = Path(shutil.which("sleep") or "/usr/bin/sleep").resolve()
    memfd = os.memfd_create("rustinel-contract", 0)
    os.write(memfd, sleep.read_bytes())

    removed = root / "removed"
    shutil.copy(sleep, removed)
    removed.chmod(0o755)
    unlinked = os.open(removed, os.O_RDONLY)
    removed.unlink()

    script = root / "probe.sh"
    script.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    script.chmod(0o755)

    children = {}
    for name, descriptor, image in (
        ("memfd", memfd, "memfd:rustinel-contract"),
        ("unlinked", unlinked, str(removed)),
    ):
        os.set_inheritable(descriptor, True)
        children[name] = (spawn_descriptor(descriptor), image, f"/proc/self/fd/{descriptor}")
    process = subprocess.Popen([str(script)])
    children["script"] = (process.pid, str(Path("/bin/sh").resolve()), str(script))
    events_expected["executed"] = children

    for name in ("memfd", "unlinked"):
        _, status = os.waitpid(children[name][0], 0)
        assert os.waitstatus_to_exitcode(status) != 127, f"{name} fixture did not exec"
    assert process.wait(timeout=10) == 0, "script fixture failed"
    os.close(memfd)
    os.close(unlinked)


def run_linux_cases(events_expected, root):
    # Keep the utility name: multicall coreutils can reject renamed invocations.
    sleep = Path(shutil.which("sleep") or "/usr/bin/sleep").absolute()
    absolute_cwd = Path.cwd().resolve()
    absolute = subprocess.Popen([str(sleep), "3"])

    # Leave the symlink alive until assertions resolve captured relative paths.
    relative_cwd = root / "relative"
    relative_cwd.mkdir()
    relative_probe = relative_cwd / "sleep"
    relative_probe.symlink_to(sleep)
    relative = subprocess.Popen(["./sleep", "3"], cwd=relative_cwd)

    read_fd, write_fd = os.pipe()
    worker = os.fork()
    if worker == 0:
        os.close(read_fd)
        grandchild = os.fork()
        if grandchild == 0:
            os.close(write_fd)
            os.execl(str(sleep), str(sleep), "3")
        os.write(write_fd, str(grandchild).encode("ascii"))
        os.close(write_fd)
        _, status = os.waitpid(grandchild, 0)
        code = os.waitstatus_to_exitcode(status)
        os._exit(code if code >= 0 else 1)

    os.close(write_fd)
    grandchild = int(os.read(read_fd, 32).decode("ascii"))
    os.close(read_fd)
    events_expected.update(
        {
            "absolute": (absolute.pid, sleep.resolve(), absolute_cwd),
            "relative": (relative.pid, sleep.resolve(), relative_cwd.resolve()),
            "fork": (grandchild, worker, Path(sys.executable).resolve()),
        }
    )
    assert absolute.wait(timeout=10) == 0, "absolute sleep fixture failed"
    assert relative.wait(timeout=10) == 0, "relative sleep fixture failed"
    _, status = os.waitpid(worker, 0)
    assert os.waitstatus_to_exitcode(status) == 0, "fork sleep fixture failed"


def assert_linux(events, expected):
    for name in ("absolute", "relative"):
        pid, image, cwd = expected[name]
        event = process_event(events, pid)
        fields = event["fields"]
        assert Path(fields["CurrentDirectory"]).resolve() == cwd, (name, event)
        # The executed file, already resolved: no symlink and no relative part.
        assert fields["Image"] == str(image), (name, event)
        assert (cwd / fields["ExecPath"]).resolve(strict=True) == image, (name, event)
    assert process_event(events, expected["relative"][0])["fields"]["ExecPath"] == "./sleep"

    grandchild, worker, parent_image = expected["fork"]
    event = process_event(events, grandchild)
    fields = event["fields"]
    assert fields.get("ParentProcessId") == str(worker), event
    assert Path(fields["ParentImage"]).resolve() == parent_image, event

    for name, (pid, image, exec_path) in expected["executed"].items():
        event = process_event(events, pid)
        fields = event["fields"]
        assert fields["Image"] == image, (name, event)
        assert fields["ImageSource"] == "exe_file", (name, event)
        assert fields["ExecPath"] == exec_path, (name, event)
        assert fields["ExecMemfd"] is (name == "memfd"), (name, event)
        assert fields["ExecUnlinked"] is (name != "script"), (name, event)


def run_windows_case(expected):
    marker = f"rustinel-capture-contract-{uuid.uuid4()}"
    code = "import ctypes,time; ctypes.WinDLL('winhttp.dll'); time.sleep(3)"
    child = subprocess.Popen([sys.executable, "-c", code, marker])
    expected["windows"] = child.pid
    child.wait(timeout=10)
    fixture = Path(__file__).parent / "fixtures" / "windows-wmi-subscription.ps1"
    subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(fixture)],
        check=True,
        timeout=60,
    )


def assert_windows(events, expected):
    pid = expected["windows"]
    process = process_event(events, pid)
    user = process["fields"].get("User")
    assert user, process

    loads = [
        event
        for event in events
        if event.get("category") == "ImageLoad"
        and event.get("fields", {}).get("ProcessId") == str(pid)
        and Path(event.get("fields", {}).get("ImageLoaded", "")).name.casefold()
        == "winhttp.dll"
    ]
    assert loads, f"no normalized winhttp.dll image load for PID {pid}"
    assert any(event.get("event_id") == 7 and event.get("opcode") == 10 for event in loads), loads

    bindings = [
        event
        for event in events
        if event.get("category") == "Wmi" and event.get("event_id") == 5861
    ]
    assert any(
        event.get("fields", {}).get("ConsumerClass") == "CommandLineEventConsumer"
        and event.get("fields", {}).get("ConsumerName") == "RustinelWmiFixture"
        and "cmd.exe /c exit 0" in event.get("fields", {}).get("Destination", "")
        for event in bindings
    ), f"no normalized 5861 binding with consumer command: {bindings}"


def run_macos_cases(expected, root):
    sleep = Path(shutil.which("sleep") or "/bin/sleep").resolve()
    absolute_cwd = Path.cwd().resolve()
    absolute = subprocess.Popen([str(sleep), "3"])

    sh = Path("/bin/sh")
    exec_parent = subprocess.Popen(
        [str(sh), "-c", f'"{sleep}" 3 & echo $!; wait'],
        stdout=subprocess.PIPE,
        text=True,
    )
    assert exec_parent.stdout is not None
    child_pid_line = exec_parent.stdout.readline().strip()
    assert child_pid_line.isdigit(), f"unexpected child pid output: {child_pid_line!r}"
    exec_child_pid = int(child_pid_line)

    marker = root / f"esf-file-{uuid.uuid4()}.txt"
    marker.write_text("rustinel-macos-contract\n", encoding="utf-8")

    expected.update(
        {
            "absolute": (absolute.pid, sleep, absolute_cwd, os.getpid()),
            "exec_parent": (exec_child_pid, exec_parent.pid, sleep),
            "file": marker.resolve(),
        }
    )
    assert absolute.wait(timeout=10) == 0, "absolute sleep fixture failed"
    assert exec_parent.wait(timeout=10) == 0, "exec_parent sleep fixture failed"


def assert_macos(events, expected):
    pid, image, cwd, seeded_parent_pid = expected["absolute"]
    event = process_event(events, pid)
    fields = event["fields"]
    assert Path(fields["Image"]).resolve(strict=True) == image, event
    assert Path(fields["CurrentDirectory"]).resolve() == cwd, event
    user = fields.get("User", "")
    assert user and not user.isdigit(), event
    assert fields.get("Signed") == "true", event
    assert fields.get("SignatureStatus") == "valid", event
    assert fields.get("IsPlatformBinary") is True, event
    assert fields.get("ParentProcessId") == str(seeded_parent_pid), event
    assert fields.get("ParentImage"), event

    child_pid, parent_pid, child_image = expected["exec_parent"]
    parent_event = process_event(events, parent_pid)
    child_event = process_event(events, child_pid)
    child_fields = child_event["fields"]
    assert Path(child_fields["Image"]).resolve(strict=True) == child_image, child_event
    assert child_fields.get("ParentProcessId") == str(parent_pid), child_event
    assert (
        Path(child_fields["ParentImage"]).resolve()
        == Path(parent_event["fields"]["Image"]).resolve()
    ), (parent_event, child_event)

    marker = expected["file"]
    file_matches = [
        ev
        for ev in events
        if ev.get("category") == "File"
        and ev.get("fields", {}).get("TargetFilename")
        and Path(ev["fields"]["TargetFilename"]).resolve() == marker
    ]
    assert file_matches, f"no captured File event for {marker}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=Path, required=True)
    args = parser.parse_args()
    binary = args.binary.resolve()
    if sys.platform not in ("linux", "win32", "darwin"):
        parser.error("the native capture contract suite supports Linux, Windows, and macOS")

    with tempfile.TemporaryDirectory(prefix="rustinel-capture-contract-") as directory:
        root = Path(directory)
        payload = root / "captures" / "contract.ndjson"
        process, manifest_path = start_capture(binary, root, payload)
        expected = {}
        try:
            if sys.platform == "linux":
                run_linux_cases(expected, root)
                run_executed_file_cases(expected, root)
            elif sys.platform == "darwin":
                run_macos_cases(expected, root)
            else:
                run_windows_case(expected)
            time.sleep(3)
        finally:
            stop_capture(process)

        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["status"] == "complete", manifest
        assert manifest["events"]["lost"] == 0, manifest
        assert manifest["events"]["source_lost"] == 0, manifest
        events = [json.loads(line) for line in payload.read_text(encoding="utf-8").splitlines()]
        if sys.platform == "linux":
            assert_linux(events, expected)
        elif sys.platform == "darwin":
            assert_macos(events, expected)
        else:
            assert_windows(events, expected)
        print(f"native capture contract passed: {len(events)} events")


if __name__ == "__main__":
    main()
