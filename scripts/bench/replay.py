#!/usr/bin/env python3
"""
Replay throughput benchmark for Rustinel.

Runs `rustinel replay` over the recordings in tests/fixtures/replay and reports
events per second for each one. It needs no privileges and no sensors, so it
runs the same way on Windows, Linux, and macOS.

The checked-in recordings are a few events long. The benchmark first replays
each one as it is and compares its alerts with the expected set next to it.
It then repeats the events into a temporary recording and times that. The time
of the original recording is subtracted, so rule loading and process startup do
not count.

    cargo build --locked --release
    python3 scripts/bench/replay.py
    python3 scripts/bench/replay.py --sigma-rules-path rules-bench/sigma

Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
FIXTURES = REPO / "tests" / "fixtures" / "replay"
DEFAULT_BINARY = REPO / "target" / "release" / ("rustinel.exe" if os.name == "nt" else "rustinel")
REPLAY_TIMEOUT_SECS = 600

# One alert, identified by its rule and by the recorded event that raised it.
AlertKey = tuple[str, int]


class BenchError(Exception):
    """The run cannot back a throughput figure."""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Measure rustinel replay throughput.")
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY, help="release binary to measure")
    parser.add_argument("--recordings", type=Path, default=FIXTURES, help="directory holding the recordings")
    parser.add_argument(
        "--sigma-rules-path",
        type=Path,
        help="measure against these rules instead of the fixture rules; the expected alerts still come from the fixture rules",
    )
    parser.add_argument("--events", type=int, default=200_000, help="minimum events in the timed recording")
    parser.add_argument("--runs", type=int, default=5, help="timed runs per recording")
    parser.add_argument("--output", type=Path, help="write the results as JSON here")
    args = parser.parse_args()
    if args.events < 1 or args.runs < 1:
        parser.error("--events and --runs must be at least 1")
    return args


def manifest_path(recording: Path) -> Path:
    return recording.with_suffix(".manifest.json")


def read_events(recording: Path) -> list[dict]:
    with recording.open(encoding="utf-8") as lines:
        return [json.loads(line) for line in lines if line.strip()]


def write_repeated(recording: Path, events: list[dict], copies: int, target: Path) -> None:
    """Write `copies` repetitions of `events`, renumbered, with a matching manifest."""
    digest = hashlib.sha256()
    size = 0
    sequence = 0
    with target.open("wb") as payload:
        for _ in range(copies):
            for event in events:
                sequence += 1
                line = json.dumps({**event, "ingest_seq": sequence}, ensure_ascii=False, separators=(",", ":"))
                data = line.encode("utf-8") + b"\n"
                digest.update(data)
                size += len(data)
                payload.write(data)

    manifest = json.loads(manifest_path(recording).read_text(encoding="utf-8"))
    manifest["payload"] = target.name
    manifest["events"] = {"received": sequence, "written": sequence, "lost": 0}
    manifest["payload_bytes"] = size
    manifest["payload_sha256"] = digest.hexdigest()
    manifest_path(target).write_text(json.dumps(manifest, indent=2), encoding="utf-8")


def write_config(directory: Path, rules: Path) -> Path:
    directory.mkdir()
    config = directory / "config.toml"
    # JSON string escapes are valid in TOML basic strings, Windows paths included.
    config.write_text(
        "[scanner]\n"
        "sigma_enabled = true\n"
        f"sigma_rules_path = {json.dumps(str(rules))}\n"
        "yara_enabled = false\n"
        "\n[ioc]\nenabled = false\n"
        f"\n[alerts]\ndirectory = {json.dumps(str(directory / 'alerts'))}\n"
        f"\n[logging]\nlevel = \"error\"\ndirectory = {json.dumps(str(directory / 'logs'))}\n",
        encoding="utf-8",
    )
    return config


def replay(binary: Path, recording: Path, config: Path, output: Path) -> float:
    """Replay once, writing alerts to `output`, and return the elapsed seconds."""
    output.unlink(missing_ok=True)  # replay never overwrites
    # An EDR__ override in the caller's shell would change what is measured.
    env = {name: value for name, value in os.environ.items() if not name.upper().startswith("EDR__")}
    command = [str(binary), "replay", str(recording), "--config", str(config), "--output", str(output)]
    started = time.perf_counter()
    result = subprocess.run(
        command,
        env=env,
        cwd=config.parent,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=REPLAY_TIMEOUT_SECS,
        check=False,
    )
    elapsed = time.perf_counter() - started
    if result.returncode != 0:
        raise BenchError(f"replay of {recording.name} failed:\n{result.stderr.strip()}")
    return elapsed


def read_alerts(output: Path, events_per_copy: int) -> Counter[AlertKey]:
    """Count alerts by rule and by position in the original recording."""
    alerts: Counter[AlertKey] = Counter()
    with output.open(encoding="utf-8") as lines:
        for line in lines:
            alert = json.loads(line)
            position = (alert["edr.event.ingest_seq"] - 1) % events_per_copy + 1
            alerts[alert["rule.name"], position] += 1
    return alerts


def expected_alerts(recording: Path) -> Counter[AlertKey]:
    path = recording.with_suffix(".alerts.json")
    if not path.exists():
        raise BenchError(f"{recording.name} has no expected alerts at {path}")
    return Counter((alert["rule"], alert["event"]) for alert in json.loads(path.read_text(encoding="utf-8")))


def check_alerts(label: str, expected: Counter[AlertKey], actual: Counter[AlertKey]) -> None:
    if actual == expected:
        return
    problems = [f"  missing    {count} x event {event}: {rule}" for (rule, event), count in (expected - actual).items()]
    problems += [f"  unexpected {count} x event {event}: {rule}" for (rule, event), count in (actual - expected).items()]
    raise BenchError(f"{label} did not raise the expected alerts:\n" + "\n".join(problems))


def measure(args: argparse.Namespace, recording: Path, fixture_config: Path, config: Path, work: Path) -> dict:
    events = read_events(recording)
    output = work / "alerts.ndjson"
    expected = expected_alerts(recording)

    replay(args.binary, recording, fixture_config, output)
    check_alerts(recording.name, expected, read_alerts(output, len(events)))

    copies = -(-args.events // len(events))
    repeated = work / f"{recording.stem}-x{copies}.ndjson"
    write_repeated(recording, events, copies, repeated)

    startup, total = [], []
    for _ in range(args.runs):
        startup.append(replay(args.binary, recording, config, output))
        total.append(replay(args.binary, repeated, config, output))
        alerts = read_alerts(output, len(events))
        if config == fixture_config:
            wanted = Counter({key: count * copies for key, count in expected.items()})
            check_alerts(f"{recording.name} repeated {copies} times", wanted, alerts)
    repeated.unlink()

    startup_secs = statistics.median(startup)
    rates = [len(events) * (copies - 1) / (elapsed - startup_secs) for elapsed in total if elapsed > startup_secs]
    if copies < 2 or len(rates) < len(total):
        raise BenchError(f"{recording.name}: the timed run is too short to measure; raise --events")
    return {
        "recording": recording.name,
        "recording_events": len(events),
        "timed_events": len(events) * copies,
        "timed_alerts": sum(alerts.values()),
        "events_per_sec": round(statistics.median(rates)),
        "events_per_sec_min": round(min(rates)),
        "events_per_sec_max": round(max(rates)),
        "startup_secs": round(startup_secs, 4),
        "startup_runs_secs": [round(value, 4) for value in startup],
        "total_runs_secs": [round(value, 4) for value in total],
    }


def run(args: argparse.Namespace) -> dict:
    args.binary = args.binary.resolve()
    if not args.binary.is_file():
        raise BenchError(f"{args.binary} not found; run `cargo build --locked --release` or pass --binary")
    recordings = sorted(args.recordings.resolve().glob("*.ndjson"))
    if not recordings:
        raise BenchError(f"no recordings in {args.recordings}")

    version = subprocess.run([str(args.binary), "--version"], capture_output=True, text=True, check=True).stdout.strip()
    with tempfile.TemporaryDirectory(prefix="rustinel-replay-bench-") as temporary:
        work = Path(temporary).resolve()
        # The agent refuses rules other accounts can change, and a checkout's
        # permissions depend on the machine.
        rules = work / "sigma"
        rules.mkdir()
        for rule in (args.recordings.resolve() / "sigma").glob("*.yml"):
            shutil.copyfile(rule, rules / rule.name)
        fixture_config = write_config(work / "fixture", rules)
        config = fixture_config
        if args.sigma_rules_path:
            config = write_config(work / "custom", args.sigma_rules_path.resolve(strict=True))
        results = [measure(args, recording, fixture_config, config, work) for recording in recordings]

    return {
        "version": version,
        "machine": f"{platform.system()} {platform.release()} {platform.machine()}",
        "sigma_rules": str(args.sigma_rules_path) if args.sigma_rules_path else "fixture rules",
        "runs": args.runs,
        "results": results,
    }


def main() -> int:
    args = parse_args()
    # The agent refuses a config or rules that other accounts can change.
    os.umask(0o077)
    try:
        summary = run(args)
    except (BenchError, OSError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    print(f"{summary['version']} on {summary['machine']}, {summary['sigma_rules']}, {summary['runs']} runs")
    print(f"{'recording':<30} {'events':>9} {'alerts':>9} {'events/s':>10} {'min':>10} {'max':>10} {'startup':>9}")
    for row in summary["results"]:
        print(
            f"{row['recording']:<30} {row['timed_events']:>9} {row['timed_alerts']:>9} {row['events_per_sec']:>10}"
            f" {row['events_per_sec_min']:>10} {row['events_per_sec_max']:>10} {row['startup_secs']:>8.3f}s"
        )
    if args.output:
        args.output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
