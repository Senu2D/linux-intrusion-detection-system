"""Sample Kali VM and IDS service resources during idle and controlled TCP activity."""

import argparse
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean


SERVICES = ("networking-ids-ssh.service", "networking-ids-tcp.service",
            "networking-ids-dashboard.service", "networking-ids-incidents.service",
            "networking-ids-traffic.service")
CONTINUOUS = SERVICES[:3]
TIMERS = ("networking-ids-incidents.timer", "networking-ids-traffic.timer")
CGROUP_ROOT = Path("/sys/fs/cgroup")
MIB = 1024 * 1024


def read_vm(proc: Path = Path("/proc")) -> dict:
    fields = (proc / "stat").read_text().splitlines()[0].split()
    if fields[0] != "cpu" or len(fields) < 9:
        raise ValueError("expected aggregate CPU counters in /proc/stat")
    # Guest counters are already included in user/nice. Sum the first eight fields once.
    counters = [int(value) for value in fields[1:9]]
    memory = {}
    for line in (proc / "meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        memory[key] = int(value.split()[0]) * 1024
    return {"cpu_total_ticks": sum(counters), "cpu_idle_ticks": counters[3] + counters[4],
            "memory_total_bytes": memory["MemTotal"],
            "memory_available_bytes": memory["MemAvailable"],
            "swap_used_bytes": memory["SwapTotal"] - memory["SwapFree"]}


def read_units() -> dict:
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", *SERVICES, *TIMERS, "--no-pager",
         "--property=Id,ActiveState,ControlGroup,InvocationID"],
        capture_output=True, text=True, timeout=5, check=True,
    )
    units = {}
    for block in result.stdout.strip().split("\n\n"):
        properties = dict(line.split("=", 1) for line in block.splitlines() if "=" in line)
        identity = properties.get("Id")
        if identity in SERVICES + TIMERS:
            units[identity] = properties
    if set(units) != set(SERVICES + TIMERS):
        raise ValueError("systemd did not return all installed IDS components")
    return units


def read_service(properties: dict, root: Path = CGROUP_ROOT) -> dict:
    result = {"state": properties.get("ActiveState", "unknown"),
              "invocation": properties.get("InvocationID", ""),
              "cpu_usage_usec": None, "memory_bytes": None}
    control_group = properties.get("ControlGroup", "")
    if not control_group:
        result["unavailable_reason"] = "No live service cgroup"
        return result
    base = root.resolve()
    path = (base / control_group.lstrip("/")).resolve()
    if path == base or not path.is_relative_to(base):
        raise ValueError("service cgroup is outside the cgroup hierarchy")
    try:
        cpu = dict(line.split() for line in (path / "cpu.stat").read_text().splitlines())
        result["cpu_usage_usec"] = int(cpu["usage_usec"])
    except (OSError, ValueError, KeyError):
        result["unavailable_reason"] = "CPU counters unavailable"
    try:
        result["memory_bytes"] = int((path / "memory.current").read_text().strip())
    except (OSError, ValueError):
        result["unavailable_reason"] = "Memory counter unavailable"
    return result


def snapshot() -> dict:
    units = read_units()
    for unit in CONTINUOUS + TIMERS:
        if units[unit].get("ActiveState") != "active":
            raise ValueError(f"required component is not active: {unit}")
    result = {"vm": read_vm(), "services": {unit: read_service(units[unit]) for unit in SERVICES}}
    result["monotonic_seconds"] = time.monotonic()
    return result


def summarize(samples: list[dict]) -> dict:
    """Use counter deltas within one invocation and report missing coverage explicitly."""
    elapsed = samples[-1]["monotonic_seconds"] - samples[0]["monotonic_seconds"]
    first_vm, last_vm = samples[0]["vm"], samples[-1]["vm"]
    total_ticks = last_vm["cpu_total_ticks"] - first_vm["cpu_total_ticks"]
    idle_ticks = last_vm["cpu_idle_ticks"] - first_vm["cpu_idle_ticks"]
    vm_cpu = 100 * (total_ticks - idle_ticks) / total_ticks if total_ticks > 0 else None
    services = {}
    for unit in SERVICES:
        memory = [sample["services"][unit]["memory_bytes"] for sample in samples
                  if sample["services"][unit]["memory_bytes"] is not None]
        usage = covered_seconds = 0
        percentages = []
        for previous, current in zip(samples, samples[1:]):
            before, after = previous["services"][unit], current["services"][unit]
            duration = current["monotonic_seconds"] - previous["monotonic_seconds"]
            if (duration <= 0 or not before["invocation"] or before["invocation"] != after["invocation"]
                    or before["cpu_usage_usec"] is None or after["cpu_usage_usec"] is None):
                continue
            delta = after["cpu_usage_usec"] - before["cpu_usage_usec"]
            if delta < 0:
                continue
            usage += delta
            covered_seconds += duration
            percentages.append(delta / (duration * 1_000_000) * 100)
        services[unit] = {
            "cpu_mean_one_core_percent": usage / (covered_seconds * 1_000_000) * 100 if covered_seconds else None,
            "cpu_max_interval_one_core_percent": max(percentages) if percentages else None,
            "cpu_intervals_observed": len(percentages),
            "cpu_coverage_seconds": round(covered_seconds, 3),
            "memory_samples_observed": len(memory),
            "memory_mean_mib": mean(memory) / MIB if memory else None,
            "memory_sampled_peak_mib": max(memory) / MIB if memory else None,
        }
    return {
        "sample_count": len(samples), "elapsed_seconds": round(elapsed, 3),
        "vm": {"cpu_mean_total_capacity_percent": vm_cpu,
               "memory_total_mib": first_vm["memory_total_bytes"] / MIB,
               "memory_available_min_mib": min(s["vm"]["memory_available_bytes"] for s in samples) / MIB,
               "memory_available_mean_mib": mean(s["vm"]["memory_available_bytes"] for s in samples) / MIB,
               "swap_used_max_mib": max(s["vm"]["swap_used_bytes"] for s in samples) / MIB},
        "services": services,
    }


def measure_phase(name: str, seconds: int, raw, worker=None) -> dict:
    samples = []
    started = time.monotonic()
    for index in range(seconds + 1):
        delay = started + index - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        if worker is not None and worker.poll() not in (None, 0):
            raise ValueError("controlled workload failed; inspect workload-error.log")
        current = snapshot()
        samples.append(current)
        raw.write(json.dumps({"phase": name, **current}) + "\n")
        raw.flush()
    summary = summarize(samples)
    for unit in CONTINUOUS:
        stats = summary["services"][unit]
        if stats["cpu_intervals_observed"] == 0 or stats["memory_samples_observed"] == 0:
            raise ValueError(f"required service counters unavailable: {unit}")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    parser.add_argument("--seconds", type=int, default=30, help="seconds per phase, default 30")
    parser.add_argument("--rate", type=int, default=10, help="workload connections per second")
    args = parser.parse_args()
    if not 10 <= args.seconds <= 60 or not 1 <= args.rate <= 15:
        parser.error("use 10 to 60 seconds per phase and 1 to 15 connections per second")
    os.umask(0o077)
    try:
        args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        for name in ("result.json", "samples.jsonl", "workload.json", "workload-error.log"):
            path = args.output_dir / name
            if path.exists() or path.is_symlink():
                raise ValueError("choose a fresh output directory to preserve existing measurements")
    except (OSError, ValueError) as error:
        parser.exit(1, f"Resource measurement error: {error}\n")
    report = {"measured_at": datetime.now(timezone.utc).isoformat(), "status": "failed",
              "sample_interval_seconds": 1, "logical_cpus": os.cpu_count(), "phases": {},
              "method": {"service_cpu": "cgroup v2 cumulative CPU deltas within the same invocation; 100% is one core",
                         "service_memory": "sampled cgroup memory.current, including charged cache and kernel memory",
                         "vm_cpu": "aggregate /proc/stat counter deltas across VM CPUs",
                         "vm_memory": "/proc/meminfo available memory and used swap",
                         "coverage": "Brief oneshot jobs may occur between samples; null means unobserved or unavailable"}}
    worker = None
    try:
        if not (CGROUP_ROOT / "cgroup.controllers").is_file():
            raise ValueError("resource measurement requires Linux cgroup v2")
        snapshot()
        with (args.output_dir / "samples.jsonl").open("x", encoding="utf-8") as raw:
            print(f"Measuring idle operation for {args.seconds} seconds.", flush=True)
            report["phases"]["idle"] = measure_phase("idle", args.seconds, raw)
            count = args.seconds * args.rate
            command = [sys.executable, "-B", str(Path(__file__).with_name("tcp_capture_measurement.py")),
                       "generate", "--port", "0", "--count", str(count), "--rate", str(args.rate)]
            print(f"Measuring {count} controlled connections at {args.rate} per second.", flush=True)
            with (args.output_dir / "workload.json").open("x", encoding="utf-8") as workload, \
                 (args.output_dir / "workload-error.log").open("x", encoding="utf-8") as errors:
                worker = subprocess.Popen(command, stdout=workload, stderr=errors)
                report["phases"]["tcp_workload"] = measure_phase("tcp_workload", args.seconds, raw, worker)
                worker.wait(timeout=5)
                if worker.returncode:
                    raise ValueError("controlled workload failed; inspect workload-error.log")
            generated = json.loads((args.output_dir / "workload.json").read_text())
            check_count = len(set(generated["source_ports"]))
            if check_count != count:
                raise ValueError("controlled workload did not open the expected connections")
            report["workload"] = {"connections_opened": check_count, "requested_rate_per_second": args.rate,
                                  "generation_seconds": generated["duration_seconds"]}
            report["status"] = "measured"
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    finally:
        if worker is not None and worker.poll() is None:
            worker.terminate()
            try:
                worker.wait(timeout=3)
            except subprocess.TimeoutExpired:
                worker.kill()
                worker.wait()
    with (args.output_dir / "result.json").open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, allow_nan=False)
        output.write("\n")
    if report["status"] != "measured":
        parser.exit(1, f"Resource measurement failed: {report.get('error', 'unknown error')}\n")
    print("Resource measurement completed: idle and controlled TCP workload.", flush=True)
    print(f"Report: {args.output_dir / 'result.json'}", flush=True)


if __name__ == "__main__":
    main()
