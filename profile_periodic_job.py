"""Run one Linux job and report resource usage after its child process finishes."""

import argparse
import json
import subprocess
import sys
import time


MARKER = "IDS_JOB_PROFILE "


def job_statistics(before, after, elapsed: float) -> dict:
    user = after.ru_utime - before.ru_utime
    system = after.ru_stime - before.ru_stime
    if elapsed <= 0 or user < 0 or system < 0:
        raise ValueError("invalid completed-job resource counters")
    return {"wall_seconds": elapsed, "child_user_cpu_seconds": user,
            "child_system_cpu_seconds": system, "child_cpu_seconds": user + system,
            "child_mean_one_core_percent": (user + system) / elapsed * 100,
            "largest_child_peak_rss_mib": after.ru_maxrss / 1024}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if sys.platform != "linux" or not command:
        parser.error("use Linux and provide a command after --")
    import resource

    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    started = time.monotonic()
    completed = subprocess.run(command, check=False)
    elapsed = time.monotonic() - started
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    report = {"label": args.label, "run_id": args.run_id, "returncode": completed.returncode,
              **job_statistics(before, after, elapsed)}
    # The service journal retains this completed-job record even after its cgroup disappears.
    print(MARKER + json.dumps(report, allow_nan=False), flush=True)
    code = completed.returncode
    raise SystemExit(code if code >= 0 else 128 - code)


if __name__ == "__main__":
    main()
