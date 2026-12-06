"""Profile temporary service copies of the two periodic IDS jobs and restore their timers."""

import argparse
import json
import math
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean

from profile_periodic_job import MARKER


JOBS = ("networking-ids-incidents.service", "networking-ids-traffic.service")
TIMERS = ("networking-ids-incidents.timer", "networking-ids-traffic.timer")


def command(*arguments: str, privileged: bool = False) -> str:
    argv = ["sudo", "-n", *arguments] if privileged else list(arguments)
    return subprocess.run(argv, capture_output=True, text=True, check=True, timeout=40).stdout.strip()


def state(unit: str) -> str:
    return command("/usr/bin/systemctl", "show", unit, "--property=ActiveState", "--value")


def wrap_unit(content: str, wrapper: str, label: str, run_id: str) -> str:
    lines = content.splitlines()
    starts = [index for index, line in enumerate(lines) if line.startswith("ExecStart=")]
    if len(starts) != 1 or not lines[starts[0]].startswith("ExecStart=/"):
        raise ValueError("expected one absolute ExecStart in the installed job unit")
    index = starts[0]
    original = lines[index].removeprefix("ExecStart=")
    lines[index] = (f"ExecStart=/usr/bin/python3 -B -I {wrapper} --label {label} "
                    f"--run-id {run_id} -- {original}")
    return "\n".join(lines) + "\n"


def read_profiles(journal: str, run_id: str, label: str) -> list[dict]:
    profiles = []
    for line in journal.splitlines():
        message = json.loads(line).get("MESSAGE", "")
        if not isinstance(message, str) or not message.startswith(MARKER):
            continue
        profile = json.loads(message[len(MARKER):])
        if not isinstance(profile, dict):
            raise ValueError("profile must be a JSON object")
        if profile.get("run_id") == run_id and profile.get("label") == label:
            if profile.get("returncode") != 0:
                raise ValueError("profiled job returned an error")
            for field in ("wall_seconds", "child_user_cpu_seconds", "child_system_cpu_seconds",
                          "child_cpu_seconds", "child_mean_one_core_percent", "largest_child_peak_rss_mib"):
                value = profile.get(field)
                if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                    raise ValueError("profiled job returned invalid resource measurements")
            if profile["wall_seconds"] == 0:
                raise ValueError("profiled job returned zero elapsed time")
            profiles.append(profile)
    return profiles


def summarize_runs(runs: list[dict]) -> dict:
    return {"runs": runs, "completed_runs": len(runs),
            "wall_mean_seconds": mean(run["wall_seconds"] for run in runs),
            "child_cpu_mean_seconds": mean(run["child_cpu_seconds"] for run in runs),
            "child_mean_one_core_percent": mean(run["child_mean_one_core_percent"] for run in runs),
            "largest_child_peak_rss_max_mib": max(run["largest_child_peak_rss_mib"] for run in runs)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()
    if os.geteuid() == 0:
        parser.error("run as your normal Kali user after sudo -v")
    os.umask(0o077)
    args.output_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    output = args.output_dir / "result.json"
    if output.exists() or output.is_symlink():
        parser.error("choose a fresh output directory")
    report = {"measured_at": datetime.now(timezone.utc).isoformat(), "status": "failed",
              "method": "Three completed invocations per job using temporary copies of installed service units",
              "cpu_scope": "Waited-for child processes and descendants; 100% represents one core",
              "memory_scope": "Peak resident memory of the largest child, measured in MiB",
              "jobs": {}, "timers_restored": False, "temporary_units_removed": False}
    timer_states = {}
    paused = []
    clones = []
    stage = None
    cleanup_errors = []
    try:
        for unit in ("networking-ids-ssh.service", "networking-ids-tcp.service", "networking-ids-dashboard.service"):
            if state(unit) != "active":
                raise ValueError(f"start the installed service first: {unit}")
        units = {}
        for unit in JOBS:
            if command("/usr/bin/systemctl", "show", unit, "--property=DropInPaths", "--value"):
                raise ValueError("measure installed periodic jobs without custom drop-ins")
            fragment = command("/usr/bin/systemctl", "show", unit, "--property=FragmentPath", "--value")
            units[unit] = Path(fragment).read_text(encoding="utf-8")
        for timer in TIMERS:
            timer_states[timer] = state(timer)
            if timer_states[timer] not in {"active", "inactive"}:
                raise ValueError("timer must be active or inactive before measurement")
        report["original_timer_states"] = timer_states
        for timer in TIMERS:
            paused.append(timer)
            command("/usr/bin/systemctl", "stop", timer, privileged=True)
        deadline = time.monotonic() + 35
        while any(state(unit) in {"activating", "active", "deactivating"} for unit in JOBS):
            if time.monotonic() >= deadline:
                raise ValueError("existing periodic jobs did not finish before profiling")
            time.sleep(0.2)
        stage_text = command("/usr/bin/mktemp", "-d", "/run/ids-job-profile.XXXXXX", privileged=True)
        if not re.fullmatch(r"/run/ids-job-profile\.[A-Za-z0-9]+", stage_text):
            raise ValueError("unexpected profiling stage path")
        stage = Path(stage_text)
        command("/usr/bin/chmod", "0755", str(stage), privileged=True)
        wrapper = stage / "profile_periodic_job.py"
        command("/usr/bin/install", "-o", "root", "-g", "root", "-m", "0644",
                str(Path(__file__).with_name("profile_periodic_job.py")), str(wrapper), privileged=True)
        suffix = stage.name.rsplit(".", 1)[1].lower()
        for unit in JOBS:
            label = "incidents" if unit == JOBS[0] else "traffic"
            clone = f"ids-profile-{label}-{suffix}.service"
            run_id = f"{label}-{suffix}"
            local_unit = args.output_dir / clone
            local_unit.write_text(wrap_unit(units[unit], str(wrapper), unit, run_id), encoding="utf-8")
            runtime_unit = "/run/systemd/system/" + clone
            if Path(runtime_unit).exists() or Path(runtime_unit).is_symlink():
                raise ValueError("temporary profiling unit already exists")
            clones.append(clone)
            command("/usr/bin/install", "-o", "root", "-g", "root", "-m", "0644",
                    str(local_unit), runtime_unit, privileged=True)
            command("/usr/bin/systemctl", "daemon-reload", privileged=True)
            command("/usr/bin/systemd-analyze", "verify", runtime_unit, privileged=True)
            runs = []
            for repetition in range(3):
                command("/usr/bin/systemctl", "start", clone, privileged=True)
                for _ in range(30):
                    journal = command("/usr/bin/journalctl", "-u", clone, "--no-pager", "-o", "json",
                                      "--output-fields=MESSAGE", privileged=True)
                    profiles = read_profiles(journal, run_id, unit)
                    if len(profiles) == repetition + 1:
                        runs.append(profiles[-1])
                        break
                    time.sleep(0.1)
                else:
                    raise ValueError("completed job profile did not arrive in the journal")
            report["jobs"][unit] = summarize_runs(runs)
        report["status"] = "measured"
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    finally:
        for clone in clones:
            try:
                if Path("/run/systemd/system/" + clone).exists():
                    command("/usr/bin/systemctl", "stop", clone, privileged=True)
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_errors.append(str(error))
            try:
                command("/usr/bin/rm", "-f", "--", "/run/systemd/system/" + clone, privileged=True)
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_errors.append(str(error))
        if clones:
            try:
                command("/usr/bin/systemctl", "daemon-reload", privileged=True)
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_errors.append(str(error))
        if stage is not None and not cleanup_errors:
            try:
                command("/usr/bin/rm", "-f", "--", str(stage / "profile_periodic_job.py"), privileged=True)
                command("/usr/bin/rmdir", "--", str(stage), privileged=True)
            except (OSError, subprocess.SubprocessError) as error:
                cleanup_errors.append(str(error))
        report["temporary_units_removed"] = bool(stage is not None and not cleanup_errors)
        for timer in paused:
            try:
                if timer_states[timer] == "active":
                    command("/usr/bin/systemctl", "start", timer, privileged=True)
                if state(timer) != timer_states[timer]:
                    raise ValueError("timer did not return to its original state")
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                cleanup_errors.append(str(error))
        report["timers_restored"] = len(paused) == len(TIMERS) and not cleanup_errors
    if cleanup_errors:
        report["status"] = "failed"
        report["cleanup_errors"] = cleanup_errors
    with output.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2, allow_nan=False)
        stream.write("\n")
    if report["status"] != "measured":
        parser.exit(1, f"Periodic job measurement failed. Inspect {output}\n")
    print("Periodic job measurement completed: three runs per job; timers restored.")
    print(f"Report: {output}")


if __name__ == "__main__":
    main()
