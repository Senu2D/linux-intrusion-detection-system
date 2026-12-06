"""Check completed-job arithmetic, profile validation, and restoration after failures."""

import io
import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import measure_periodic_jobs as measurement
from profile_periodic_job import MARKER, job_statistics


class PeriodicJobMeasurementTests(unittest.TestCase):
    def test_completed_job_cpu_and_largest_child_memory(self):
        result = job_statistics(SimpleNamespace(ru_utime=1, ru_stime=2),
                                SimpleNamespace(ru_utime=1.2, ru_stime=2.3, ru_maxrss=20480), 1)
        self.assertAlmostEqual(result["child_cpu_seconds"], 0.5)
        self.assertAlmostEqual(result["child_mean_one_core_percent"], 50)
        self.assertEqual(result["largest_child_peak_rss_mib"], 20)
        with self.assertRaises(ValueError):
            job_statistics(SimpleNamespace(ru_utime=1, ru_stime=2),
                           SimpleNamespace(ru_utime=0, ru_stime=0), 1)

    def test_temporary_unit_preserves_original_settings(self):
        original = "[Service]\nUser=test\nNoNewPrivileges=yes\nExecStart=/usr/bin/true\n"
        wrapped = measurement.wrap_unit(original, "/run/profile.py", "test.service", "run")
        self.assertIn("User=test\nNoNewPrivileges=yes", wrapped)
        self.assertIn("-- /usr/bin/true", wrapped)
        self.assertEqual(wrapped.count("ExecStart="), 1)
        with self.assertRaises(ValueError):
            measurement.wrap_unit("[Service]\n", "/run/profile.py", "test", "run")

    def test_journal_filtering_and_invalid_measurement(self):
        record = {"label": "test.service", "run_id": "run", "returncode": 0,
                  **job_statistics(SimpleNamespace(ru_utime=0, ru_stime=0),
                                   SimpleNamespace(ru_utime=0.1, ru_stime=0.1, ru_maxrss=1000), 1)}
        journal = json.dumps({"MESSAGE": "ordinary job output"}) + "\n"
        journal += json.dumps({"MESSAGE": MARKER + json.dumps(record)})
        self.assertEqual(measurement.read_profiles(journal, "run", "test.service"), [record])
        self.assertEqual(measurement.read_profiles(journal, "other", "test.service"), [])
        record["child_cpu_seconds"] = -1
        with self.assertRaises(ValueError):
            measurement.read_profiles(json.dumps({"MESSAGE": MARKER + json.dumps(record)}),
                                      "run", "test.service")

    def exercise_runner(self, fail_job=False):
        states = {measurement.TIMERS[0]: "active", measurement.TIMERS[1]: "inactive"}
        calls = []
        counts = {}
        with TemporaryDirectory() as folder:
            root = Path(folder)
            fragment = root / "original.service"
            fragment.write_text("[Service]\nType=oneshot\nExecStart=/usr/bin/true\n")

            def fake_state(unit):
                if unit in states:
                    return states[unit]
                return "inactive" if unit in measurement.JOBS else "active"

            def fake_command(*args, **kwargs):
                calls.append(args)
                if args[0] == "/usr/bin/mktemp":
                    return "/run/ids-job-profile.ABC123"
                if "--property=FragmentPath" in args:
                    return str(fragment)
                if "--property=DropInPaths" in args:
                    return ""
                if args[:2] == ("/usr/bin/systemctl", "stop") and args[2] in states:
                    states[args[2]] = "inactive"
                if args[:2] == ("/usr/bin/systemctl", "start"):
                    unit = args[2]
                    if unit in states:
                        states[unit] = "active"
                    elif unit.startswith("ids-profile-"):
                        if fail_job:
                            raise subprocess.CalledProcessError(1, args)
                        counts[unit] = counts.get(unit, 0) + 1
                if args[0] == "/usr/bin/journalctl":
                    unit = args[2]
                    label = "incidents" if "incidents" in unit else "traffic"
                    record = {"label": measurement.JOBS[0 if label == "incidents" else 1],
                              "run_id": label + "-abc123", "returncode": 0,
                              **job_statistics(SimpleNamespace(ru_utime=0, ru_stime=0),
                                               SimpleNamespace(ru_utime=0.1, ru_stime=0.1, ru_maxrss=1000), 1)}
                    return "\n".join(json.dumps({"MESSAGE": MARKER + json.dumps(record)})
                                     for _ in range(counts[unit]))
                return ""

            with patch.object(measurement, "command", side_effect=fake_command), \
                 patch.object(measurement, "state", side_effect=fake_state), \
                 patch.object(measurement.os, "geteuid", return_value=1000, create=True), \
                 patch.object(sys, "argv", ["measure_periodic_jobs.py", "--output-dir", str(root)]), \
                 redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                if fail_job:
                    with self.assertRaises(SystemExit):
                        measurement.main()
                else:
                    measurement.main()
            result = json.loads((root / "result.json").read_text())
        self.assertEqual(states, {measurement.TIMERS[0]: "active", measurement.TIMERS[1]: "inactive"})
        self.assertTrue(result["timers_restored"])
        self.assertTrue(result["temporary_units_removed"])
        self.assertTrue(any(call[0] == "/usr/bin/rmdir" for call in calls))
        return result

    def test_successful_runner_restores_original_timer_states(self):
        report = self.exercise_runner()
        self.assertEqual(report["status"], "measured")
        self.assertEqual([job["completed_runs"] for job in report["jobs"].values()], [3, 3])

    def test_failed_job_still_restores_timers_and_removes_temporary_units(self):
        self.assertEqual(self.exercise_runner(fail_job=True)["status"], "failed")
