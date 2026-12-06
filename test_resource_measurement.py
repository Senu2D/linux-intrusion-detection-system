"""Verify CPU accounting, memory units, and handling of missing or restarted services."""

import subprocess
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from measure_ids_resources import MIB, SERVICES, TIMERS, read_service, read_units, read_vm, summarize


def sample(at, usage, memory, invocation="same"):
    return {
        "monotonic_seconds": at,
        "vm": {"cpu_total_ticks": 100 + at * 50, "cpu_idle_ticks": 80 + at * 20,
               "memory_total_bytes": 1024 * MIB,
               "memory_available_bytes": (500 - at * 50) * MIB, "swap_used_bytes": MIB},
        "services": {unit: {"state": "active", "invocation": invocation,
                            "cpu_usage_usec": usage, "memory_bytes": memory} for unit in SERVICES},
    }


class ResourceMeasurementTests(unittest.TestCase):
    def test_counter_deltas_use_one_core_and_memory_uses_mib(self):
        result = summarize([sample(0, 1_000_000, 10 * MIB), sample(2, 1_500_000, 20 * MIB)])
        stats = result["services"][SERVICES[0]]
        self.assertEqual(stats["cpu_mean_one_core_percent"], 25)
        self.assertEqual(stats["cpu_coverage_seconds"], 2)
        self.assertEqual(stats["memory_mean_mib"], 15)
        self.assertEqual(stats["memory_sampled_peak_mib"], 20)
        self.assertEqual(result["vm"]["cpu_mean_total_capacity_percent"], 60)
        self.assertEqual(result["vm"]["memory_available_min_mib"], 400)

    def test_restarts_resets_and_missing_values_do_not_become_zero_usage(self):
        before = sample(0, 1_000_000, None)
        for after in (sample(2, 100_000, None, "new"), sample(2, 100_000, None),
                      sample(2, None, None)):
            stats = summarize([before, after])["services"][SERVICES[0]]
            self.assertIsNone(stats["cpu_mean_one_core_percent"])
            self.assertIsNone(stats["memory_mean_mib"])
            self.assertEqual(stats["cpu_intervals_observed"], 0)

    def test_proc_guest_cpu_is_not_counted_twice(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "stat").write_text("cpu 100 20 30 400 50 6 7 8 10 2\n")
            (root / "meminfo").write_text(
                "MemTotal: 1024 kB\nMemAvailable: 512 kB\nSwapTotal: 100 kB\nSwapFree: 80 kB\n")
            result = read_vm(root)
        self.assertEqual(result["cpu_total_ticks"], 621)
        self.assertEqual(result["cpu_idle_ticks"], 450)
        self.assertEqual(result["memory_available_bytes"], 512 * 1024)
        self.assertEqual(result["swap_used_bytes"], 20 * 1024)

    def test_cgroup_reads_and_unavailable_or_escaped_paths(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            group = root / "system.slice" / "example.service"
            group.mkdir(parents=True)
            (group / "cpu.stat").write_text("usage_usec 12345\nuser_usec 10000\n")
            (group / "memory.current").write_text("4096\n")
            properties = {"ControlGroup": "/system.slice/example.service",
                          "ActiveState": "active", "InvocationID": "same"}
            result = read_service(properties, root)
            self.assertEqual(result["cpu_usage_usec"], 12345)
            self.assertEqual(result["memory_bytes"], 4096)
            (group / "memory.current").unlink()
            self.assertIsNone(read_service(properties, root)["memory_bytes"])
            self.assertIsNone(read_service({"ActiveState": "inactive"}, root)["cpu_usage_usec"])
            with self.assertRaises(ValueError):
                read_service({"ControlGroup": "/../../outside"}, root)

    @patch("measure_ids_resources.subprocess.run")
    def test_unit_metadata_must_cover_all_installed_components(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 0, "\n\n".join(f"Id={unit}\nActiveState=active\nInvocationID=same"
                               for unit in SERVICES + TIMERS))
        self.assertEqual(set(read_units()), set(SERVICES + TIMERS))
        run.return_value = subprocess.CompletedProcess([], 0, "Id=unrelated.service\n")
        with self.assertRaises(ValueError):
            read_units()
