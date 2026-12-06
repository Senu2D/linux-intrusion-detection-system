"""Verify service-state parsing and failure handling without changing host services."""

import subprocess
import unittest
from unittest.mock import patch

from sensor_health import PREVIEW_SENSORS, SENSORS, health_content, read_sensor


class SensorHealthTests(unittest.TestCase):
    @patch("sensor_health.read_properties")
    def test_active_timer_surfaces_failed_paused_and_successful_jobs(self, properties):
        timer = "networking-ids-receiver.timer"
        for result, status, expected in (("exit-code", "1", "failed"),
                                         ("success", "75", "paused"),
                                         ("success", "0", "active")):
            def read(unit, _fields):
                if unit == "networking-ids-receiver.service":
                    return dict(LoadState="loaded", ActiveState="inactive", Result=result,
                                ExecMainCode="1", ExecMainStatus=status, ExecMainExitTimestampMonotonic="100")
                return dict(LoadState="loaded", ActiveState="active", SubState="waiting")
            properties.side_effect = read
            with self.subTest(status=status):
                html = health_content(receipt_pipeline=True)
                self.assertIn(f'data-unit="{timer}" data-state="{expected}"', html)

    @patch("sensor_health.subprocess.run", side_effect=FileNotFoundError)
    def test_receipt_health_uses_only_preview_units(self, run):
        html = health_content(receipt_pipeline=True)
        self.assertEqual([call.args[0][2] for call in run.call_args_list], list(PREVIEW_SENSORS))
        self.assertTrue(all(unit in html for unit in PREVIEW_SENSORS))
        self.assertTrue(all(unit not in html for unit in SENSORS))

    @patch("sensor_health.subprocess.run")
    def test_running_stopped_failed_and_timer_waiting(self, run):
        for state, detail in (("active", "running"), ("inactive", "dead"),
                              ("failed", "failed"), ("active", "waiting")):
            run.return_value = subprocess.CompletedProcess(
                [], 0, f"LoadState=loaded\nActiveState={state}\nSubState={detail}\n"
            )
            result = read_sensor("networking-ids-incidents.timer")
            self.assertEqual((result["state"], result["detail"]), (state, detail))
        self.assertEqual(run.call_args.args[0][0], "/usr/bin/systemctl")
        self.assertEqual(run.call_args.kwargs["timeout"], 2)

    @patch("sensor_health.subprocess.run")
    def test_missing_malformed_denied_and_timeout(self, run):
        run.return_value = subprocess.CompletedProcess([], 0, "LoadState=not-found\n")
        self.assertEqual(read_sensor("networking-ids-ssh.service")["state"], "not-found")
        for result in (subprocess.CompletedProcess([], 1, ""),
                       subprocess.CompletedProcess([], 0, "LoadState=loaded\n")):
            run.return_value = result
            self.assertEqual(read_sensor("networking-ids-ssh.service")["state"], "unknown")
        run.side_effect = subprocess.TimeoutExpired("systemctl", 2)
        self.assertEqual(read_sensor("networking-ids-ssh.service")["state"], "unknown")

    @patch("sensor_health.subprocess.run")
    def test_other_units_are_rejected_before_starting_a_process(self, run):
        with self.assertRaises(ValueError):
            read_sensor("unrelated.service")
        run.assert_not_called()
