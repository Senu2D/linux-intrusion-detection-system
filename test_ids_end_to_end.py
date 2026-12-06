"""Check that the acceptance verifier rejects changed evidence and duplicate storage."""

import json
import unittest
from html import escape
from unittest.mock import patch

from incident_correlation import SCAN_RULE, SSH_RULE, stable_id
from verify_ids_end_to_end import verify


class EndToEndVerifierTests(unittest.TestCase):
    def setUp(self):
        timestamp = "2026-11-18T10:00:00+00:00"
        self.incident = {
            "incident_id": stable_id("incident-", ["scan", "ssh"]),
            "rule": "port_scan_then_ssh_failures", "source_ip": "192.0.2.10",
            "destination_ip": "192.0.2.20", "target_host": "lab-kali",
            "first_observed": timestamp, "last_observed": timestamp,
            "correlation_window_seconds": 120,
            "alerts": [{"rule": rule, "alert_id": identity,
                        "first_observed": timestamp, "last_observed": timestamp,
                        "evidence_ids": [f"{identity}-{number}" for number in range(5)]}
                       for rule, identity in ((SCAN_RULE, "scan"), (SSH_RULE, "ssh"))],
        }
        self.path = "/incidents/" + self.incident["incident_id"]

    def response(self, path, authorization=""):
        if not authorization:
            return 401, {}, ""
        if path.endswith("/export"):
            return 200, {"Content-Type": "application/json; charset=utf-8",
                         "Content-Disposition": f'attachment; filename="{self.incident["incident_id"]}.json"'}, json.dumps(self.incident)
        if path == self.path:
            evidence = " ".join(escape(item) for alert in self.incident["alerts"]
                                for item in alert["evidence_ids"])
            return 200, {}, "Port scan evidence SSH failure evidence " + evidence
        if path == "/hosts":
            return 200, {}, '<tr data-host="lab-kali">'
        if path == "/health":
            return 200, {}, " ".join(
                f'data-unit="{unit}" data-state="active"' for unit in
                ("networking-ids-ssh.service", "networking-ids-tcp.service", "networking-ids-incidents.timer")
            )
        if path == "/traffic":
            return 200, {}, "Current snapshot 6 saved observations"
        return 200, {}, self.path

    def test_accepts_complete_pipeline_and_a_later_successful_timer_pass(self):
        checks = {}
        with patch("verify_ids_end_to_end.request", side_effect=self.response), \
             patch("verify_ids_end_to_end.timer_pass", side_effect=["100", "200"]), \
             patch("verify_ids_end_to_end.stored_count", return_value=1):
            verify(self.incident, "test-auth", checks)
        self.assertEqual(len(checks), 9)
        self.assertTrue(all(checks.values()))

    def test_rejects_a_changed_incident(self):
        altered = dict(self.incident, source_ip="192.0.2.99")
        with patch("verify_ids_end_to_end.request", return_value=(200, {}, json.dumps(altered))):
            with self.assertRaisesRegex(ValueError, "differs"):
                verify(self.incident, "test-auth", {})

    def test_rejects_duplicate_persistent_records(self):
        checks = {}
        with patch("verify_ids_end_to_end.request", side_effect=self.response), \
             patch("verify_ids_end_to_end.timer_pass", side_effect=["100", "200"]), \
             patch("verify_ids_end_to_end.stored_count", return_value=2):
            with self.assertRaisesRegex(ValueError, "exactly one"):
                verify(self.incident, "test-auth", checks)
        self.assertNotIn("automatic_replay_without_duplicates", checks)

    def test_rejects_unauthenticated_dashboard_access(self):
        def public_traffic(path, authorization=""):
            if path == "/traffic" and not authorization:
                return 200, {}, "public traffic"
            return self.response(path, authorization)

        with patch("verify_ids_end_to_end.request", side_effect=public_traffic), \
             patch("verify_ids_end_to_end.timer_pass", return_value="100"):
            with self.assertRaisesRegex(ValueError, "unauthenticated"):
                verify(self.incident, "test-auth", {})
