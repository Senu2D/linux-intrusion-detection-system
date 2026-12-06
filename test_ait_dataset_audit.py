"""Verify schema provenance, password coverage, labels, and checksum rejection."""

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from audit_ait_ads import audit, inspect_records


def alert(message="ordinary event", groups=None):
    return {"id": "external-event-1", "@timestamp": "2022-01-24T03:01:00Z",
            "agent": {"name": "collector"}, "predecoder": {"hostname": "lab-host"},
            "full_log": message, "rule": {"id": "test-rule", "groups": groups or []}}


class DatasetAuditTests(unittest.TestCase):
    def test_original_host_and_timestamp_are_preserved(self):
        record = alert("Jan 24 lab-host sshd: Failed password for invalid user demo from 192.0.2.10 port 12345 ssh2",
                       ["sshd"])
        result = inspect_records([json.dumps(record).encode()])
        self.assertEqual(result["counts"]["failed_password_pattern_records"], 1)
        self.assertEqual(result["agent_names"], ["collector"])
        self.assertEqual(result["predecoder_host_names"], ["lab-host"])
        self.assertEqual(result["exported_timestamp_min_utc"], "2022-01-24T03:01:00+00:00")
        self.assertEqual(result["field_presence"]["@timestamp"], 1)

    def test_export_wrapper_and_missing_password_are_not_fabricated(self):
        row = {"_id": "export-id", "_source": alert("successful session", ["sshd"])}
        result = inspect_records([json.dumps(row).encode()])
        self.assertEqual(result["counts"]["records_with_exported_identity"], 1)
        self.assertEqual(result["counts"]["sshd_group_records"], 1)
        self.assertEqual(result["counts"]["failed_password_pattern_records"], 0)

    def test_complete_audit_checks_files_phase_labels_and_all_scenarios(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            positive = alert("Failed password for demo from 192.0.2.10 port 1234 ssh2", ["sshd"])
            with ZipFile(root / "ait_ads.zip", "w") as archive:
                archive.writestr("russellmitchell_wazuh.json", json.dumps(alert()) + "\n")
                archive.writestr("fox_wazuh.json", json.dumps(positive) + "\n")
            (root / "labels.csv").write_text(
                "scenario,attack,start,end\nrussellmitchell,service_scans,1642993260,1642993261\n")
            (root / "server_mapping.yaml").write_text(
                "server:\n  hostname: lab-host\n  default_ipv4_address: 192.0.2.20\n")
            metadata = {"id": 8263181, "metadata": {"version": "1", "license": {"id": "cc-by-4.0"}},
                        "files": []}
            for name in ("ait_ads.zip", "labels.csv"):
                data = (root / name).read_bytes()
                metadata["files"].append({"key": name, "size": len(data),
                                          "checksum": "md5:" + hashlib.md5(data).hexdigest()})
            (root / "record_8263181.json").write_text(json.dumps(metadata))
            report = audit(root, "russellmitchell")
            self.assertTrue(all(item["verified"] for item in report["verified_files"]))
            self.assertEqual(report["attack_phases"][0]["start_utc"], "2022-01-24T03:01:00+00:00")
            self.assertEqual(report["all_scenario_password_screen"][1]["failed_password_pattern_records"], 1)
            self.assertEqual(report["host_mapping"]["observed_hostnames_without_mapping"], [])
            (root / "labels.csv").write_text("changed")
            with self.assertRaisesRegex(ValueError, "mismatch"):
                audit(root, "russellmitchell")

    def test_malformed_sources_fail_explicitly(self):
        for record in ([1], {"_source": "invalid"}, dict(alert(), rule={"groups": "sshd"})):
            with self.subTest(record=record), self.assertRaises(ValueError):
                inspect_records([json.dumps(record).encode()])
