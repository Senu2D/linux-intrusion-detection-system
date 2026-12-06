"""Verify incident correlation and storage using the real detector commands."""

import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory


PROJECT = Path(__file__).resolve().parent
HOST_MAP = PROJECT / "samples" / "correlation_hosts.json"


def run(script: str, *args):
    return subprocess.run([sys.executable, "-B", str(PROJECT / script), *map(str, args)],
                          capture_output=True, text=True, encoding="utf-8", check=False)


class CorrelationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "network.jsonl"
            observations = run("tcp_connection_events.py", PROJECT / "samples" / "tcp_syn_capture.txt",
                               "--interface", "lab")
            observations.check_returncode()
            path.write_text(observations.stdout, encoding="utf-8")
            scan_result = run("port_scan_detector.py", path)
            ssh_result = run("ssh_detector.py", PROJECT / "samples" / "correlation_ssh_events.jsonl")
            scan_result.check_returncode()
            ssh_result.check_returncode()
            cls.scan, = json.loads(scan_result.stdout)
            cls.ssh, = json.loads(ssh_result.stdout)

    def correlate(self, scans, ssh_alerts, *options):
        with TemporaryDirectory() as folder:
            scan_path = Path(folder) / "scans.json"
            ssh_path = Path(folder) / "ssh.json"
            scan_path.write_text(json.dumps(scans), encoding="utf-8")
            ssh_path.write_text(json.dumps(ssh_alerts), encoding="utf-8")
            return run("incident_correlation.py", "--scans", scan_path, "--ssh", ssh_path,
                       "--host-map", HOST_MAP, *options)

    def incidents(self, scans, ssh_alerts, *options):
        result = self.correlate(scans, ssh_alerts, *options)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_related_alerts_keep_both_sets_of_evidence(self):
        incident, = self.incidents([self.scan], [self.ssh])
        self.assertEqual(incident["target_host"], "lab-kali")
        self.assertEqual([item["evidence_ids"] for item in incident["alerts"]],
                         [sorted(self.scan["evidence_ids"]), sorted(self.ssh["evidence_ids"])])

    def test_source_and_target_must_both_match(self):
        for different in [dict(self.ssh, source_ip="192.0.2.44"), dict(self.ssh, target_host="other-host")]:
            with self.subTest(alert=different["target_host"], source=different["source_ip"]):
                self.assertEqual(self.incidents([self.scan], [different]), [])
        unmapped_scan = dict(self.scan, destination_ip="192.0.2.44")
        self.assertEqual(self.incidents([unmapped_scan], [self.ssh]), [])

    def test_order_and_window(self):
        early_ssh = dict(self.ssh, first_failure="2026-01-01T10:00:09Z")
        self.assertEqual(self.incidents([self.scan], [early_ssh]), [])
        self.assertEqual(self.incidents([self.scan], [self.ssh], "--window-seconds", "49"), [])
        self.assertEqual(len(self.incidents([self.scan], [self.ssh], "--window-seconds", "50")), 1)

    def test_replay_keeps_one_incident_with_a_stable_id(self):
        expected = self.incidents([self.scan], [self.ssh])
        replay = dict(self.scan, evidence_ids=list(reversed(self.scan["evidence_ids"])))
        self.assertEqual(self.incidents([replay, self.scan], [self.ssh, self.ssh]), expected)

    def test_latest_eligible_scan_wins(self):
        later_scan = dict(self.scan, last_observed="2026-01-01T10:00:15Z")
        incident, = self.incidents([later_scan, self.scan], [self.ssh])
        self.assertEqual(incident["alerts"][0]["last_observed"], "2026-01-01T10:00:15+00:00")

    def test_malformed_alert_fails_without_partial_output(self):
        result = self.correlate([self.scan], [self.ssh, dict(self.ssh, evidence_ids=[])])
        self.assertEqual(result.returncode, 1)
        self.assertIn("alert 2", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_storage_reopens_and_replays_without_duplicates(self):
        incident, = self.incidents([self.scan], [self.ssh])
        with TemporaryDirectory() as folder:
            database = Path(folder) / "incidents.sqlite3"
            source = Path(folder) / "incidents.json"
            source.write_text(json.dumps([incident]), encoding="utf-8")
            saved = run("incident_store.py", "--db", database, "save", source)
            self.assertEqual(saved.returncode, 0, saved.stderr)
            self.assertEqual(json.loads(saved.stdout), {"saved": 1, "already_present": 0})

            wider = dict(incident, correlation_window_seconds=180)
            source.write_text(json.dumps([incident, wider]), encoding="utf-8")
            replay = run("incident_store.py", "--db", database, "save", source)
            self.assertEqual(replay.returncode, 0, replay.stderr)
            self.assertEqual(json.loads(replay.stdout), {"saved": 0, "already_present": 2})

            listed = run("incident_store.py", "--db", database, "list")
            self.assertEqual(listed.returncode, 0, listed.stderr)
            summary, = json.loads(listed.stdout)
            self.assertEqual(summary["incident_id"], incident["incident_id"])
            shown = run("incident_store.py", "--db", database, "show", incident["incident_id"])
            self.assertEqual(shown.returncode, 0, shown.stderr)
            self.assertEqual(json.loads(shown.stdout), incident)

    def test_conflicting_replay_rolls_back_new_records_in_the_same_batch(self):
        incident, = self.incidents([self.scan], [self.ssh])
        other_ssh = dict(self.ssh, evidence_ids=["alternate-evidence"])
        other_incident, = self.incidents([self.scan], [other_ssh])
        with TemporaryDirectory() as folder:
            database = Path(folder) / "incidents.sqlite3"
            source = Path(folder) / "incidents.json"
            source.write_text(json.dumps([incident]), encoding="utf-8")
            saved = run("incident_store.py", "--db", database, "save", source)
            self.assertEqual(saved.returncode, 0, saved.stderr)

            conflict = dict(incident, target_host="different-host")
            source.write_text(json.dumps([other_incident, conflict]), encoding="utf-8")
            rejected = run("incident_store.py", "--db", database, "save", source)
            self.assertEqual(rejected.returncode, 1)
            self.assertIn("conflicts with the stored record", rejected.stderr)
            listed = run("incident_store.py", "--db", database, "list")
            self.assertEqual(listed.returncode, 0, listed.stderr)
            summary, = json.loads(listed.stdout)
            self.assertEqual(summary["incident_id"], incident["incident_id"])

    def test_invalid_import_and_read_do_not_create_a_database(self):
        incident, = self.incidents([self.scan], [self.ssh])
        with TemporaryDirectory() as folder:
            database = Path(folder) / "incidents.sqlite3"
            source = Path(folder) / "incidents.json"
            source.write_text(json.dumps([incident, dict(incident, alerts=[])]), encoding="utf-8")
            rejected = run("incident_store.py", "--db", database, "save", source)
            self.assertEqual(rejected.returncode, 1)
            self.assertIn("incident 2", rejected.stderr)
            missing = run("incident_store.py", "--db", database, "list")
            self.assertEqual(missing.returncode, 1)
            self.assertFalse(database.exists())


if __name__ == "__main__":
    unittest.main()
