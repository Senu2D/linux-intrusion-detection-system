"""Exercise the real collector schemas, bounded exports, and incident replay."""

import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from ssh_journal_collector import SCHEMA, save_batch
from test_incident_correlation import PROJECT, run


def journal_failures(source: str) -> list[dict]:
    return [
        {"MESSAGE": f"Failed password for invalid user lab from {source} port 50000 ssh2",
         "__CURSOR": f"{source}-{index}",
         "__REALTIME_TIMESTAMP": str((1767261620 + index * 10) * 1_000_000),
         "_HOSTNAME": "lab-kali"}
        for index in range(5)
    ]


class StoredPipelineTests(unittest.TestCase):
    def test_from_collector_databases_to_one_stable_incident(self):
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            tcp_db, ssh_db, incidents_db = (folder / name for name in ("tcp.sqlite3", "ssh.sqlite3", "incidents.sqlite3"))
            capture = (PROJECT / "samples" / "tcp_syn_capture.txt").read_text(encoding="utf-8")
            raw = folder / "capture.txt"
            raw.write_text(capture + "\n" + capture.replace("192.0.2.10", "192.0.2.99"), encoding="utf-8")
            result = run("tcp_observation_store.py", "--db", tcp_db, "collect", raw, "--interface", "lab")
            self.assertEqual(result.returncode, 0, result.stderr)
            with closing(sqlite3.connect(ssh_db)) as database:
                database.executescript(SCHEMA)
                self.assertEqual(save_batch(database, "ssh.service", None, journal_failures("192.0.2.10")), (5, 1))
                self.assertEqual(save_batch(database, "ssh.service", "192.0.2.10-4", journal_failures("192.0.2.99")), (5, 1))

            tcp = run("collector_evidence_export.py", "tcp", tcp_db, "--source", "192.0.2.10")
            ssh = run("collector_evidence_export.py", "ssh", ssh_db, "--source", "192.0.2.10")
            self.assertEqual(tcp.returncode, 0, tcp.stderr)
            self.assertEqual(ssh.returncode, 0, ssh.stderr)
            self.assertEqual(len(tcp.stdout.splitlines()), 6)
            self.assertEqual(len(json.loads(ssh.stdout)), 1)
            tcp_path, ssh_path = folder / "tcp.jsonl", folder / "ssh.json"
            tcp_path.write_text(tcp.stdout, encoding="utf-8")
            ssh_path.write_text(ssh.stdout, encoding="utf-8")

            args = ("--tcp", tcp_path, "--ssh", ssh_path, "--host-map",
                    PROJECT / "samples" / "correlation_hosts.json", "--db", incidents_db)
            for saved, already in [(1, 0), (0, 1)]:
                result = run("stored_incident_pipeline.py", *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                report = json.loads(result.stdout)
                self.assertEqual((report["matched_incidents"], report["saved"], report["already_present"]),
                                 (1, saved, already))

            with closing(sqlite3.connect(incidents_db)) as database:
                (details,), = database.execute("SELECT details FROM incidents")
            self.assertEqual([len(alert["evidence_ids"]) for alert in json.loads(details)["alerts"]], [5, 5])
