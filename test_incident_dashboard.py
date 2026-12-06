"""Exercise the authenticated dashboard against a temporary incident database."""

import base64
import json
import re
import sqlite3
import unittest
from contextlib import closing
from http.client import HTTPConnection
from html import unescape
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from urllib.parse import urlencode

from incident_correlation import SCAN_RULE, SSH_RULE, stable_id
from incident_dashboard import DashboardServer
from incident_store import SCHEMA, save_incidents


class DashboardTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.database = Path(folder.name) / "incidents.sqlite3"
        self.timestamp = "2026-01-01T10:00:00Z"
        self.incident_id = stable_id("incident-", ["scan-alert", "ssh-alert"])
        self.server = DashboardServer(self.database, b"test-password-only", port=0)
        self.addCleanup(self.server.server_close)
        worker = Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(worker.join)
        self.addCleanup(self.server.shutdown)
        self.authorization = "Basic " + base64.b64encode(b"ids:test-password-only").decode("ascii")

    def get(self, path, **headers):
        with closing(HTTPConnection("127.0.0.1", self.server.server_port, timeout=2)) as connection:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            return response.status, dict(response.getheaders()), response.read().decode("utf-8")

    def test_authentication_covers_incidents_and_styles(self):
        for path in ("/", f"/incidents/{self.incident_id}",
                     f"/incidents/{self.incident_id}/export", "/style.css", "/health", "/api/health", "/traffic", "/hosts", "/analytics?view1=table"):
            with self.subTest(path=path):
                status, headers, _ = self.get(path)
                self.assertEqual(status, 401)
                self.assertIn("Basic", headers["WWW-Authenticate"])
        self.assertEqual(self.get("/", Authorization="Basic ?!")[0], 401)
        self.assertEqual(self.get("/", Authorization="Basic aWRzOndyb25n")[0], 401)
        self.assertEqual(self.get("/style.css", Authorization=self.authorization)[0], 200)

    def test_health_api_does_not_require_an_incident_database(self):
        with patch("sensor_health.subprocess.run", side_effect=FileNotFoundError):
            status, headers, body = self.get("/api/health", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
        self.assertEqual(headers["Cache-Control"], "no-store")
        snapshot = json.loads(body)
        self.assertEqual(snapshot["pipeline"], "legacy")
        self.assertEqual(len(snapshot["sensors"]), 3)
        self.assertEqual(snapshot["sensors"][-1]["job"]["outcome"], "unknown")
        self.assertFalse(self.database.exists())

    def test_analytics_queries_are_authenticated_and_validated(self):
        with patch("incident_dashboard.analytics_content", return_value="<h1>Traffic analytics</h1>") as render:
            status, headers, body = self.get("/analytics?view1=table", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertIn("Traffic analytics", body)
        self.assertEqual(headers["Cache-Control"], "no-store")
        render.assert_called_once_with("view1=table")
        self.assertEqual(self.get("/analytics?view1=unknown", Authorization=self.authorization)[0], 400)
        self.assertFalse(self.database.exists())

    def test_health_works_when_incident_database_is_missing(self):
        with patch("sensor_health.subprocess.run", side_effect=FileNotFoundError):
            status, headers, body = self.get("/health", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertIn("Sensor health", body)
        self.assertEqual(body.count('data-state="unknown"'), 3)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertFalse(self.database.exists())

    def test_traffic_works_independently_of_incident_database(self):
        with patch("incident_dashboard.traffic_content", return_value="<h1>Traffic summary</h1>"):
            status, headers, body = self.get("/traffic", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("Traffic summary", body)
        self.assertFalse(self.database.exists())

    def test_saved_incident_lists_and_shows_both_evidence_sets_safely(self):
        alerts = [
            {"alert_id": alert_id, "rule": rule, "evidence_ids": [evidence],
             "first_observed": self.timestamp, "last_observed": self.timestamp}
            for alert_id, rule, evidence in [
                ("scan-alert", SCAN_RULE, "<script>scan</script>"),
                ("ssh-alert", SSH_RULE, "ssh&event"),
            ]
        ]
        incident = {
            "incident_id": self.incident_id, "rule": "port_scan_then_ssh_failures",
            "source_ip": "192.0.2.10", "destination_ip": "192.0.2.20", "target_host": "<lab>",
            "first_observed": self.timestamp, "last_observed": self.timestamp,
            "correlation_window_seconds": 120, "alerts": alerts,
        }
        save_incidents(self.database, [incident])
        path = f"/incidents/{self.incident_id}"
        status, headers, listing = self.get("/", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertIn(f'href="{path}"', listing)
        self.assertIn("&lt;lab&gt;", listing)
        status, _, detail = self.get(path, Authorization=self.authorization)
        self.assertEqual(status, 200)
        for expected in ("Port scan evidence", "SSH failure evidence", SCAN_RULE, SSH_RULE,
                         "&lt;script&gt;scan&lt;/script&gt;", "ssh&amp;event"):
            self.assertIn(expected, detail)
        self.assertNotIn("<script>", detail)
        self.assertIn(f'href="{path}/export"', detail)
        status, headers, exported = self.get(path + "/export", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/json; charset=utf-8")
        self.assertEqual(headers["Content-Disposition"],
                         f'attachment; filename="{self.incident_id}.json"')
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(json.loads(exported), incident)
        self.assertEqual(self.get(path + "/export", Authorization=self.authorization)[2], exported)
        status, _, hosts = self.get("/hosts", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertIn('data-host="&lt;lab&gt;" data-count="1"', hosts)
        self.assertIn('href="/?host=%3Clab%3E"', hosts)
        self.assertNotIn("<lab>", hosts)
        for filters in ({"source": "192.0.2.10"}, {"host": "<lab>"},
                        {"source": "192.0.2.10", "host": "<lab>"}):
            status, _, filtered = self.get("/?" + urlencode(filters), Authorization=self.authorization)
            self.assertEqual(status, 200)
            self.assertIn(f'href="{path}"', filtered)
        for filters in ({"source": "192.0.2.1"}, {"host": "lab"},
                        {"source": "192.0.2.10", "host": "other"},
                        {"source": "' OR 1=1 --"}):
            status, _, filtered = self.get("/?" + urlencode(filters), Authorization=self.authorization)
            self.assertEqual(status, 200)
            self.assertIn("No incidents match these filters.", filtered)
            self.assertNotIn(f'href="{path}"', filtered)
        status, _, filtered = self.get("/?" + urlencode({"host": '<script>"'}),
                                       Authorization=self.authorization)
        self.assertIn("&lt;script&gt;&quot;", filtered)
        self.assertNotIn("<script>", filtered)
        with closing(sqlite3.connect(self.server.database_uri, uri=True)) as database:
            with self.assertRaises(sqlite3.OperationalError):
                database.execute("DELETE FROM incidents")

    def test_filter_validation_and_authentication(self):
        self.assertEqual(self.get("/?source=example")[0], 401)
        for query in ("source=a&source=b", "unknown=value", "host=" + "a" * 129,
                      "source=%00", "source=a&host=b&extra=c", "source=%FF",
                      "since=invalid", "before=invalid",
                      "since=2026-01-02T00:00&until=2026-01-01T00:00"):
            self.assertEqual(self.get("/?" + query, Authorization=self.authorization)[0], 400)

    def test_history_pages_keep_tied_timestamps_and_survive_new_inserts(self):
        timestamp = "2026-01-01T10:00:00.000000+00:00"
        with closing(sqlite3.connect(self.database)) as database, database:
            database.execute(SCHEMA)
            for number in range(1, 57):
                record = {"incident_id": f"incident-{number:064x}",
                          "rule": "port_scan_then_ssh_failures", "last_observed": timestamp,
                          "source_ip": "192.0.2.10", "target_host": "lab-kali"}
                database.execute("INSERT INTO incidents VALUES (?, ?, ?)",
                                 (record["incident_id"], timestamp, json.dumps(record)))
        query = "/?" + urlencode({"source": "192.0.2.10", "host": "lab-kali",
                                   "since": "2026-01-01T15:30:00+05:30",
                                   "until": "2026-01-01T10:00:00Z"})
        status, _, first = self.get(query, Authorization=self.authorization)
        self.assertEqual(status, 200)
        ids = set(re.findall(r'href="/incidents/(incident-[0-9a-f]{64})"', first))
        self.assertEqual(len(ids), 50)
        older = unescape(re.search(r'href="([^"]+)">Older incidents', first)[1])
        with closing(sqlite3.connect(self.database)) as database, database:
            # This tied timestamp sorts before the first page, exposing offset-based page shifts.
            record["incident_id"] = "incident-" + "0" * 64
            database.execute("INSERT INTO incidents VALUES (?, ?, ?)",
                             (record["incident_id"], timestamp, json.dumps(record)))
        status, _, second = self.get(older, Authorization=self.authorization)
        self.assertEqual(status, 200)
        remaining = set(re.findall(r'href="/incidents/(incident-[0-9a-f]{64})"', second))
        self.assertEqual(len(remaining), 6)
        self.assertFalse(ids & remaining)
        self.assertNotIn(">Older incidents", second)
        self.assertIn(">Newest incidents", second)
        self.assertEqual(self.get(older)[0], 401)
        self.assertEqual(self.get("/?before=incident-" + "e" * 64,
                                  Authorization=self.authorization)[0], 400)
        status, _, empty = self.get("/?since=2026-01-02T00:00",
                                    Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertIn("No incidents match these filters.", empty)
        status, _, hosts = self.get("/hosts", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertIn('data-host="lab-kali" data-count="57"', hosts)

    def test_rejects_other_hosts_and_handles_missing_data(self):
        status, _, _ = self.get("/", Host="example.test", Authorization=self.authorization)
        self.assertEqual(status, 400)
        self.assertEqual(self.get("/", Authorization=self.authorization)[0], 503)
        self.assertFalse(self.database.exists())
        save_incidents(self.database, [])
        status, _, body = self.get("/", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertIn("No incidents have been saved", body)
        status, _, hosts = self.get("/hosts", Authorization=self.authorization)
        self.assertEqual(status, 200)
        self.assertIn("No hosts with saved incidents yet.", hosts)
        self.assertEqual(self.get(f"/incidents/{self.incident_id}", Authorization=self.authorization)[0], 404)
        self.assertEqual(self.get(f"/incidents/{self.incident_id}/export",
                                  Authorization=self.authorization)[0], 404)
        self.assertEqual(self.get("/incidents/../../export", Authorization=self.authorization)[0], 404)
