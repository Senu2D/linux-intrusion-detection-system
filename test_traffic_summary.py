"""Verify summary counts, atomic publication, empty data, and safe display."""

import json
import sqlite3
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from tcp_observation_store import SCHEMA
from traffic_summary import analytics_content, publish, summarize, traffic_content


class TrafficSummaryTests(unittest.TestCase):
    def setUp(self):
        self.folder = TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.database_path = Path(self.folder.name) / "tcp.sqlite3"
        self.output = Path(self.folder.name) / "summary.json"
        self.database = sqlite3.connect(self.database_path)
        self.addCleanup(self.database.close)
        self.database.executescript(SCHEMA)

    def add(self, event_id, timestamp, source, port):
        self.database.execute("INSERT INTO tcp_observations VALUES (?, ?, ?, ?)",
                              (event_id, timestamp, 1, json.dumps(
                                  {"source_ip": source, "destination_port": port})))
        self.database.commit()

    def test_summary_counts_groups_latest_and_replay(self):
        self.add("a", "2026-11-18T10:00:00+00:00", "192.0.2.1", 22)
        self.add("b", "2026-11-18T10:01:00+00:00", "192.0.2.1", 80)
        self.add("c", "2026-11-18T10:02:00+00:00", "192.0.2.2", 22)
        publish(self.database_path, self.output)
        result = json.loads(self.output.read_text())
        self.assertEqual(result["total"], 3)
        self.assertEqual(result["sources"], [{"value": "192.0.2.1", "count": 2},
                                             {"value": "192.0.2.2", "count": 1}])
        self.assertEqual(result["ports"], [{"value": 22, "count": 2}, {"value": 80, "count": 1}])
        self.assertEqual(result["latest_observed"], "2026-11-18T10:02:00+00:00")
        self.assertEqual(result["latest_event"], {"source_ip": "192.0.2.2", "destination_port": 22})
        publish(self.database_path, self.output)
        self.assertEqual(json.loads(self.output.read_text())["total"], 3)
        self.assertEqual(list(self.output.parent.glob("tmp*")), [])

    def test_empty_missing_and_failed_publication(self):
        self.assertEqual(summarize(self.database)["total"], 0)
        publish(self.database_path, self.output)
        self.assertIn("No observations yet", traffic_content(self.output))
        self.assertIn("unavailable", traffic_content(self.output.with_name("missing.json")))
        self.database.execute("DROP TABLE tcp_observations")
        self.database.commit()
        previous = self.output.read_bytes()
        with self.assertRaises(sqlite3.Error):
            publish(self.database_path, self.output)
        self.assertEqual(self.output.read_bytes(), previous)

    def test_staleness_and_html_escaping(self):
        self.add("a", "<script>time</script>", "<script>source</script>", 22)
        publish(self.database_path, self.output)
        summary = json.loads(self.output.read_text())
        summary["generated_at"] = (datetime.now(timezone.utc) - timedelta(minutes=2)).isoformat()
        self.output.write_text(json.dumps(summary))
        body = traffic_content(self.output)
        self.assertIn("Snapshot is stale", body)
        self.assertIn("&lt;script&gt;source&lt;/script&gt;", body)
        self.assertNotIn("<script>", body)

    def test_analytics_panel_settings_order_limit_and_escaping(self):
        for count in range(1, 8):
            for observation in range(count):
                self.add(f"{count}-{observation}", "2026-11-18T10:00:00+00:00",
                         f"<source-{count}>", 100 + count)
        publish(self.database_path, self.output)
        body = analytics_content(
            "view1=table&order1=least&limit1=5&view2=bar&limit2=5", self.output
        )
        self.assertEqual(body.count('<th scope="row">'), 5)
        self.assertEqual(body.count("<meter"), 5)
        self.assertLess(body.index("&lt;source-1&gt;"), body.index("&lt;source-5&gt;"))
        self.assertNotIn("&lt;source-6&gt;", body)
        self.assertNotIn("<source-", body)
        self.assertIn('<option value="table" selected>', body)
        self.assertIn('max="7" value="7"', body)

    def test_analytics_invalid_options_and_unavailable_snapshot(self):
        for query in ("group1=host", "view2=", "limit1=0", "view1=bar&view1=table", "extra=1"):
            with self.subTest(query=query), self.assertRaises(ValueError):
                analytics_content(query, self.output)
        self.assertIn("Traffic snapshot unavailable", analytics_content("", self.output))
        publish(self.database_path, self.output)
        self.assertEqual(analytics_content("", self.output).count("No observations in this snapshot"), 2)
