"""Verify a controlled incident through the installed timer and authenticated dashboard."""

import argparse
import base64
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from datetime import datetime, timezone
from html import escape
from http.client import HTTPConnection, HTTPException
from pathlib import Path
from urllib.parse import urlencode

from incident_store import show_incident, validate_incident


def request(path: str, authorization: str = "") -> tuple[int, dict, str]:
    connection = HTTPConnection("127.0.0.1", 8080, timeout=10)
    try:
        headers = {"Authorization": authorization} if authorization else {}
        connection.request("GET", path, headers=headers)
        response = connection.getresponse()
        return response.status, dict(response.getheaders()), response.read().decode("utf-8")
    finally:
        connection.close()


def timer_pass() -> str:
    """Identify a completed successful pass without invoking the processor directly."""
    result = subprocess.run(
        ["/usr/bin/systemctl", "show", "networking-ids-incidents.service", "--no-pager",
         "--property=ActiveState,Result,InactiveEnterTimestampMonotonic"],
        capture_output=True, text=True, timeout=3, check=True,
    )
    values = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
    completed = values.get("InactiveEnterTimestampMonotonic", "")
    if (values.get("ActiveState") == "inactive" and values.get("Result") == "success"
            and completed.isdigit() and int(completed) > 0):
        return completed
    return ""


def stored_count(incident_id: str) -> int:
    code = """import sqlite3, sys
from pathlib import Path
uri = Path('/var/lib/networking-ids-incidents/incidents.sqlite3').as_uri() + '?mode=ro'
with sqlite3.connect(uri, uri=True) as database:
    print(database.execute('SELECT count(*) FROM incidents WHERE incident_id = ?', (sys.argv[1],)).fetchone()[0])
"""
    result = subprocess.run(
        ["sudo", "-n", "-u", "networking-ids-incidents", "/usr/bin/python3", "-B", "-I",
         "-c", code, incident_id], capture_output=True, text=True, timeout=5, check=True,
    )
    return int(result.stdout)


def expected_incident(lab_output: Path) -> dict:
    text = lab_output.read_text(encoding="utf-8")
    identity = re.search(r"^Incident ID: (incident-[0-9a-f]{64})$", text, re.MULTILINE)
    folder = re.search(r"^Lab files: (.+)$", text, re.MULTILINE)
    if identity is None or folder is None or "Live incident check passed:" not in text:
        raise ValueError("controlled live lab did not produce a verified incident")
    database_path = Path(folder[1]) / "incidents.sqlite3"
    with closing(sqlite3.connect(database_path.resolve().as_uri() + "?mode=ro", uri=True)) as database:
        incident = show_incident(database, identity[1])
    validate_incident(incident)
    if [len(alert["evidence_ids"]) for alert in incident["alerts"]] != [5, 5]:
        raise ValueError("expected five evidence references from each detector")
    return incident


def check(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify(expected: dict, authorization: str, checks: dict) -> None:
    incident_path = "/incidents/" + expected["incident_id"]
    export_path = incident_path + "/export"
    # The timer must save the controlled incident in its own database.
    first_pass = ""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        status, headers, body = request(export_path, authorization)
        if status == 200:
            received = json.loads(body)
            validate_incident(received)
            check(received == expected, "automatic incident differs from the controlled evidence")
            first_pass = timer_pass()
            if first_pass:
                break
        elif status != 404:
            raise ValueError(f"waiting for the automatic incident returned HTTP {status}")
        time.sleep(0.5)
    check(bool(first_pass), "timer did not publish the controlled incident within 60 seconds")
    checks["automatic_incident_matches_live_evidence"] = True
    check(headers.get("Content-Type") == "application/json; charset=utf-8",
          "export did not have the JSON content type")
    check(headers.get("Content-Disposition") ==
          f'attachment; filename="{expected["incident_id"]}.json"', "export filename did not match")
    checks["json_download"] = True

    host = expected["target_host"]
    filters = {"source": expected["source_ip"], "host": host,
               "since": expected["last_observed"], "until": expected["last_observed"]}
    filtered_path = "/?" + urlencode(filters)
    status, _, listing = request(filtered_path, authorization)
    check(status == 200 and incident_path in listing, "combined source, host, and UTC filters failed")
    checks["incident_filters"] = True
    status, _, detail = request(incident_path, authorization)
    check(status == 200 and "Port scan evidence" in detail and "SSH failure evidence" in detail,
          "incident detail did not show both evidence sections")
    for alert in expected["alerts"]:
        for evidence_id in alert["evidence_ids"]:
            check(escape(evidence_id) in detail, "incident detail was missing a controlled evidence reference")
    checks["incident_details"] = True
    status, _, hosts = request("/hosts", authorization)
    check(status == 200 and f'data-host="{escape(host)}"' in hosts,
          "host summary did not include the controlled target")
    checks["host_summary"] = True
    status, _, health = request("/health", authorization)
    check(status == 200, "sensor health did not load")
    for unit in ("networking-ids-ssh.service", "networking-ids-tcp.service", "networking-ids-incidents.timer"):
        check(f'data-unit="{unit}" data-state="active"' in health, "a monitored component is not active")
    checks["sensor_health"] = True

    # Waiting for a recent traffic snapshot also tests that its independent timer runs.
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        status, _, traffic = request("/traffic", authorization)
        if status == 200 and "Current snapshot" in traffic and "saved observations" in traffic:
            break
        time.sleep(0.5)
    check(status == 200 and "Current snapshot" in traffic and "saved observations" in traffic,
          "traffic summary did not provide a current snapshot")
    checks["current_traffic_summary"] = True
    for path in ("/", "/hosts", "/health", "/traffic", filtered_path, incident_path, export_path):
        check(request(path)[0] == 401, "a dashboard route allowed unauthenticated access")
    checks["authentication"] = True

    # Require a later completed timer pass, then check one persistent record and identical export.
    completed = ""
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        completed = timer_pass()
        if completed and completed != first_pass:
            break
        time.sleep(0.5)
    check(bool(completed) and completed != first_pass, "a second automatic timer pass was not observed")
    check(stored_count(expected["incident_id"]) == 1, "expected exactly one persistent incident")
    status, _, repeated = request(export_path, authorization)
    check(status == 200 and json.loads(repeated) == expected, "replay changed the exported incident")
    checks["automatic_replay_without_duplicates"] = True


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lab-output", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    started = time.monotonic()
    report = {"checked_at": datetime.now(timezone.utc).isoformat(), "status": "failed", "checks": {}}
    try:
        password = sys.stdin.buffer.read().strip()
        authorization = "Basic " + base64.b64encode(b"ids:" + password).decode("ascii")
        expected = expected_incident(args.lab_output)
        verify(expected, authorization, report["checks"])
        report["status"] = "passed"
        report["evidence_counts"] = [len(alert["evidence_ids"]) for alert in expected["alerts"]]
    except (OSError, ValueError, HTTPException, sqlite3.Error, subprocess.SubprocessError) as error:
        report["error"] = str(error)
    report["verification_seconds"] = round(time.monotonic() - started, 3)
    # Keep the result local and avoid putting addresses, evidence IDs, or credentials in this report.
    with args.report.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2)
        output.write("\n")
    if report["status"] != "passed":
        parser.exit(1, f"IDS end-to-end check failed: {report.get('error', 'unknown failure')}\n")


if __name__ == "__main__":
    main()
