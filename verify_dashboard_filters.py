"""Check exact source and host filters using a saved Kali incident."""

import base64
import argparse
import json
import re
import sys
import time
from html import unescape
from datetime import datetime, timedelta
from http.client import HTTPConnection
from urllib.parse import urlencode

from incident_store import validate_incident


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check-history", action="store_true")
    parser.add_argument("--check-export", action="store_true")
    parser.add_argument("--check-hosts", action="store_true")
    args = parser.parse_args()
    password = sys.stdin.buffer.read().strip()
    authorization = "Basic " + base64.b64encode(b"ids:" + password).decode("ascii")

    def get(path, authenticated=True):
        connection = HTTPConnection("127.0.0.1", 8080, timeout=5)
        try:
            headers = {"Authorization": authorization} if authenticated else {}
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            return response.status, response.read().decode("utf-8")
        finally:
            connection.close()

    for attempt in range(20):
        try:
            status, body = get("/")
            break
        except ConnectionError:
            time.sleep(0.25)
    else:
        raise RuntimeError("dashboard did not start")
    match = re.search(r'href="(/incidents/incident-[0-9a-f]{64})"\s+data-source="([^"]*)" data-host="([^"]*)"', body)
    if status != 200 or not match:
        raise RuntimeError("expected a saved incident with filter metadata")
    incident_path, source, host = map(unescape, match.groups())
    for filters in ({"source": source}, {"host": host}, {"source": source, "host": host}):
        path = "/?" + urlencode(filters)
        status, filtered = get(path)
        if status != 200 or incident_path not in filtered:
            raise RuntimeError("a matching filter did not return the saved incident")
        if get(path, authenticated=False)[0] != 401:
            raise RuntimeError("filtered incidents did not require sign-in")
    status, body = get("/?" + urlencode({"source": "filter-check-no-such-source"}))
    if status != 200 or "No incidents match these filters." not in body:
        raise RuntimeError("nonmatching filter did not show an empty result")
    status, detail = get(incident_path)
    if status != 200:
        raise RuntimeError("saved incident details did not open")
    if args.check_export or args.check_hosts:
        export_path = incident_path + "/export"
        connection = HTTPConnection("127.0.0.1", 8080, timeout=5)
        try:
            connection.request("GET", export_path, headers={"Authorization": authorization})
            response = connection.getresponse()
            data = response.read().decode("utf-8")
            expected_id = incident_path.rsplit("/", 1)[1]
            if (response.status != 200
                    or response.getheader("Content-Type") != "application/json; charset=utf-8"
                    or response.getheader("Content-Disposition") !=
                    f'attachment; filename="{expected_id}.json"'):
                raise RuntimeError("incident export did not return a JSON download")
        finally:
            connection.close()
        exported = json.loads(data)
        validate_incident(exported)
        if exported["incident_id"] != expected_id:
            raise RuntimeError("exported incident did not match the selected incident")
        for alert in exported["alerts"]:
            for evidence_id in alert["evidence_ids"]:
                if evidence_id not in unescape(detail):
                    raise RuntimeError("exported evidence did not appear in the incident page")
        if get(export_path, authenticated=False)[0] != 401:
            raise RuntimeError("incident export did not require sign-in")
        status, repeated = get(export_path)
        if status != 200 or json.loads(repeated) != exported:
            raise RuntimeError("repeated export changed the incident record")
    if args.check_hosts:
        status, hosts = get("/hosts")
        if status != 200:
            raise RuntimeError("host page did not load")
        rows = re.findall(r'<tr data-host="([^"]*)" data-count="([0-9]+)">[\s\S]*?<time>([^<]+)</time>', hosts)
        counts = {unescape(name): int(count) for name, count, _ in rows}
        if counts.get(host, 0) < 1:
            raise RuntimeError("saved incident host was missing from the host page")
        latest = {unescape(name): datetime.fromisoformat(unescape(value))
                  for name, _, value in rows}
        if latest[host] < datetime.fromisoformat(exported["last_observed"]):
            raise RuntimeError("host latest observation was older than its saved incident")
        host_path = "/?" + urlencode({"host": host})
        if f'href="{host_path}"' not in unescape(hosts):
            raise RuntimeError("host page did not link to its incident list")
        status, listing = get(host_path)
        if status != 200 or incident_path not in listing:
            raise RuntimeError("host link did not show the selected incident")
        if get("/hosts", authenticated=False)[0] != 401:
            raise RuntimeError("host page did not require sign-in")
    if args.check_history:
        observed = re.search(r"<dt>Last observed</dt><dd>([^<]+)</dd>", detail)
        if observed is None:
            raise RuntimeError("incident observation time was missing")
        instant = datetime.fromisoformat(unescape(observed[1]))
        exact = {"source": source, "host": host,
                 "since": instant.isoformat(), "until": instant.isoformat()}
        status, listing = get("/?" + urlencode(exact))
        if status != 200 or incident_path not in listing:
            raise RuntimeError("inclusive time range did not include the saved incident")
        later = {"source": source, "host": host,
                 "since": (instant + timedelta(microseconds=1)).isoformat()}
        status, listing = get("/?" + urlencode(later))
        if status != 200 or incident_path in listing:
            raise RuntimeError("a later time range included an older incident")
        if get("/?since=invalid")[0] != 400:
            raise RuntimeError("invalid observation time did not return HTTP 400")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f"Dashboard filter check failed: {error}")
