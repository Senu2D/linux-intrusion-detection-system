"""Show saved IDS incidents in an authenticated, loopback-only dashboard."""

import argparse
import base64
import hmac
import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

from incident_store import IncidentCursorError, list_hosts, list_incidents, show_incident
from sensor_health import health_content, health_snapshot
from traffic_summary import analytics_content, traffic_content


INCIDENT_PATH = re.compile(r"/incidents/(incident-[0-9a-f]{64})")
INCIDENT_EXPORT_PATH = re.compile(r"/incidents/(incident-[0-9a-f]{64})/export")
CSS = Path(__file__).with_suffix(".css")


def page(title: str, content: str) -> str:
    """Wrap escaped incident content in the shared page layout."""
    active = "Incidents" if title == "Incident details" else title
    links = (
        ("/", "Incidents", "Incidents"), ("/hosts", "Hosts", "Hosts"),
        ("/health", "Sensor health", "Sensor health"), ("/traffic", "Traffic", "Traffic summary"),
        ("/analytics", "Analytics", "Traffic analytics"),
    )
    navigation = "".join(
        f'<a href="{url}"{" aria-current=page" if active == key else ""}>{label}</a>'
        for url, label, key in links
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(title)} · Networking IDS</title>
<link rel="stylesheet" href="/style.css">
<header><nav class="shell" aria-label="Main navigation">
<a class="brand" href="/">Networking <strong>IDS</strong></a>
{navigation}
</nav></header>
<main class="shell">{content}</main>
</html>"""


def normalized_time(value: str) -> str:
    """Treat browser date inputs as UTC and normalize comparisons to stored UTC timestamps."""
    if not value:
        return ""
    instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc).isoformat(timespec="microseconds")


def host_list(database: sqlite3.Connection) -> str:
    heading = ("<h1>Hosts</h1><p>Hosts with saved incidents, ordered by latest observation. "
               "Showing up to 100 hosts. Select a host to review its incidents.</p>")
    hosts = list_hosts(database)
    if not hosts:
        return page("Hosts", heading + "<section>No hosts with saved incidents yet.</section>")
    rows = []
    for host in hosts:
        url = "/?" + urlencode({"host": host["host"]})
        rows.append(f"""<tr data-host="{escape(host["host"])}" data-count="{host["incident_count"]}">
          <td><a href="{escape(url)}">{escape(host["host"])}</a></td>
          <td>{host["incident_count"]}</td><td><time>{escape(host["latest_observed"])}</time></td>
        </tr>""")
    return page("Hosts", heading + '<section class="monitor-table"><h2>Hosts with incidents</h2><table><thead><tr><th scope="col">Host</th>'
                '<th scope="col">Saved incidents</th><th scope="col">Latest observation (UTC)</th></tr></thead>'
                "<tbody>" + "".join(rows) + "</tbody></table></section>")


def incident_list(database: sqlite3.Connection, source: str = "", host: str = "",
                  since: str = "", until: str = "", before: str = "") -> str:
    # Read one extra match to decide whether an Older incidents link is needed.
    incidents = list_incidents(database, limit=51, source=source, host=host,
                               since=since, until=until, before=before)
    has_older = len(incidents) > 50
    incidents = incidents[:50]
    heading = """<h1>Incidents</h1><p>Up to 50 matching incidents, ordered by last observation.</p>"""
    heading += f"""<form class="incident-filters" action="/" method="get">
      <div class="filter-fields">
      <label>Source address <input name="source" maxlength="128" value="{escape(source)}"></label>
      <label>Target host <input name="host" maxlength="128" value="{escape(host)}"></label>
      <label>From (UTC) <input type="datetime-local" step="any" name="since" value="{escape(since.removesuffix('+00:00'))}"></label>
      <label>Until (UTC) <input type="datetime-local" step="any" name="until" value="{escape(until.removesuffix('+00:00'))}"></label>
      </div>
      <div class="page-actions"><button type="submit">Filter incidents</button> <a href="/">Clear filters</a></div>
      <p>Source and host match complete values. Times include both endpoints and use the last observation.
      Leave a field blank to include all values.</p>
    </form>"""
    if not incidents:
        message = "No incidents match these filters." if source or host or since or until or before else "No incidents have been saved yet."
        newest = "/?" + urlencode({"source": source, "host": host, "since": since, "until": until})
        return page("Incidents", heading + f'<section>{message}</section><a href="{escape(newest)}">Newest incidents</a>')

    items = []
    for incident in incidents:
        path = "/incidents/" + incident["incident_id"]
        if not INCIDENT_PATH.fullmatch(path):
            raise ValueError("invalid stored incident ID")
        items.append(f"""<li><a class="incident" href="{path}"
          data-source="{escape(incident["source_ip"])}" data-host="{escape(incident["target_host"])}">
          <strong>Port scan followed by SSH failures</strong>
          <span class="incident-route">{escape(incident["source_ip"])} → {escape(incident["target_host"])}</span>
          <time>{escape(incident["last_observed"])}</time>
        </a></li>""")
    filters = {"source": source, "host": host, "since": since, "until": until}
    navigation = []
    if before:
        newest = "/?" + urlencode(filters)
        navigation.append(f'<a href="{escape(newest)}">Newest incidents</a>')
    if has_older:
        older = "/?" + urlencode(dict(filters, before=incidents[-1]["incident_id"]))
        navigation.append(f'<a href="{escape(older)}">Older incidents</a>')
    history = ""
    if navigation:
        history = ('<nav class="page-actions" aria-label="Incident history">'
                   + "".join(navigation) + "</nav>")
    results = f'<h2 class="results-heading">Showing {len(incidents)} incidents</h2>'
    return page("Incidents", heading + results + '<ul class="incidents">'
                + "".join(items) + "</ul>" + history)


def incident_detail(incident: dict) -> str:
    fields = {
        "Incident ID": incident["incident_id"],
        "Source": incident["source_ip"],
        "Destination": incident["destination_ip"],
        "Target host": incident["target_host"],
        "First observed": incident["first_observed"],
        "Last observed": incident["last_observed"],
        "Correlation window": f'{incident["correlation_window_seconds"]} seconds',
    }
    facts = "".join(f"<dt>{name}</dt><dd>{escape(value)}</dd>" for name, value in fields.items())
    cards = []
    for title, alert in zip(("Port scan evidence", "SSH failure evidence"), incident["alerts"]):
        evidence = "".join(f"<li><code>{escape(item)}</code></li>" for item in alert["evidence_ids"])
        cards.append(f"""<section class="evidence-card"><h2>{title}</h2>
          <p><code>{escape(alert["rule"])}</code></p>
          <p>Alert ID <code>{escape(alert["alert_id"])}</code></p>
          <p>{escape(alert["first_observed"])} → {escape(alert["last_observed"])}</p>
          <ul class="evidence-list">{evidence}</ul>
        </section>""")
    return page("Incident details", '<a href="/">← All incidents</a>'
                "<h1>Port scan followed by SSH failures</h1>"
                f'<p><a class="button-link" href="/incidents/{escape(incident["incident_id"])}/export">Download incident JSON</a></p>'
                f'<section><h2>Incident overview</h2><dl>{facts}</dl></section>'
                + '<div class="monitor-grid">' + "".join(cards) + "</div>")


class DashboardHandler(BaseHTTPRequestHandler):
    def setup(self) -> None:
        # Bound idle connections so a stalled local request cannot tie up the server indefinitely.
        self.request.settimeout(5)
        super().setup()

    def log_message(self, format_string: str, *arguments: object) -> None:
        # Request paths can contain incident IDs. Keep them out of the service journal.
        pass

    def reply(self, status: int, body: str, content_type: str = "text/html",
              download_name: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if download_name:
            # Download names come only from the fixed incident-ID route.
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; style-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="Networking IDS", charset="UTF-8"')
        self.end_headers()
        self.wfile.write(data)

    def authenticated(self) -> bool:
        headers = self.headers.get_all("Authorization", [])
        if len(headers) != 1:
            return False
        scheme, _, credentials = headers[0].partition(" ")
        if scheme.lower() != "basic" or len(credentials) > 512:
            return False
        try:
            supplied = base64.b64decode(credentials, validate=True)
        except ValueError:
            return False
        return hmac.compare_digest(supplied, self.server.credentials)

    def do_GET(self) -> None:
        # Reject custom hostnames so a browser cannot reach this service through DNS rebinding.
        if self.headers.get_all("Host", []) != [self.server.host_header]:
            self.reply(400, "Open the dashboard using its loopback address.", "text/plain")
            return
        if not self.authenticated():
            self.reply(401, "Sign in to view incidents.", "text/plain")
            return
        if self.path == "/style.css":
            self.reply(200, self.server.styles, "text/css")
            return
        if self.path == "/health":
            self.reply(200, page("Sensor health", health_content(receipt_pipeline=self.server.receipt_pipeline)))
            return
        if self.path == "/api/health":
            snapshot = health_snapshot(receipt_pipeline=self.server.receipt_pipeline)
            self.reply(200, json.dumps(snapshot), "application/json")
            return
        if self.path == "/traffic":
            self.reply(200, page("Traffic summary", traffic_content()))
            return
        if self.path.partition("?")[0] == "/analytics":
            try:
                body = analytics_content(self.path.partition("?")[2])
            except ValueError:
                self.reply(400, page("Invalid analytics settings",
                                      '<h1>Invalid analytics settings</h1><a href="/analytics">Reset view</a>'))
                return
            self.reply(200, page("Traffic analytics", body))
            return
        try:
            location = urlsplit(self.path)
            filters = parse_qs(location.query, keep_blank_values=True, max_num_fields=5,
                               encoding="utf-8", errors="strict")
            if any(key not in {"source", "host", "since", "until", "before"} or len(values) != 1 or
                   len(values[0]) > 128 or any(ord(char) < 32 for char in values[0])
                   for key, values in filters.items()):
                raise ValueError("invalid filters")
            filters = {key: values[0] for key, values in filters.items()}
            for key in ("since", "until"):
                filters[key] = normalized_time(filters.get(key, ""))
            if filters["since"] and filters["until"] and filters["since"] > filters["until"]:
                raise ValueError("start comes after end")
            if filters.get("before") and not INCIDENT_PATH.fullmatch("/incidents/" + filters["before"]):
                raise ValueError("invalid history position")
        except (ValueError, OverflowError):
            self.reply(400, "Use valid source, host, and UTC date filters. Start must be at or before end.", "text/plain")
            return
        export_match = INCIDENT_EXPORT_PATH.fullmatch(self.path)
        incident_match = INCIDENT_PATH.fullmatch(self.path) or export_match
        if location.path != "/" and self.path != "/hosts" and not incident_match:
            self.reply(404, page("Page not found", "<h1>Page not found</h1>"))
            return
        try:
            with closing(sqlite3.connect(self.server.database_uri, uri=True, timeout=2)) as database:
                if self.path == "/hosts":
                    body = host_list(database)
                elif incident_match:
                    try:
                        incident = show_incident(database, incident_match[1])
                    except ValueError:
                        self.reply(404, page("Incident not found", "<h1>Incident not found</h1>"))
                        return
                    if export_match:
                        self.reply(200, json.dumps(incident, indent=2, allow_nan=False) + "\n",
                                   "application/json", download_name=export_match[1] + ".json")
                        return
                    body = incident_detail(incident)
                else:
                    body = incident_list(database, **filters)
        except IncidentCursorError:
            self.reply(400, page("History position unavailable",
                                '<h1>History position unavailable</h1><a href="/">Newest incidents</a>'))
            return
        except (sqlite3.Error, ValueError, KeyError, TypeError):
            self.reply(503, page("Incidents unavailable", "<h1>Incidents are temporarily unavailable</h1>"))
            return
        self.reply(200, body)


class DashboardServer(ThreadingHTTPServer):
    RECEIPT_INCIDENTS = Path("/var/lib/networking-ids-receipt-preview/incidents.sqlite3")

    def __init__(self, database: Path, password: bytes, port: int):
        self.credentials = b"ids:" + password
        database = database.resolve()
        self.receipt_pipeline = database == self.RECEIPT_INCIDENTS
        self.database_uri = database.as_uri() + "?mode=ro"
        self.styles = CSS.read_text(encoding="utf-8")
        super().__init__(("127.0.0.1", port), DashboardHandler)
        self.host_header = f"127.0.0.1:{self.server_port}"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--password-file", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        password = args.password_file.read_bytes().strip()
        if not 16 <= len(password) <= 128 or any(byte < 33 or byte > 126 for byte in password):
            raise ValueError("password file must contain 16 to 128 printable ASCII characters without spaces")
        with DashboardServer(args.db, password, args.port) as server:
            print(f"Dashboard listening on http://{server.host_header}", flush=True)
            server.serve_forever()
    except (OSError, ValueError) as error:
        parser.exit(1, f"Dashboard error: {error}\n")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
