"""Summarize retained TCP observations and publish a small, atomic dashboard snapshot."""

import argparse
import json
import os
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import parse_qs


SUMMARY_PATH = Path("/var/lib/networking-ids-traffic/summary.json")


def summarize(database: sqlite3.Connection) -> dict:
    """Use one read transaction so counts and latest time describe the same records."""
    database.execute("BEGIN")
    try:
        total, latest = database.execute(
            "SELECT count(*), max(observed_at) FROM tcp_observations"
        ).fetchone()
        row = database.execute(
            """SELECT json_extract(details, '$.source_ip'),
                      json_extract(details, '$.destination_port')
               FROM tcp_observations ORDER BY observed_at DESC, event_id DESC LIMIT 1"""
        ).fetchone()
        latest_event = {"source_ip": row[0], "destination_port": row[1]} if row else None
        groups = {}
        for label, field in (("sources", "source_ip"), ("ports", "destination_port")):
            # These field names are fixed in code, never supplied by an HTTP request.
            rows = database.execute(
                f"""SELECT json_extract(details, '$.{field}') AS value, count(*) AS total
                    FROM tcp_observations GROUP BY value ORDER BY total DESC, value LIMIT 20"""
            ).fetchall()
            groups[label] = [{"value": value, "count": count} for value, count in rows]
        return {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "total": total, "latest_observed": latest, "latest_event": latest_event, **groups}
    finally:
        database.rollback()


def publish(database_path: Path, output: Path) -> None:
    uri = database_path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=2)) as database:
        summary = summarize(database)
    temporary = None
    try:
        # A reader sees either the old complete snapshot or the new complete snapshot.
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(summary, stream, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(0o640)
        temporary.replace(output)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def read_snapshot(path: Path) -> tuple[dict, str]:
    """Read the existing exporter format and determine its freshness."""
    summary = json.loads(path.read_text(encoding="utf-8"))
    generated = datetime.fromisoformat(summary["generated_at"])
    age = (datetime.now(timezone.utc) - generated).total_seconds()
    if age < -5:
        raise ValueError("snapshot time is in the future")
    total = summary["total"]
    if type(total) is not int or total < 0:
        raise ValueError("invalid count")
    return summary, "Current snapshot" if age <= 60 else "Snapshot is stale"


def traffic_content(path: Path = SUMMARY_PATH) -> str:
    """Show snapshot age explicitly so a stopped exporter cannot look current."""
    heading = "<h1>Traffic summary</h1>"
    try:
        summary, status = read_snapshot(path)
        total = summary["total"]
        latest = summary["latest_observed"] or "No observations yet"
        latest_event = summary.get("latest_event")
        recent_details = ""
        if latest_event:
            recent_details = (
                f"<p>Latest source {escape(str(latest_event['source_ip']))} · "
                f"destination port {escape(str(latest_event['destination_port']))}</p>"
            )
        sections = []
        for title, key in (("Source addresses", "sources"), ("Destination ports", "ports")):
            rows = "".join(
                f"<tr><td>{escape(str(item['value']))}</td><td>{escape(str(item['count']))}</td></tr>"
                for item in summary[key]
            )
            sections.append(f'<section class="monitor-table"><h2>{title}</h2><table><thead><tr>'
                            "<th>Value</th><th>Observations</th></tr></thead>"
                            f"<tbody>{rows}</tbody></table></section>")
        status_class = "current" if status == "Current snapshot" else "stale"
        return (heading + f'<p><span class="status-label {status_class}">{status}</span> '
                f'<time>Generated {escape(summary["generated_at"])}</time></p>'
                "<p>Retained IPv4 TCP SYN observations from the loopback collector. "
                "Counts include retransmitted SYNs when captured. The collector normally retains "
                "24 hours by receipt time and removes expired rows during collection.</p>"
                f'<section class="traffic-total"><h2>{total} saved observations</h2>'
                f"<p>Latest observation <time>{escape(latest)}</time></p>{recent_details}</section>"
                "<p>Top 20 source addresses and destination ports by observation count.</p>"
                '<div class="page-actions"><a class="button-link" href="/traffic">Refresh traffic</a>'
                '<a href="/analytics">Customize in Analytics</a></div>'
                '<div class="monitor-grid">' + "".join(sections) + "</div>")
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return heading + "<section>Traffic summary unavailable. Check the traffic summary service.</section>"


GROUPS = {"sources": "Source address", "ports": "Destination port"}
VIEWS = {"bar": "Bar chart", "table": "Table"}
ORDERS = {"most": "Highest count", "least": "Lowest count"}
LIMITS = {"5": "5 groups", "10": "10 groups", "20": "20 groups"}


def analytics_select(name: str, label: str, options: dict, selected: str) -> str:
    """Build controls from fixed choices and keep the submitted option selected."""
    choices = "".join(
        f'<option value="{key}"{" selected" if key == selected else ""}>{title}</option>'
        for key, title in options.items()
    )
    return f'<label>{label}<select name="{name}">{choices}</select></label>'


def analytics_panel(index: int, settings: dict, summary: dict) -> str:
    """Render one independently configured view of the published top groups."""
    group = settings[f"group{index}"]
    view = settings[f"view{index}"]
    order = settings[f"order{index}"]
    limit = settings[f"limit{index}"]
    label = GROUPS[group]
    items = summary[group]
    if not isinstance(items, list) or any(
        type(row["count"]) is not int or row["count"] < 0 for row in items
    ):
        raise ValueError("invalid traffic groups")
    rows = sorted(items[:20], key=lambda row: row["count"], reverse=order == "most")[:int(limit)]

    if not rows:
        result = '<p class="analytics-empty">No observations in this snapshot.</p>'
    elif view == "table":
        cells = "".join(
            f'<tr><th scope="row">{escape(str(row["value"]))}</th><td>{row["count"]:,}</td></tr>'
            for row in rows
        )
        result = (f'<table><thead><tr><th scope="col">{label}</th>'
                  '<th scope="col">Observations</th></tr></thead>'
                  f'<tbody>{cells}</tbody></table>')
    else:
        # Every bar starts at zero and shares the scale of the largest visible count.
        maximum = max(1, max(row["count"] for row in rows))
        bars = "".join(
            f'<li><span>{escape(str(row["value"]))}</span><strong>{row["count"]:,}</strong>'
            f'<meter min="0" max="{maximum}" value="{row["count"]}" aria-hidden="true"></meter></li>'
            for row in rows
        )
        result = f'<ol class="analytics-bars" aria-label="Observations by {label.lower()}">{bars}</ol>'

    controls = "".join((
        analytics_select(f"group{index}", "Group by", GROUPS, group),
        analytics_select(f"view{index}", "Display", VIEWS, view),
        analytics_select(f"order{index}", "Sort by", ORDERS, order),
        analytics_select(f"limit{index}", "Show", LIMITS, limit),
    ))
    return (f'<section class="analytics-panel" aria-labelledby="analytics-panel-{index}">'
            f'<h2 id="analytics-panel-{index}">{label}</h2>'
            f'<p class="analytics-meta">{VIEWS[view]} · {len(rows)} of {len(items[:20])} published groups</p>'
            f'{result}<fieldset><legend>Configure {label.lower()} panel {index}</legend>{controls}</fieldset></section>')


def analytics_content(query: str, path: Path = SUMMARY_PATH) -> str:
    """Build a bookmarkable analytics report without changing stored data."""
    options = {}
    for index, default_group, default_view in ((1, "sources", "bar"), (2, "ports", "table")):
        options.update({
            f"group{index}": (GROUPS, default_group),
            f"view{index}": (VIEWS, default_view),
            f"order{index}": (ORDERS, "most"),
            f"limit{index}": (LIMITS, "10"),
        })
    supplied = parse_qs(query, keep_blank_values=True, max_num_fields=len(options))
    if any(key not in options or len(values) != 1 or values[0] not in options[key][0]
           for key, values in supplied.items()):
        raise ValueError("invalid analytics options")
    settings = {key: supplied[key][0] if key in supplied else default
                for key, (_, default) in options.items()}

    heading = ('<div class="analytics-heading"><h1>Traffic analytics</h1>'
               '<p>Retained IPv4 TCP SYN observations from the loopback collector.</p></div>')
    try:
        summary, status = read_snapshot(path)
        total = summary["total"]
        generated = escape(summary["generated_at"])
        latest = escape(summary["latest_observed"] or "No observations yet")
        panels = "".join(analytics_panel(index, settings, summary) for index in (1, 2))
    except (OSError, ValueError, KeyError, TypeError, OverflowError):
        return heading + '<section>Traffic snapshot unavailable. <a href="/traffic">Check traffic summary</a>.</section>'

    status_class = "current" if status == "Current snapshot" else "stale"
    return (heading + '<div class="analytics-overview">'
            f'<section><h2>Saved observations</h2><strong>{total:,}</strong></section>'
            f'<section><h2>Latest observation</h2><time>{latest}</time></section>'
            f'<section><h2>Snapshot</h2><strong class="{status_class}">{status}</strong>'
            f'<time>{generated}</time></section></div>'
            '<p class="analytics-meta">Each grouping uses the exporter’s top 20. Counts can include retransmitted SYNs.</p>'
            '<form class="analytics-form" action="/analytics" method="get">'
            f'<div class="analytics-panels">{panels}</div>'
            '<div class="analytics-actions"><button type="submit">Apply settings</button>'
            '<a href="/analytics">Reset settings</a></div></form>')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        publish(args.db, args.output)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Traffic summary error: {error}\n")


if __name__ == "__main__":
    main()
