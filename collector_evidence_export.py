"""Read a bounded snapshot from one collector's existing SQLite database."""

import argparse
import json
import sqlite3
from contextlib import closing
from ipaddress import IPv4Address
from pathlib import Path


TCP_QUERY = """
SELECT details FROM tcp_observations
WHERE (? IS NULL OR json_extract(details, '$.source_ip') = ?)
ORDER BY observed_at DESC, event_id DESC LIMIT ?
"""
SSH_QUERY = """
SELECT details FROM alerts
WHERE (? IS NULL OR json_extract(details, '$.source_ip') = ?)
ORDER BY json_extract(details, '$.last_failure') DESC, trigger_id DESC LIMIT ?
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("tcp", "ssh"))
    parser.add_argument("database", type=Path)
    parser.add_argument("--source", type=IPv4Address, help="optional source filter for a controlled run")
    parser.add_argument("--limit", type=int, default=1000)
    args = parser.parse_args()
    if not 1 <= args.limit <= 10_000:
        parser.error("limit must be between 1 and 10000")

    source = str(args.source) if args.source is not None else None
    query = TCP_QUERY if args.kind == "tcp" else SSH_QUERY
    try:
        uri = args.database.resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as database:
            rows = database.execute(query, (source, source, args.limit)).fetchall()
        if args.kind == "tcp":
            for (details,) in reversed(rows):
                print(details)
        else:
            print(json.dumps([json.loads(details) for (details,) in reversed(rows)]))
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Collector export error: {error}\n")


if __name__ == "__main__":
    main()
