"""Copy validated incident history into a separate preview store."""

import argparse
import json
import sqlite3
from contextlib import closing
from pathlib import Path

from incident_store import validate_incident, write_incidents


def merge(source: Path, preview: Path):
    source, preview = source.resolve(), preview.resolve()
    if source == preview or source.samefile(preview):
        raise ValueError("existing history and preview must be separate databases")
    with (closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as old,
          closing(sqlite3.connect(preview.as_uri() + "?mode=rw", uri=True)) as new, new):
        new.execute("BEGIN IMMEDIATE")
        old.execute("BEGIN")
        records = []
        for identity, details in old.execute("SELECT incident_id,details FROM incidents ORDER BY incident_id"):
            incident = json.loads(details)
            validate_incident(incident)
            if incident["incident_id"] != identity:
                raise ValueError("existing incident identity does not match its record")
            records.append(incident)
        return write_incidents(new, records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--history", type=Path, required=True)
    parser.add_argument("--preview", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(merge(args.history, args.preview)))
    except (OSError, ValueError, KeyError, sqlite3.Error) as error:
        parser.exit(1, f"History merge failed: {error}\n")
