"""Verify correlated publication using existing preview evidence, without mutations."""

import json
import subprocess


def read(owner, path, query):
    result = subprocess.run(
        ["/usr/bin/sudo", "-n", "-u", owner, "--", "/usr/bin/sqlite3",
         "-readonly", "-batch", "-bail", "-json", path, query],
        capture_output=True, text=True, timeout=15, check=True,
    )
    return json.loads(result.stdout) if result.stdout.strip() else []


def check():
    subprocess.run(["/usr/bin/sudo", "-v"], timeout=120, check=True)
    receiver = "/var/lib/networking-ids-receiver/receipts.sqlite3"
    incidents = "/var/lib/networking-ids-receipt-preview/incidents.sqlite3"
    cursor = read("networking-ids-incidents", incidents,
                  "SELECT position FROM receipt_publication WHERE singleton=1;")
    position = cursor[0]["position"] if cursor else 0
    decisions = read("networking-ids-receiver", receiver,
                     f"""SELECT DISTINCT d.incident_id FROM decisions d
                     WHERE d.rowid <= {int(position)} AND NOT EXISTS (
                         SELECT 1 FROM json_each(d.details,'$.evidence_ids') e
                         LEFT JOIN observations o ON o.event_id=e.value
                         WHERE o.event_id IS NULL OR o.payload LIKE 'sha256:%'
                     );""")
    published = read("networking-ids-incidents", incidents,
                     """SELECT incident_id FROM incidents
                     WHERE json_array_length(details,'$.alerts[0].evidence_ids') > 0
                       AND json_array_length(details,'$.alerts[1].evidence_ids') > 0;""")
    counts = read("networking-ids-receiver", receiver,
                  """SELECT kind, delivered FROM sequence_sources ORDER BY kind;""")
    matched = {row["incident_id"] for row in decisions} & {row["incident_id"] for row in published}
    print(json.dumps({"status": "passed" if matched else "awaiting_correlated_incident",
                      "matched_published_incidents": len(matched), "publication_checkpoint": position,
                      "durable_source_frontiers": {row["kind"]: row["delivered"] for row in counts}}, indent=2))


if __name__ == "__main__":
    try:
        check()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        raise SystemExit(f"Live preview check incomplete: {getattr(error, 'stderr', '') or error}") from error
