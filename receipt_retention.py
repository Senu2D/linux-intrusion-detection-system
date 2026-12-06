"""Compact acknowledged payloads while preserving replay and incident evidence."""

import json

from collector_sequence import read_pending
from durable_receipt_processor import payload_digest
from sequenced_receipt_adapter import setup


def compact_payloads(processor, sources, limit=32, before_commit=None):
    """Replace eligible payloads atomically with digests. Keep identities indefinitely.

    Run on a single-owner disposable receiver with the matching source databases.
    Cached observations, incident evidence, and deliveries outside a source's
    acknowledged prefix keep their full payloads.
    """
    if processor.active_limit is None or type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("sustained receiver and a batch size from 1 to 100 are required")
    positions = {kind: read_pending(sources[kind], 1) for kind in ("tcp", "ssh")}
    setup(processor)
    db = processor.database
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("CREATE INDEX IF NOT EXISTS sequence_receipts_event ON sequence_receipts(event_id)")
        for kind, position in positions.items():
            bound = db.execute("SELECT identity,delivered FROM sequence_sources WHERE kind=?", (kind,)).fetchone()
            if bound is None or bound[0] != position["identity"] or position["after"] > bound[1]:
                raise ValueError("retention sources do not match the durable receiver")
        cached = {item["event"].event_id for state in processor.load().states.values() for item in state["cache"]}
        rows = db.execute("""
            SELECT o.event_id, o.payload FROM observations o
            WHERE (o.payload NOT LIKE 'sha256:%' OR EXISTS (
                  SELECT 1 FROM sequence_receipts r WHERE r.event_id=o.event_id AND r.payload NOT LIKE 'sha256:%'
              ))
              AND o.event_id NOT IN (SELECT value FROM json_each(?))
              AND EXISTS (SELECT 1 FROM sequence_receipts r WHERE r.event_id=o.event_id)
              AND NOT EXISTS (
                  SELECT 1 FROM sequence_receipts r WHERE r.event_id=o.event_id
                    AND r.sequence > CASE r.kind WHEN 'tcp' THEN ? WHEN 'ssh' THEN ? ELSE 0 END
              )
              AND NOT EXISTS (
                  SELECT 1 FROM decisions d, json_each(d.details, '$.evidence_ids') e
                  WHERE e.value=o.event_id
              )
            ORDER BY o.receipt_monotonic, o.event_id LIMIT ?
        """, (json.dumps(sorted(cached)), positions["tcp"]["after"], positions["ssh"]["after"], limit)).fetchall()
        for event_id, payload in rows:
            if not payload.startswith("sha256:"):
                db.execute("UPDATE observations SET payload=? WHERE event_id=?", (payload_digest(payload), event_id))
            receipts = db.execute("SELECT kind,sequence,payload FROM sequence_receipts WHERE event_id=? AND payload NOT LIKE 'sha256:%'",
                                  (event_id,)).fetchall()
            for kind, sequence, original in receipts:
                db.execute("UPDATE sequence_receipts SET payload=? WHERE kind=? AND sequence=?",
                           (payload_digest(original), kind, sequence))
        if before_commit is not None:
            before_commit()
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return len(rows)
