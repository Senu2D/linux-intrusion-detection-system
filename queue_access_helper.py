#!/usr/bin/python3 -I
"""Fixed-path source-owner queue access; candidate packaging, not an installer.

Deploy this file and collector_sequence.py in one root-owned, non-writable
directory. The isolated shebang ignores caller Python environment settings.
"""

import json
import os
import sqlite3
import stat
import sys
from contextlib import closing
from pathlib import Path


# The disposable lab rewrites this literal in its root-owned staged copy only.
FIXED_PATHS = {"tcp": "/var/lib/networking-ids-tcp/tcp.sqlite3", "ssh": "/var/lib/networking-ids-ssh/ssh.sqlite3"}


def verify_package(folder):
    """Only load our sibling module after checking trusted deployment metadata."""
    for path in (folder, folder / "queue_access_helper.py", folder / "collector_sequence.py"):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("helper package must be root-owned and not writable by group/others")


def request(stream):
    data = stream.read(65537)
    if len(data.encode("utf-8")) > 65536:
        raise ValueError("acknowledgement exceeds 64 KiB")
    value = json.loads(data)
    if type(value) is not dict or set(value) != {"identity", "kind", "after", "rows"}:
        raise ValueError("expected the exact returned batch")
    if type(value["after"]) is not int or value["after"] < 0 or type(value["rows"]) is not list or not 1 <= len(value["rows"]) <= 4:
        raise ValueError("expected one to four contiguous rows")
    if not isinstance(value["identity"], str) or value["kind"] not in FIXED_PATHS:
        raise ValueError("invalid source identity or kind")
    for row in value["rows"]:
        if type(row) is not dict or set(row) != {"sequence", "event_id", "payload"}:
            raise ValueError("invalid acknowledgement row")
        if type(row["sequence"]) is not int or not isinstance(row["event_id"], str) or not isinstance(row["payload"], str):
            raise ValueError("invalid acknowledgement field types")
    return value


def source_path(kind):
    path = Path(FIXED_PATHS[kind])
    uid = os.geteuid()
    for candidate, directory in ((path.parent, True), (path, False)):
        info = candidate.lstat()
        if uid == 0 or info.st_uid != uid or stat.S_ISLNK(info.st_mode) or info.st_mode & 0o077:
            raise ValueError("source requires its non-root owner and private directory/file")
        if (directory and not stat.S_ISDIR(info.st_mode)) or (not directory and not stat.S_ISREG(info.st_mode)):
            raise ValueError("unexpected source path type")
    return path


def main():
    os.umask(0o077)
    try:
        if len(sys.argv) != 3 or sys.argv[1] not in FIXED_PATHS or sys.argv[2] not in ("read", "ack"):
            raise ValueError("expected fixed collector kind and read or ack")
        folder = Path(__file__).absolute().parent
        verify_package(folder)
        # -I excludes the script directory; add only the checked root-owned package.
        sys.path.insert(0, str(folder))
        from collector_sequence import acknowledge, read_pending
        kind, action = sys.argv[1:]
        path = source_path(kind)
        batch = request(sys.stdin) if action == "ack" else None
        if batch is not None and batch["kind"] != kind:
            raise ValueError("acknowledgement kind differs from command")
        mode = "ro" if action == "read" else "rw"
        with closing(sqlite3.connect(path.as_uri() + f"?mode={mode}", uri=True, timeout=5)) as db:
            if action == "read":
                db.execute("PRAGMA query_only=ON")
                result = read_pending(db, 4)
                encoded = json.dumps(result, allow_nan=False)
                if len(encoded.encode("utf-8")) > 65536:
                    raise ValueError("batch exceeds helper message bound; inspect oversized event")
            else:
                acknowledge(db, batch)
                encoded = json.dumps({"acknowledged_through": batch["rows"][-1]["sequence"]})
        print(encoded)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        print(f"Queue access denied: {error}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
