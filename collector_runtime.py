"""Locked admission sessions, bounded immutable JSONL replay, and joint health.

This is an opt-in lab runtime. Locks coordinate cooperating writers using the
same canonical paths; they do not stop legacy writers or support hard-link aliases.
"""

import argparse
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from admission_control import AdmissionWriter, StatusPersistenceError, durable_status, normalize
from queue_backlog import health


class WriterBusy(RuntimeError):
    pass


class FileLease:
    """A stable sidecar inode; never unlink it when releasing a kernel lock."""

    def __init__(self, path):
        self.fd = None
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            if os.fstat(fd).st_size == 0:
                os.write(fd, b"0")
            os.lseek(fd, 0, os.SEEK_SET)
            if os.name == "posix":
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            elif os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                raise RuntimeError("unsupported platform for writer ownership")
            self.fd = fd
        except OSError as error:
            os.close(fd)
            raise WriterBusy("writer ownership unavailable; stop rather than sharing checkpoints") from error
        except BaseException:
            os.close(fd)
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)  # Kernel releases ownership even after abrupt process exit.
            self.fd = None


class AdmissionSession:
    """Own both the source and status paths before opening an admission writer."""

    def __init__(self, source, status, kind, **options):
        self.writer, self.leases = None, []
        source, status = Path(source).resolve(), Path(status).resolve()
        forbidden = {source, *(Path(str(source) + suffix) for suffix in ("-journal", "-wal", "-shm"))}
        if not source.is_file() or status in forbidden or not status.parent.is_dir():
            raise ValueError("expected existing source and separate checkpoint path")
        try:
            for path in sorted({str(source) + ".admission.lock", str(status) + ".admission.lock"}):
                self.leases.append(FileLease(path))
            self.writer = AdmissionWriter(source, status, kind, **options)
        except BaseException:
            self.close()
            raise

    def close(self):
        try:
            if self.writer is not None:
                self.writer.close()
                self.writer = None
        finally:
            for lease in reversed(self.leases):
                lease.close()
            self.leases = []

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class ReplaySession(AdmissionSession):
    """Read an immutable bounded JSONL source; advance only after durable success."""

    def __init__(self, source, status, kind, input_path, **options):
        status, input_path = Path(status).resolve(), Path(input_path).resolve()
        self.cursor_path = Path(str(status) + ".replay.json")
        if input_path in {Path(source).resolve(), status, self.cursor_path}:
            raise ValueError("input, source, checkpoint and replay cursor must be separate")
        if input_path.stat().st_size > 4 * 1024 * 1024:
            raise ValueError("immutable replay input exceeds 4 MiB")
        raw = input_path.read_bytes()
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError("immutable replay input exceeds 4 MiB")
        self.lines = raw.splitlines()
        self.replay_poisoned = False
        super().__init__(source, status, kind, **options)
        try:
            self.input_binding = {"source_identity": self.writer.binding["identity"], "kind": kind,
                                  "input_path": str(input_path), "input_sha256": hashlib.sha256(raw).hexdigest()}
            self.position = 0
            if self.cursor_path.exists():
                if self.cursor_path.stat().st_size > 4096:
                    raise ValueError("replay cursor exceeds bound")
                cursor = json.loads(self.cursor_path.read_bytes())
                if cursor["binding"] != self.input_binding:
                    raise ValueError("immutable replay source changed")
                self.position = cursor["position"]
                if type(self.position) is not int or not 0 <= self.position <= len(self.lines):
                    raise ValueError("invalid saved replay position")
            else:
                if (self.writer.state["pending"] is not None or any(self.writer.state["counts"].values()) or
                        health(self.writer.database)["highest_sequence"] != 0):
                    raise ValueError("missing replay cursor requires a fresh dedicated source and checkpoint")
                self._save_cursor(0)
        except BaseException:
            self.close()
            raise

    def _save_cursor(self, position):
        try:
            durable_status(self.cursor_path, {"binding": self.input_binding, "position": position})
        except BaseException:
            self.replay_poisoned = True
            raise
        self.position = position

    def pump(self, limit=10):
        if self.replay_poisoned:
            raise StatusPersistenceError("replay stopped after cursor failure; reopen saved state")
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("replay pass limit must be 1..100")
        completed = 0
        while completed < limit and self.position < len(self.lines):
            line = self.lines[self.position]
            if len(line) > 32768 or not line.strip():
                raise ValueError("replay requires nonempty bounded JSON object lines")
            record = normalize(self.writer.kind, json.loads(line.decode("utf-8")))
            pending = self.writer.state["pending"]
            if pending is not None:
                if pending["record"] != record:
                    raise ValueError("pending event differs from current replay record")
                outcome = self.writer.retry()
            else:
                outcome = self.writer.submit(record)
            if outcome["state"] != "ready":
                return {"state": outcome["state"], "reason": outcome["reason"], "position": self.position,
                        "completed_this_pass": completed, "input_records": len(self.lines)}
            self._save_cursor(self.position + 1)
            completed += 1
        return {"state": "finished" if self.position == len(self.lines) else "bounded_pass_complete",
                "position": self.position, "completed_this_pass": completed, "input_records": len(self.lines)}


def combined_health(source, status):
    """Queue and atomic checkpoint are sampled separately, not one transaction."""
    source, status = Path(source).resolve(), Path(status).resolve()
    try:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            queue = health(db)
        if status.stat().st_size > 65536:
            raise ValueError("checkpoint exceeds bound")
        saved = json.loads(status.read_bytes())
        if (saved["binding"]["identity"], saved["binding"]["source"], saved["binding"]["kind"]) != (queue["identity"], str(source), queue["kind"]):
            raise ValueError("checkpoint source binding differs")
        last = saved["last"]
        if last["state"] not in ("ready", "staged", "paused", "stopped") or type(last["retryable"]) is not bool:
            raise ValueError("invalid admission status")
        counts = saved["counts"]
        if (type(counts) is not dict or set(counts) != {"stored","duplicates","pauses","errors"} or
                any(type(value) is not int or value < 0 for value in counts.values())):
            raise ValueError("invalid admission counters")
        state = last["state"] if last["state"] != "ready" else queue["state"]
        return {"state": state, "queue": queue,
                "admission": {"state": last["state"], "reason": last["reason"], "retryable": last["retryable"],
                              "pending": saved["pending"] is not None, "counts": saved["counts"]},
                "sampling": "Separate queue/checkpoint samples; concurrent changes may occur"}
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        return {"state": "unknown", "error": str(error)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("probe", "health", "replay"))
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--status", type=Path, required=True)
    parser.add_argument("--kind", choices=("tcp", "ssh"), required=True)
    parser.add_argument("--input", type=Path)
    parser.add_argument("--reserve-bytes", type=int, default=64 * 1024 * 1024)
    parser.add_argument("--lab-exit-after-lock", action="store_true")
    args = parser.parse_args()
    try:
        if args.command == "health":
            result = combined_health(args.source, args.status)
            if result["state"] != "unknown" and result["queue"]["kind"] != args.kind:
                raise ValueError("requested kind differs from health source")
        elif args.command == "probe":
            with AdmissionSession(args.source, args.status, args.kind, reserve_bytes=args.reserve_bytes):
                if args.lab_exit_after_lock:
                    os._exit(17)
                result = {"state": "available"}
        else:
            if args.input is None:
                raise ValueError("replay requires an immutable input file")
            with ReplaySession(args.source, args.status, args.kind, args.input, reserve_bytes=args.reserve_bytes) as session:
                result = session.pump()
    except WriterBusy:
        result = {"state": "busy"}
    except (OSError, ValueError, RuntimeError, KeyError, sqlite3.Error) as error:
        result = {"state": "unknown", "error": str(error)}
    print(json.dumps(result))
    if result["state"] in ("unknown", "busy", "paused", "stopped"):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
