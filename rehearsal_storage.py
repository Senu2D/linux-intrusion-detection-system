"""Non-destructive snapshot/restore tools confined to a newly created lab root.

All three databases must be quiescent. SQLite backup is consistent per file;
these helpers do not stop services or create an atomic snapshot of live systems.
"""

import hashlib
import json
import re
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from uuid import uuid4


ROLES = {"tcp", "ssh", "target"}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inspect(path):
    """Return exact logical content and selected coordination state read-only."""
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("snapshot database integrity failed")
        schema = db.execute("SELECT name,type,sql FROM sqlite_master ORDER BY name").fetchall()
        tables = {}
        for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"):
            if not re.fullmatch(r"[a-z_]+", name):
                raise ValueError("unsupported lab table identifier")
            tables[name] = db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall()
        logical = json.dumps({"schema": schema, "tables": tables}, sort_keys=True, allow_nan=False)
        result = {"logical_sha256": hashlib.sha256(logical.encode()).hexdigest(), "counts": {k:len(v) for k,v in tables.items()}}
        if "delivery_source" in tables:
            if len(tables["delivery_source"]) != 1:
                raise ValueError("source identity missing")
            _, identity, kind, ack = tables["delivery_source"][0]
            high = db.execute("SELECT seq FROM sqlite_sequence WHERE name='delivery_events'").fetchone()
            high = high[0] if high else 0
            pending = db.execute("SELECT COUNT(*) FROM delivery_events WHERE sequence>?",(ack,)).fetchone()[0]
            if ack < 0 or high < ack or pending != high-ack:
                raise ValueError("source sequence state is inconsistent")
            positions=[r[0] for r in db.execute("SELECT sequence FROM delivery_events WHERE sequence>? ORDER BY sequence",(ack,))]
            if positions != list(range(ack+1,high+1)):
                raise ValueError("pending source sequence gap")
            result["queue"] = {"identity":identity,"kind":kind,"acknowledged":ack,"highest_sequence":high}
        if {"observations","snapshot","decisions"} <= set(tables):
            metadata = dict(tables.get("metadata", []))
            binding = json.loads(metadata.get("binding", "{}"))
            sustained = binding.get("version") == 2
            observations = {
                event_id: None if sustained and re.fullmatch(r"sha256:[0-9a-f]{64}", payload) else json.loads(payload)
                for event_id, payload, _ in tables["observations"]
            }
            if len(tables["snapshot"])!=1:
                raise ValueError("target checkpoint missing")
            saved=json.loads(tables["snapshot"][0][1])
            if ((sustained and saved["seen"])
                    or (not sustained and (set(saved["seen"]) != set(observations)
                                           or len(saved["seen"]) != len(observations)))):
                raise ValueError("target observations differ from checkpoint")
            for seconds,state in saved["states"].items():
                decisions=[(incident_id,json.loads(details)) for policy,incident_id,details in tables["decisions"] if str(policy)==seconds]
                if ((sustained and state["emitted"])
                        or (not sustained and set(state["emitted"]) != {incident_id for incident_id, _ in decisions})):
                    raise ValueError("target decisions differ from checkpoint")
                original_ids = {event_id for event_id, payload in observations.items() if payload is not None}
                if sustained and (len(state["cache"]) > binding["active_limit"]
                                  or any(item["record"]["event_id"] not in original_ids for item in state["cache"])):
                    raise ValueError("target active cache has missing or excess observations")
                if any(not set(details["evidence_ids"]) <= original_ids for _, details in decisions):
                    raise ValueError("decision evidence missing from target")
            for kind,sequence,event_id,payload in tables.get("sequence_receipts",[]):
                if sustained and event_id in observations and observations[event_id] is None:
                    if not re.fullmatch(r"sha256:[0-9a-f]{64}", payload):
                        if json.loads(payload).get("event_id") != event_id:
                            raise ValueError("target provenance differs from durable observation")
                    continue
                if observations.get(event_id)!={"kind":kind,"record":json.loads(payload)}:
                    raise ValueError("target provenance differs from durable observation")
        if "sequence_sources" in tables:
            result["bindings"] = {kind:{"identity":identity,"delivered":delivered} for kind,identity,delivered in tables["sequence_sources"]}
            for kind,binding in result["bindings"].items():
                positions = [r[0] for r in db.execute("SELECT sequence FROM sequence_receipts WHERE kind=? ORDER BY sequence",(kind,))]
                if positions != list(range(1,binding["delivered"]+1)):
                    raise ValueError("target delivery provenance is not contiguous")
        db.commit()
        return result


def validate_set(paths):
    """Reject missing roles, source-only rewind and incompatible UUID bindings."""
    if set(paths) != ROLES:
        raise ValueError("a coordinated set requires TCP, SSH and target")
    summaries = {role:inspect(path) for role,path in paths.items()}
    target = summaries["target"]
    if not {"metadata","observations","snapshot","decisions"} <= set(target["counts"]):
        raise ValueError("target is not a receipt database")
    bindings = target.get("bindings",{})
    if not set(bindings) <= {"tcp","ssh"}:
        raise ValueError("unknown target source binding")
    for kind,table in (("tcp","tcp_observations"),("ssh","failures")):
        source = summaries[kind]
        if table not in source["counts"]:
            raise ValueError("wrong source schema")
        queue, delivered = source.get("queue"), bindings.get(kind)
        if queue is None:
            if delivered is not None or target["counts"]["observations"]:
                raise ValueError("legacy source cannot pair with a delivered target; restore the whole set")
        else:
            if queue["kind"] != kind:
                raise ValueError("source kind differs")
            if delivered is None:
                if queue["acknowledged"]:
                    raise ValueError("acknowledged source has no durable target binding")
            elif (queue["identity"] != delivered["identity"] or queue["acknowledged"] > delivered["delivered"] or
                  delivered["delivered"] > queue["highest_sequence"]):
                raise ValueError("source/target identity or progress mismatch")
    return summaries


def backup_file(source, destination):
    """SQLite online backup into a new file only; never overwrite a database."""
    with destination.open("xb"):
        pass
    with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro",uri=True)) as reader, closing(sqlite3.connect(destination)) as writer:
        reader.execute("PRAGMA query_only=ON")
        reader.backup(writer)
    if inspect(source)["logical_sha256"] != inspect(destination)["logical_sha256"]:
        raise ValueError("backup logical contents differ")


class RehearsalStore:
    """Only create snapshots/new restore branches inside an explicit new root."""

    def __init__(self, root):
        self.root = Path(root).resolve()
        self.root.mkdir(mode=0o700,exist_ok=False)
        self.identity = str(uuid4())
        (self.root/"lab.json").write_text(json.dumps({"identity":self.identity,"scope":"offline rehearsal only"}),encoding="utf-8")
        (self.root/"snapshots").mkdir()
        (self.root/"restores").mkdir()

    def _inside(self, path):
        path = Path(path).resolve()
        if not path.is_relative_to(self.root) or path == self.root:
            raise ValueError("all rehearsal database paths must remain inside the new lab root")
        return path

    def _name(self, name):
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,40}",name):
            raise ValueError("expected a simple rehearsal branch name")
        return name

    def snapshot(self, name, paths):
        paths = {k:self._inside(v) for k,v in paths.items()}
        if len({(p.stat().st_dev,p.stat().st_ino) for p in paths.values()}) != 3:
            raise ValueError("three distinct databases are required")
        summaries = validate_set(paths)
        before = {k:sha(p) for k,p in paths.items()}
        folder = self.root/"snapshots"/self._name(name)
        folder.mkdir(exist_ok=False)
        files={}
        for role in sorted(ROLES):
            destination=folder/(role+".sqlite3")
            backup_file(paths[role],destination)
            files[role]={"sha256":sha(destination),"logical_sha256":summaries[role]["logical_sha256"]}
        if before != {k:sha(p) for k,p in paths.items()}:
            raise ValueError("source changed during quiesced backup")
        manifest={"version":1,"lab_identity":self.identity,"files":files,"summaries":summaries,
                  "scope":"Quiescent rehearsal set; not a live multi-database atomic snapshot"}
        (folder/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n",encoding="utf-8")
        return folder

    def restore(self, name, snapshot):
        snapshot=self._inside(snapshot)
        manifest=json.loads((snapshot/"manifest.json").read_bytes())
        if manifest["version"] != 1 or manifest["lab_identity"] != self.identity or set(manifest["files"]) != ROLES:
            raise ValueError("incomplete or foreign snapshot manifest")
        backups={role:snapshot/(role+".sqlite3") for role in ROLES}
        for role,path in backups.items():
            self._inside(path)
            if sha(path) != manifest["files"][role]["sha256"] or inspect(path)["logical_sha256"] != manifest["files"][role]["logical_sha256"]:
                raise ValueError("backup checksum or logical contents differ")
        validate_set(backups)
        folder=self.root/"restores"/self._name(name)
        folder.mkdir(exist_ok=False)
        restored={}
        for role in sorted(ROLES):
            restored[role]=folder/(role+".sqlite3")
            backup_file(backups[role],restored[role])
        validate_set(restored)
        return restored


def export_tree(folder,destination):
    """Preserve originals, never overwrite a run, and verify all nested files."""
    paths=list(folder.rglob("*"))
    if any(p.is_symlink() or (not p.is_file() and not p.is_dir()) for p in paths):
        raise ValueError("unexpected special evidence path")
    shutil.copytree(folder,destination)
    for path in paths:
        if path.is_file() and sha(path) != sha(destination/path.relative_to(folder)):
            raise ValueError("exported evidence hash differs")
