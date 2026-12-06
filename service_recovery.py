"""Quiescent temporary-service bundle capture and explicit path rebinding."""

import json
import shutil
from pathlib import Path

from admission_control import durable_status, normalize
from queue_backlog import health
from rehearsal_storage import backup_file, inspect, sha, validate_set
import sqlite3
from contextlib import closing


def database_paths(generation):
    return {role:generation/(role+".sqlite3") for role in ("tcp","ssh","target")}


def capture_bundle(root,config,observed,name="checkpoint_bundle"):
    root=Path(root).resolve()
    destination=root/name
    if destination.exists() or destination.parent!=root:
        raise ValueError("bundle must be a new direct lab branch")
    if any(v["state"] in ("active","activating","deactivating","reloading") or v["pid"] for v in observed.values()):
        raise ValueError("all temporary services must be quiescent")
    generation=Path(config["generation"]).resolve()
    code=Path(config["code_dir"]).resolve()
    secret=Path(config["password_file"]).resolve()
    if any(not p.is_relative_to(root) for p in (generation,code,secret)):
        raise ValueError("service bundle paths must remain inside private lab")
    validate_set(database_paths(generation))
    original={str(p.relative_to(root)):sha(p) for base in (generation,code) for p in base.rglob("*") if p.is_file()}
    destination.mkdir(mode=0o700)
    (destination/"generation").mkdir()
    for path in generation.iterdir():
        if path.is_symlink() or not path.is_file():
            raise ValueError("unexpected generation entry")
        if path.name.endswith(("-wal","-shm","-journal")):
            raise ValueError("SQLite sidecars remain; inspect recovery/quiescence before capture")
        copied=destination/"generation"/path.name
        if path.suffix==".sqlite3":
            backup_file(path,copied)
        else:
            shutil.copyfile(path,copied)
    shutil.copytree(code,destination/"code")
    shutil.copyfile(secret,destination/"dashboard.secret")
    durable_status(destination/"config.json",config)
    durable_status(destination/"observed_services.json",observed)
    current={str(p.relative_to(root)):sha(p) for base in (generation,code) for p in base.rglob("*") if p.is_file()}
    if current!=original:
        raise ValueError("service files changed during quiescent capture")
    files={str(p.relative_to(destination)):sha(p) for p in destination.rglob("*") if p.is_file()}
    durable_status(destination/"manifest.json",{"files":files,"private_files":["dashboard.secret"],
        "databases":{k:inspect(p) for k,p in database_paths(destination/"generation").items()},
        "scope":"Quiescent disposable runtime bundle; no installed-service snapshot"})
    return destination


def restore_bundle(root,bundle,new_units,name="restored"):
    root,bundle=Path(root).resolve(),Path(bundle).resolve()
    if not bundle.is_relative_to(root):
        raise ValueError("bundle outside lab")
    destination=root/name
    if destination.parent!=root or destination.exists():
        raise ValueError("restore requires new direct lab branch")
    manifest=json.loads((bundle/"manifest.json").read_bytes())
    actual={str(p.relative_to(bundle)) for p in bundle.rglob("*") if p.is_file()}
    if actual!=set(manifest["files"])|{"manifest.json"} or any(p.is_symlink() for p in bundle.rglob("*")):
        raise ValueError("bundle contains missing, extra or linked files")
    for relative,digest in manifest["files"].items():
        path=(bundle/relative).resolve()
        if not path.is_relative_to(bundle) or path.is_symlink() or sha(path)!=digest:
            raise ValueError("service bundle checksum/path mismatch")
    validate_set(database_paths(bundle/"generation"))
    destination.mkdir(mode=0o700)
    shutil.copytree(bundle/"generation",destination/"generation")
    shutil.copytree(bundle/"code",destination/"code")
    shutil.copyfile(bundle/"dashboard.secret",destination/"dashboard.secret")
    config=json.loads((bundle/"config.json").read_bytes())
    old_generation=Path(config["generation"])
    config.update(generation=str(destination/"generation"),code_dir=str(destination/"code"),
                  password_file=str(destination/"dashboard.secret"),units=new_units)
    changes={}
    for kind in ("tcp","ssh"):
        generation=destination/"generation"
        status_path=generation/(kind+".status.json")
        cursor_path=generation/(kind+".status.json.replay.json")
        status=json.loads(status_path.read_bytes())
        cursor=json.loads(cursor_path.read_bytes())
        if status["binding"]["source"]!=str(old_generation/(kind+".sqlite3")) or cursor["binding"]["input_path"]!=str(old_generation/(kind+".input.jsonl")):
            raise ValueError("unexpected saved runtime path binding")
        with closing(sqlite3.connect((generation/(kind+".sqlite3")).as_uri()+"?mode=ro",uri=True)) as db:
            queue=health(db)
        if status["binding"]["identity"]!=queue["identity"] or cursor["binding"]["source_identity"]!=queue["identity"] or cursor["binding"]["kind"]!=kind:
            raise ValueError("runtime source identity differs")
        input_path=generation/(kind+".input.jsonl")
        if sha(input_path)!=cursor["binding"]["input_sha256"]:
            raise ValueError("saved replay input changed")
        lines=input_path.read_bytes().splitlines()
        position=cursor["position"]
        if status["pending"] is not None and (not 0<=position<len(lines) or normalize(kind,json.loads(lines[position]))!=status["pending"]["record"]):
            raise ValueError("saved pending event differs from replay position")
        status["binding"]["source"]=str(generation/(kind+".sqlite3"))
        cursor["binding"]["input_path"]=str(input_path)
        durable_status(status_path,status)
        durable_status(cursor_path,cursor)
        changes[kind]={"old_generation":str(old_generation),"new_generation":str(generation),"position":position,
                       "identity":queue["identity"],"pending_preserved":status["pending"] is not None}
    durable_status(destination/"rebind_manifest.json",{"path_changes":changes,"source_ids_counts_positions_reset":False,
                   "unit_names_remapped":True,"scope":"Explicit quiescent relocation of copies only"})
    return config


def export_redacted(root,destination):
    """Share hashes and synthetic state; keep every credential file guest-local."""
    root,destination=Path(root),Path(destination)
    files=[p for p in root.rglob("*") if p.is_file()]
    if any(p.is_symlink() for p in root.rglob("*")):
        raise ValueError("unexpected export symlink")
    destination.mkdir(exist_ok=False)
    omitted=[]
    hashes={}
    for path in files:
        relative=path.relative_to(root)
        if path.name.endswith(".secret"):
            omitted.append(str(relative))
            continue
        copied=destination/relative
        copied.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(path,copied)
        if sha(path)!=sha(copied):
            raise ValueError("shared evidence checksum mismatch")
        hashes[str(relative)]=sha(copied)
    (destination/"export_manifest.json").write_text(json.dumps({"files":hashes,"omitted_private_files":omitted},indent=2)+"\n",encoding="utf-8")
