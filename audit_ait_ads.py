"""Inspect a checksum-verified AIT alert archive without extracting or executing its contents."""

import argparse
import csv
import hashlib
import json
from ipaddress import IPv4Address
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from ssh_journal_import import FAILED_PASSWORD


def field(record: dict, path: str):
    value = record
    for name in path.split("."):
        if not isinstance(value, dict):
            return None
        value = value.get(name)
    return value


def verify_file(path: Path, metadata: dict) -> dict:
    matches = [item for item in metadata["files"] if item["key"] == path.name]
    if len(matches) != 1:
        raise ValueError(f"expected one publisher file record for {path.name}")
    expected = matches[0]
    algorithm, digest = expected["checksum"].split(":", 1)
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, algorithm).hexdigest()
    if path.stat().st_size != expected["size"] or actual != digest:
        raise ValueError(f"publisher checksum or size mismatch for {path.name}")
    return {"name": path.name, "bytes": path.stat().st_size, "checksum": expected["checksum"],
            "verified": True}


def inspect_records(lines) -> dict:
    counts = Counter()
    presence = Counter()
    rules = Counter()
    hosts = set()
    predecoder_hosts = set()
    earliest = latest = None
    paths = ("timestamp", "@timestamp", "predecoder.hostname", "agent.name", "agent.ip",
             "data.srcip", "data.src_ip", "data.src_port", "data.dest_ip", "data.dest_port",
             "data.event_type", "data.proto", "data.timestamp", "full_log")
    for line_number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        entry = json.loads(line)
        if not isinstance(entry, dict):
            raise ValueError(f"line {line_number}: expected an alert object")
        record = entry.get("_source", entry)
        if not isinstance(record, dict):
            raise ValueError(f"line {line_number}: expected an alert source object")
        counts["records"] += 1
        for path in paths:
            if field(record, path) is not None:
                presence[path] += 1
        identity = entry.get("_id") or record.get("id")
        if identity is not None:
            counts["records_with_exported_identity"] += 1
        rule = field(record, "rule.id")
        if rule is not None:
            rules[str(rule)] += 1
        host = field(record, "agent.name")
        if isinstance(host, str):
            hosts.add(host)
        original_host = field(record, "predecoder.hostname")
        if isinstance(original_host, str):
            predecoder_hosts.add(original_host)
        groups = field(record, "rule.groups") or []
        if not isinstance(groups, list):
            raise ValueError(f"line {line_number}: rule groups must be a list")
        if "sshd" in groups:
            counts["sshd_group_records"] += 1
        if "suricata" in groups:
            counts["suricata_group_records"] += 1
        message = record.get("full_log", "")
        if isinstance(message, str):
            if "Failed password" in message:
                counts["failed_password_text_records"] += 1
            if FAILED_PASSWORD.search(message):
                counts["failed_password_pattern_records"] += 1
        if record.get("event_type") == "tcp_syn":
            counts["project_normalized_syn_records"] += 1
        observed = record.get("@timestamp") or record.get("timestamp")
        if observed:
            if not isinstance(observed, str):
                raise ValueError(f"line {line_number}: timestamp must be text")
            parsed = datetime.fromisoformat(observed.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                counts["naive_export_timestamps"] += 1
            else:
                parsed = parsed.astimezone(timezone.utc)
                earliest = parsed if earliest is None else min(earliest, parsed)
                latest = parsed if latest is None else max(latest, parsed)
    return {
        "counts": {key: counts[key] for key in
                   ("records", "records_with_exported_identity", "sshd_group_records",
                    "suricata_group_records", "failed_password_text_records",
                    "failed_password_pattern_records", "project_normalized_syn_records",
                    "naive_export_timestamps")},
        "field_presence": dict(presence), "rule_id_counts": dict(rules),
        "agent_names": sorted(hosts), "predecoder_host_names": sorted(predecoder_hosts),
        "exported_timestamp_min_utc": earliest.isoformat() if earliest else None,
        "exported_timestamp_max_utc": latest.isoformat() if latest else None,
        "timestamp_scope": "Publisher @timestamp when present, otherwise timestamp; retain original field provenance",
    }


def inspect_password_coverage(archive: ZipFile) -> list[dict]:
    """Screen every Wazuh/Suricata member for the exact password-failure input our rule needs."""
    coverage = []
    for member in archive.namelist():
        if not member.endswith("_wazuh.json"):
            continue
        count = text_matches = pattern_matches = 0
        with archive.open(member) as records:
            for line in records:
                if not line.strip():
                    continue
                count += 1
                if b"Failed password" not in line and b"\\u" not in line:
                    continue
                entry = json.loads(line)
                record = entry.get("_source", entry)
                message = record.get("full_log", "")
                if isinstance(message, str) and "Failed password" in message:
                    text_matches += 1
                    pattern_matches += bool(FAILED_PASSWORD.search(message))
        coverage.append({"member": member, "records_screened": count,
                         "failed_password_text_records": text_matches,
                         "failed_password_pattern_records": pattern_matches})
    return coverage


def inspect_mapping(path: Path, observed_hosts: list[str]) -> dict:
    """Read the publisher file's explicit hostname/address fields without executing YAML tags."""
    text = path.read_text(encoding="utf-8")
    mappings = {}
    host = None
    for line in text.splitlines():
        if line and not line.startswith(" "):
            host = None
        if line.startswith("  hostname: "):
            host = line.removeprefix("  hostname: ").strip()
        elif line.startswith("  default_ipv4_address: ") and host:
            mappings[host] = str(IPv4Address(line.removeprefix("  default_ipv4_address: ").strip()))
    if not mappings:
        raise ValueError("publisher host mapping contained no recognized hostname/address pairs")
    return {"source_url": "https://github.com/ait-aecid/alert-data-set/blob/main/server_configs/russellmitchell.yaml",
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "hostname_address_pairs": len(mappings),
            "observed_hostnames_with_mapping": sorted(set(observed_hosts) & set(mappings)),
            "observed_hostnames_without_mapping": sorted(set(observed_hosts) - set(mappings))}


def audit(directory: Path, scenario: str) -> dict:
    metadata = json.loads((directory / "record_8263181.json").read_text(encoding="utf-8"))
    archive_path, labels_path = directory / "ait_ads.zip", directory / "labels.csv"
    checked = [verify_file(path, metadata) for path in (archive_path, labels_path)]
    with ZipFile(archive_path) as archive:
        manifest = [{"name": entry.filename, "bytes": entry.file_size,
                     "compressed_bytes": entry.compress_size} for entry in archive.infolist()]
        candidates = [name for name in archive.namelist()
                      if name.rsplit("/", 1)[-1] == scenario + "_wazuh.json"]
        if len(candidates) != 1:
            raise ValueError("expected one Wazuh/Suricata member for the selected scenario")
        member = candidates[0]
        with archive.open(member) as records:
            inspection = inspect_records(records)
        password_coverage = inspect_password_coverage(archive)
    with labels_path.open(encoding="utf-8-sig", newline="") as labels:
        phases = [
            {"attack": row["attack"],
             "start_utc": datetime.fromtimestamp(float(row["start"]), timezone.utc).isoformat(),
             "end_utc": datetime.fromtimestamp(float(row["end"]), timezone.utc).isoformat()}
            for row in csv.DictReader(labels) if row["scenario"] == scenario
        ]
    if not phases:
        raise ValueError("no attack-phase labels found for the selected scenario")
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "source_url": "https://zenodo.org/records/8263181",
        "record_id": metadata["id"], "version": metadata["metadata"].get("version"),
        "license": metadata["metadata"].get("license"), "verified_files": checked,
        "archive_manifest": manifest, "scenario": scenario, "member": member,
        "inspection": inspection, "attack_phases": phases,
        "all_scenario_password_screen": password_coverage,
        "host_mapping": inspect_mapping(directory / "server_mapping.yaml",
                                        inspection["predecoder_host_names"]),
        "label_scope": "Scenario attack-phase time intervals; per-event labels require original labelled evidence",
        "evidence_reference": "Archive checksum plus member name plus one-based JSONL line number",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--scenario", default="russellmitchell")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        report = audit(args.directory, args.scenario)
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    except (OSError, ValueError, KeyError, BadZipFile) as error:
        parser.exit(1, f"Dataset audit failed: {error}\n")
    print(json.dumps(report["inspection"]["counts"], indent=2))
    print(f"Dataset audit completed: {args.scenario}.")


if __name__ == "__main__":
    main()
