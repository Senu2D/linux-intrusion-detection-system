"""Inspect bounded AIT-LDS authentication logs and their exact line-label files."""

import argparse
import gzip
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from http_range_zip import HTTPRangeFile
from ssh_journal_import import FAILED_PASSWORD


ARCHIVE = "russellmitchell_no-pcaps.zip"
PERIOD_START = datetime(2022, 1, 21, tzinfo=timezone.utc)
PERIOD_END = datetime(2022, 1, 25, tzinfo=timezone.utc)
SYSLOG = re.compile(r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) (\S+) (\S+): (.*)$")


def read_lines(archive: ZipFile, name: str):
    """Read a member to EOF so ZIP validates CRC, with bounds on expanded data."""
    total = 0
    with archive.open(name) as raw:
        stream = gzip.GzipFile(fileobj=raw) if name.endswith(".gz") else raw
        try:
            for line in stream:
                total += len(line)
                if len(line) > 1024 * 1024 or total > 100 * 1024 * 1024:
                    raise ValueError("authentication member exceeded the bounded inspection size")
                yield line.decode("utf-8")
        finally:
            if stream is not raw:
                stream.close()
        # Drain any compressed-container trailer to complete the outer ZIP CRC check.
        while raw.read(64 * 1024):
            pass


def inspect_auth(lines, labelled_lines: set[int]) -> dict:
    counts = Counter()
    hosts = Counter()
    first = last = None
    label_kinds = Counter()
    for line_number, line in enumerate(lines, 1):
        counts["lines"] += 1
        match = SYSLOG.match(line.rstrip("\r\n"))
        if match is None:
            counts["unparsed_lines"] += 1
            continue
        stamp, host, process, message = match.groups()
        observed = datetime.strptime("2022 " + stamp, "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
        if not PERIOD_START <= observed < PERIOD_END:
            counts["outside_simulation"] += 1
            continue
        counts["inside_simulation"] += 1
        hosts[host] += 1
        first = observed if first is None else min(first, observed)
        last = observed if last is None else max(last, observed)
        if line_number in labelled_lines:
            counts["attack_labelled_lines"] += 1
        if process.startswith("sshd"):
            counts["sshd_lines"] += 1
        if "Failed password" in message:
            counts["failed_password_text_lines"] += 1
            label_kinds["labelled" if line_number in labelled_lines else "unlabelled"] += 1
        if process.startswith("sshd") and FAILED_PASSWORD.fullmatch(message):
            counts["project_password_pattern_lines"] += 1
        if process.startswith("sshd") and (
                message.startswith("Accepted password") or message.startswith("Accepted publickey")):
            counts["accepted_ssh_lines"] += 1
    return {
        "counts": {key: counts[key] for key in
                   ("lines", "inside_simulation", "outside_simulation", "unparsed_lines",
                    "attack_labelled_lines", "sshd_lines", "failed_password_text_lines",
                    "project_password_pattern_lines", "accepted_ssh_lines")},
        "failed_password_label_counts": dict(label_kinds), "original_host_line_counts": dict(hosts),
        "first_observed_utc": first.isoformat() if first else None,
        "last_observed_utc": last.isoformat() if last else None,
    }


def inspect(metadata_path: Path, progress: bool = False) -> dict:
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    record = next(entry for entry in metadata["files"] if entry["key"] == ARCHIVE)
    reports = []
    with HTTPRangeFile(record["links"]["self"], record["size"]) as remote, ZipFile(remote) as archive:
        names = set(archive.namelist())
        auth_members = sorted(name for name in names
                              if "gather" in name.split("/") and name.rsplit("/", 1)[-1].startswith("auth.log"))
        if not auth_members:
            raise ValueError("no raw authentication members found")
        if progress:
            print(f"Found {len(auth_members)} raw authentication members.", flush=True)
        for name in auth_members:
            parts = name.split("/")
            parts[parts.index("gather")] = "labels"
            label_name = "/".join(parts)
            labelled = set()
            label_counts = Counter()
            if label_name in names:
                for line in read_lines(archive, label_name):
                    if not line.strip():
                        continue
                    label = json.loads(line)
                    labelled.add(int(label["line"]))
                    label_counts.update(label.get("labels", []))
            result = inspect_auth(read_lines(archive, name), labelled)
            if progress:
                print(f"Inspected {name}", flush=True)
            info = archive.getinfo(name)
            reports.append({"member": name, "zip_uncompressed_bytes": info.file_size,
                            "zip_compressed_bytes": info.compress_size,
                            "zip_crc32": f"{info.CRC:08x}", "zip_crc_verified_at_eof": True,
                            "exact_label_member": label_name if label_name in names else None,
                            "label_types": dict(label_counts), **result})
        transfer = {"validated_range_bytes": remote.bytes_fetched,
                    "successful_range_requests": remote.requests_completed}
        network_members = [name for name in names if name.endswith((".pcap", ".pcapng"))]
    totals = {key: sum(report["counts"][key] for report in reports) for key in reports[0]["counts"]}
    return {
        "inspected_at": datetime.now(timezone.utc).isoformat(),
        "record_id": metadata["id"], "archive": ARCHIVE, "archive_bytes": record["size"],
        "publisher_archive_checksum": record["checksum"], "whole_archive_checksum_verified": False,
        "integrity_scope": "Verified HTTP Content-Range and size plus ZIP member CRC at EOF",
        "license": metadata["metadata"].get("license"), "transfer": transfer,
        "simulation_start_utc": PERIOD_START.isoformat(), "simulation_end_utc_exclusive": PERIOD_END.isoformat(),
        "timestamp_assumption": "Yearless syslog uses publisher scenario year 2022 and UTC",
        "members": reports, "totals": totals, "pcap_member_count": len(network_members),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--metadata", type=Path, default=Path("evaluation/ait_inventory/record_19483937.json"))
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = inspect(args.metadata, progress=True)
        with args.output.open("x", encoding="utf-8") as output:
            json.dump(report, output, indent=2)
            output.write("\n")
    except (OSError, ValueError, KeyError, BadZipFile) as error:
        parser.exit(1, f"Raw authentication inspection failed: {error}\n")
    print(json.dumps(report["totals"], indent=2))
    print(f"Raw authentication inspection completed: {len(report['members'])} members.")
    print(f"Report: {args.output}")


if __name__ == "__main__":
    main()
