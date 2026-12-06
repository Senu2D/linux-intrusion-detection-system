"""Build the explicit, offline file set for the staged Kali cutover preview."""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

from paired_capture_evidence import verify_protocol


PROJECT = Path(__file__).resolve().parent
MODULES = (
    "admission_control auth_events collector_runtime collector_sequence durable_receipt_processor "
    "evaluate_detection incident_correlation incident_store live_receipt_processor paired_capture_evidence "
    "port_scan_detector publish_receipt_incidents queue_access_helper queue_backlog sequenced_receipt_adapter "
    "ssh_detector ssh_journal_collector ssh_journal_import tcp_capture_spool tcp_connection_events tcp_observation_store"
).split()
UNITS = (
    "networking-ids-tcp-spool-capture.service", "networking-ids-tcp-spool-drain.service",
    "networking-ids-tcp-spool-drain.timer", "networking-ids-ssh-preview.service",
    "networking-ids-receiver.service", "networking-ids-receiver.timer",
    "networking-ids-receipt-publication.service", "networking-ids-receipt-publication.timer",
)


def build(folder):
    verify_protocol(PROJECT)
    folder.mkdir(mode=0o700)
    package = folder / "lib"
    units = folder / "units"
    (package / "evaluation").mkdir(parents=True)
    units.mkdir()
    for source in [*(f"{name}.py" for name in MODULES), "PAIRED_EVALUATION_PLAN.md",
                   "evaluation/paired_capture_protocol.json", "evaluation/paired_capture_freeze.json"]:
        shutil.copyfile(PROJECT / source, package / source)
    helper = package / "queue_access_helper.py"
    fixed = helper.read_text()
    for kind in ("tcp", "ssh"):
        old = f"/var/lib/networking-ids-{kind}/{kind}.sqlite3"
        if fixed.count(old) != 1:
            raise ValueError("unexpected source-owner helper path")
        fixed = fixed.replace(old, f"/var/lib/networking-ids-{kind}-preview/{kind}.sqlite3")
    helper.write_text(fixed)
    shutil.copyfile(PROJECT / "deploy/tcp_capture_spool_stream.sh", package / "tcp_capture_spool_stream.sh")
    for name in UNITS:
        shutil.copyfile(PROJECT / "deploy" / name, units / name)
    lines = []
    for kind in ("tcp", "ssh"):
        command = f"/usr/bin/python3 -I /usr/local/lib/networking-ids-preview/queue_access_helper.py {kind}"
        lines.append(f"networking-ids-receiver ALL=(networking-ids-{kind}) NOPASSWD: {command} read, {command} ack")
    (folder / "receiver.sudoers").write_text("\n".join(lines) + "\n")
    (folder / "receiver.env.example").write_text("IDS_TARGET_HOST=replace-with-retained-journal-hostname\n")
    verify_protocol(package)
    hashes = {str(path.relative_to(folder)): hashlib.sha256(path.read_bytes()).hexdigest()
              for path in sorted(folder.rglob("*")) if path.is_file()}
    (folder / "manifest.json").write_text(json.dumps(hashes, indent=2) + "\n")
    return {"files": len(hashes), "units": len(UNITS), "frozen_inputs_verified": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("new_directory", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(build(args.new_directory)))
    except (OSError, ValueError) as error:
        parser.exit(1, f"Preview package failed: {error}\n")
