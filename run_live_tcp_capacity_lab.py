"""Check capacity recovery while a bounded loopback capture is recording."""

import argparse
import json
import socket
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from admission_control import AdmissionWriter
from collector_sequence import compact
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from queue_backlog import install_limits
from run_backlog_health_lab import create
from sequenced_receipt_adapter import poll
from tcp_connection_events import parse_observation
from verify_tcp_capture_handoff import require


def read_capture(path, ports):
    """Wait for the bounded spool to contain every known connection so far."""
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        with path.open("rb") as stream:
            content = stream.read(8193)
        require(len(content) <= 8192, "capture exceeded the lab spool bound")
        complete_lines = content.split(b"\n")[:-1]
        records = [parse_observation(line.decode("ascii"), "lo") for line in complete_lines]
        require(all(record and record["source_ip"] == "127.0.0.1"
                    and record["destination_ip"] == "127.0.0.1"
                    and record["destination_port"] == 2223 for record in records),
                "unexpected packet in the controlled capture")
        seen = [record["source_port"] for record in records]
        require(seen == ports[:len(seen)] and len(seen) <= len(ports),
                "captured ports do not match the controlled connections")
        if seen == ports:
            return records
        time.sleep(0.02)
    raise ValueError("controlled connection missing from capture")


def run(folder):
    protocol, _ = verify_protocol(Path(__file__).resolve().parent)
    boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    capture = folder / "tcpdump.txt"
    tcp_path, ssh_path = folder / "capacity-tcp.sqlite3", folder / "capacity-ssh.sqlite3"
    target = folder / "capacity-receipts.sqlite3"
    pending = folder / "capacity-pending.json"
    require(not any(path.exists() for path in (tcp_path, ssh_path, target, pending)), "expected fresh lab files")

    with (closing(create(tcp_path, "tcp")) as tcp,
          closing(create(ssh_path, "ssh")) as ssh,
          socket.socket() as listener,
          closing(DurableReceiptProcessor(target, "lab-kali", protocol["settings"], boot_id)) as receiver):
        install_limits(tcp, 1, 65536)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 2223))
        listener.listen(1)
        listener.settimeout(2)
        ports = []

        def observe_connection():
            with socket.create_connection(("127.0.0.1", 2223), timeout=2) as client:
                with listener.accept()[0]:
                    ports.append(client.getsockname()[1])
            return read_capture(capture, ports)[-1]

        def drain_one():
            delivery = poll(receiver, {"tcp": tcp, "ssh": ssh})
            require((delivery["new_observations"], delivery["duplicates"]) == (1, 0),
                    "expected one new durable observation")
            require(compact(tcp) == 1, "acknowledged queue entry did not compact")

        with closing(AdmissionWriter(tcp_path, pending, "tcp")) as writer:
            first = observe_connection()
            require(writer.submit(first)["reason"] == "stored", "first observation did not fill queue")
            second = observe_connection()
            require(writer.submit(second)["reason"] == "queue_budget_reached", "second observation did not pause")
            require(writer.state["last"]["state"] == "paused", "pending observation did not report pause")
            third = observe_connection()  # Captured upstream while the writer is paused.
            require(writer.state["pending"]["record"]["event_id"] == second["event_id"],
                    "paused checkpoint lost the staged observation")
            require(tcp.execute("SELECT event_id FROM delivery_events").fetchall() == [(first["event_id"],)],
                    "source queue changed while the input writer was paused")
        require(receiver.summary()["stored_observations"] == 0, "destination advanced during pause")
        drain_one()
        with closing(AdmissionWriter(tcp_path, pending, "tcp")) as writer:
            require(writer.retry()["reason"] == "stored", "pending observation did not recover")
            drain_one()
            recovered = read_capture(capture, ports)[-1]
            require(recovered == third and writer.submit(recovered)["reason"] == "stored",
                    "observation retained in the spool did not recover")
            drain_one()
        require(poll(receiver, {"tcp": tcp, "ssh": ssh})["receipts"] == [], "unexpected replay delivery")
        delivered = receiver.database.execute(
            "SELECT sequence, event_id FROM sequence_receipts WHERE kind='tcp' ORDER BY sequence"
        ).fetchall()
        require(delivered == [(n, event["event_id"]) for n, event in enumerate((first, second, third), 1)],
                "durable delivery differs from the capture order")
        require(tcp.execute("SELECT acknowledged FROM delivery_source").fetchone() == (3,),
                "source acknowledgement did not reach all three events")
    return {"status": "passed", "queue_limit": 1, "paused_pending": 1, "captured_during_pause": 1,
            "durable_observations": 3, "acknowledged": 3, "remaining_receipts": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(run(parser.parse_args().folder.resolve()), indent=2))
