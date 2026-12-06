"""Drive the capture spool and receiver with fresh loopback SYN observations."""

import argparse
import json
import socket
from contextlib import closing
from pathlib import Path

from collector_sequence import compact
from durable_receipt_processor import DurableReceiptProcessor
from paired_capture_evidence import verify_protocol
from queue_backlog import install_limits
from run_backlog_health_lab import create
from run_live_tcp_capacity_lab import read_capture
from sequenced_receipt_adapter import poll
from tcp_capture_spool import append, drain, initialize_spool, open_spool
from verify_tcp_capture_handoff import require


def run(folder):
    protocol, _ = verify_protocol(Path(__file__).resolve().parent)
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    capture = folder / "tcpdump.txt"
    spool, source, checkpoint = (folder / name for name in ("capture-spool.sqlite3", "spool-tcp.sqlite3", "spool-pending.json"))
    initialize_spool(spool, 2, 8192)
    with (closing(create(source, "tcp")) as tcp,
          closing(create(folder / "spool-ssh.sqlite3", "ssh")) as ssh,
          closing(DurableReceiptProcessor(folder / "spool-receipts.sqlite3", "lab-kali",
                                           protocol["settings"], boot)) as receiver,
          socket.socket() as listener):
        install_limits(tcp, 1, 8192)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 2223))
        listener.listen(1)
        listener.settimeout(2)
        ports, ids = [], []

        def receive():
            with socket.create_connection(("127.0.0.1", 2223), timeout=2) as client, listener.accept()[0]:
                ports.append(client.getsockname()[1])
            event = read_capture(capture, ports)[-1]
            with closing(open_spool(spool)) as database:
                append(database, event)
            ids.append(event["event_id"])

        def deliver():
            outcome = poll(receiver, {"tcp": tcp, "ssh": ssh})
            require(outcome["new_observations"] == 1 and compact(tcp) == 1, "expected exactly one delivery")

        receive()
        receive()
        require(drain(spool, source, checkpoint) ==
                {"consumed": 1, "waiting": 1, "paused": "queue_budget_reached"}, "expected queue pause")
        receive()
        with closing(open_spool(spool)) as db:
            require(db.execute("SELECT event_id FROM pending ORDER BY sequence").fetchall() ==
                    [(ids[1],), (ids[2],)], "fresh observation was not staged during pause")
        require(receiver.summary()["stored_observations"] == 0, "receiver advanced during pause")
        deliver()
        require(drain(spool, source, checkpoint) ==
                {"consumed": 1, "waiting": 1, "paused": "queue_budget_reached"}, "pending retry did not advance")
        deliver()
        require(drain(spool, source, checkpoint) ==
                {"consumed": 1, "waiting": 0, "paused": None}, "spool did not drain")
        deliver()
        require(not poll(receiver, {"tcp": tcp, "ssh": ssh})["receipts"], "final replay was not empty")
        sequences = receiver.database.execute(
            "SELECT sequence,event_id FROM sequence_receipts WHERE kind='tcp' ORDER BY sequence"
        ).fetchall()
        require(sequences == list(enumerate(ids, 1)), "durable sequences differ from the capture spool")
    return {"status": "passed", "captured_during_pause": 1, "durable_observations": 3,
            "queue_limit": 1, "spool_limit": 2, "spool_remaining": 0}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(run(parser.parse_args().folder.resolve()), indent=2))
