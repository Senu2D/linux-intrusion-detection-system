"""Generate three controlled local connections and verify the saved dashboard summary."""

import base64
import json
import secrets
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from http.client import HTTPConnection


SUMMARY_PATH = "/var/lib/networking-ids-traffic/summary.json"


def read_summary() -> dict:
    result = subprocess.run(
        ["sudo", "-n", "-u", "networking-ids-incidents", "cat", SUMMARY_PATH],
        capture_output=True, text=True, check=True, timeout=5,
    )
    return json.loads(result.stdout)


def request(authorization: str) -> tuple[int, str]:
    connection = HTTPConnection("127.0.0.1", 8080, timeout=5)
    try:
        connection.request("GET", "/traffic", headers={"Authorization": authorization})
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8")
    finally:
        connection.close()


def controlled_counts(source: str, port: int) -> tuple[int, int]:
    """Independently check raw records under the collector account."""
    code = """import json, sqlite3, sys
from pathlib import Path
uri = Path('/var/lib/networking-ids-tcp/tcp.sqlite3').as_uri() + '?mode=ro'
with sqlite3.connect(uri, uri=True) as database:
    print(json.dumps(database.execute(
        "SELECT count(*), coalesce(sum(CASE WHEN json_extract(details, '$.source_ip') = ? "
        "AND json_extract(details, '$.destination_port') = ? THEN 1 ELSE 0 END), 0) "
        "FROM tcp_observations", (sys.argv[1], int(sys.argv[2]))
    ).fetchone()))
"""
    result = subprocess.run(
        ["sudo", "-n", "-u", "networking-ids-tcp", "python3", "-B", "-c", code, source, str(port)],
        capture_output=True, text=True, timeout=5, check=True,
    )
    return tuple(json.loads(result.stdout))


def main() -> None:
    password = sys.stdin.buffer.read().strip()
    authorization = "Basic " + base64.b64encode(b"ids:" + password).decode("ascii")
    started = datetime.now(timezone.utc)
    source = f"127.91.{secrets.randbelow(254) + 1}.{secrets.randbelow(254) + 1}"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(3)
        listener.settimeout(3)
        port = listener.getsockname()[1]
        for _ in range(3):
            with socket.socket() as client:
                client.settimeout(3)
                client.bind((source, 0))
                client.connect(("127.0.0.1", port))
                accepted, _ = listener.accept()
                accepted.close()

    for attempt in range(30):
        summary = read_summary()
        total, controlled = controlled_counts(source, port)
        if (summary["total"] == total
                and controlled >= 3
                and summary["latest_event"] == {"source_ip": source, "destination_port": port}
                and datetime.fromisoformat(summary["latest_observed"]) >= started):
            break
        time.sleep(1)
    else:
        raise RuntimeError("controlled observations did not appear as latest traffic within 30 seconds")

    status, body = request(authorization)
    if (status != 200 or source not in body or f"destination port {port}" not in body
            or "Latest observation" not in body or "Current snapshot" not in body):
        raise RuntimeError("traffic page did not display the current controlled summary")
    if request("")[0] != 401:
        raise RuntimeError("traffic page did not require sign-in")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        sys.exit(f"Dashboard traffic check failed: {error}")
