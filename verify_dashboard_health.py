"""Verify authenticated health display in Kali and restore the TCP service after the check."""

import base64
import subprocess
import sys
import time
from http.client import HTTPConnection


def get_health(authorization: str) -> tuple[int, str]:
    connection = HTTPConnection("127.0.0.1", 8080, timeout=10)
    try:
        connection.request("GET", "/health", headers={"Authorization": authorization})
        response = connection.getresponse()
        return response.status, response.read().decode("utf-8")
    finally:
        connection.close()


def check_state(body: str, unit: str, state: str) -> None:
    if f'data-unit="{unit}" data-state="{state}"' not in body:
        raise RuntimeError(f"expected {unit} to show {state}")


def main() -> None:
    password = sys.stdin.buffer.read().strip()
    authorization = "Basic " + base64.b64encode(b"ids:" + password).decode("ascii")
    for attempt in range(20):
        try:
            status, body = get_health(authorization)
            break
        except ConnectionError:
            time.sleep(0.25)
    else:
        raise RuntimeError("dashboard did not start")
    if status != 200:
        raise RuntimeError(f"health request returned HTTP {status}")
    for unit in ("networking-ids-ssh.service", "networking-ids-tcp.service",
                 "networking-ids-incidents.timer"):
        check_state(body, unit, "active")
    status, _ = get_health("")
    if status != 401:
        raise RuntimeError("sensor health did not require sign-in")

    # The lab briefly pauses TCP collection. Always restart it, even if the HTTP check fails.
    try:
        subprocess.run(["sudo", "-n", "systemctl", "stop", "networking-ids-tcp.service"], check=True)
        status, body = get_health(authorization)
        if status != 200:
            raise RuntimeError("health page failed while the TCP collector was stopped")
        check_state(body, "networking-ids-tcp.service", "inactive")
    finally:
        subprocess.run(["sudo", "-n", "systemctl", "start", "networking-ids-tcp.service"], check=True)
    status, body = get_health(authorization)
    if status != 200:
        raise RuntimeError("health page failed after restarting the TCP collector")
    check_state(body, "networking-ids-tcp.service", "active")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(f"Dashboard health check failed: {error}")
