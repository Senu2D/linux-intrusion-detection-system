#!/usr/bin/python3 -I
"""Privileged reader for one source: the system journal for ssh.service."""

import argparse
import os
import re


JOURNALCTL = "/usr/bin/journalctl"


def journal_command(cursor: str | None, lookback_seconds: int | None,
                    invocation: str | None = None) -> list[str]:
    # Do not accept arbitrary journalctl arguments from the unprivileged caller.
    command = [JOURNALCTL, "--system", "--unit=ssh.service", "--no-pager",
               "--output=json", "--output-fields=MESSAGE,_HOSTNAME"]
    if invocation is not None:
        if not re.fullmatch(r"[0-9a-f]{32}", invocation):
            raise ValueError("invocation must be a full 32-character systemd invocation ID")
        # This only narrows the fixed ssh.service selector to one run of the service.
        command.append(f"--invocation={invocation}")
    if cursor is not None:
        if (not 1 <= len(cursor) <= 4096 or not cursor.isascii()
                or not cursor.isprintable() or any(character.isspace() for character in cursor)):
            raise ValueError("cursor must be a nonempty printable ASCII token")
        return [*command, f"--cursor={cursor}", "--lines=+101"]
    if lookback_seconds is None or not 1 <= lookback_seconds <= 86_400:
        raise ValueError("lookback seconds must be between 1 and 86400")
    return [*command, f"--since=-{lookback_seconds}s", "--lines=+100"]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    starting_point = parser.add_mutually_exclusive_group(required=True)
    starting_point.add_argument("--cursor", help="include the saved checkpoint, then read forward")
    starting_point.add_argument("--lookback-seconds", type=int, help="bounded first read")
    parser.add_argument("--invocation", help="limit the read to one run of ssh.service")
    args = parser.parse_args()
    try:
        command = journal_command(args.cursor, args.lookback_seconds, args.invocation)
    except ValueError as error:
        parser.error(str(error))

    # Execute the distro binary directly with a fixed environment. No shell is involved.
    try:
        os.execve(JOURNALCTL, command, {"LANG": "C.UTF-8"})
    except OSError as error:
        parser.exit(1, f"Cannot start journalctl: {error}\n")


if __name__ == "__main__":
    main()
