"""Inspect the installed Kali collector databases without modifying them."""

import json
import shutil
import subprocess


DATABASES = {
    "tcp": ("networking-ids-tcp", "/var/lib/networking-ids-tcp/tcp.sqlite3", "tcp_observations"),
    "ssh": ("networking-ids-ssh", "/var/lib/networking-ids-ssh/ssh.sqlite3", "failures"),
    "incidents": ("networking-ids-incidents", "/var/lib/networking-ids-incidents/incidents.sqlite3", "incidents"),
}
UNITS = ("networking-ids-tcp.service", "networking-ids-ssh.service",
         "networking-ids-incidents.timer", "networking-ids-dashboard.service",
         "networking-ids-traffic.timer")


def run(command):
    result = subprocess.run(command, capture_output=True, text=True, timeout=20, check=True)
    if result.stderr.strip():
        raise ValueError(result.stderr.strip())
    return result.stdout.strip()


def read_database(kind, owner, path, table):
    # sudo executes the fixed installed SQLite tool as the database owner.
    # No capture rows, journal cursor values, or incident details are exported.
    extra = {
        "tcp": """SELECT COUNT(*) FROM tcp_observations
                  WHERE COALESCE(json_extract(details,'$.destination_ip'),'')!='127.0.0.1'
                     OR COALESCE(json_extract(details,'$.interface'),'')!='lo'
                     OR COALESCE(json_extract(details,'$.source_ip'),'') NOT LIKE '127.%';""",
        "ssh": """SELECT COUNT(*) FROM failures WHERE COALESCE(source_ip,'') NOT LIKE '127.%';
                  SELECT COUNT(*) FROM checkpoint WHERE cursor IS NOT NULL;
                  SELECT COUNT(DISTINCT target_host) FROM failures;""",
        "incidents": "",
    }[kind]
    query = f"""PRAGMA query_only=ON; BEGIN;
        PRAGMA quick_check;
        SELECT COUNT(*) FROM {table};
        SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='delivery_source';
        {extra}
        COMMIT;"""
    lines = run(["/usr/bin/sudo", "-n", "-u", owner, "--", "/usr/bin/sqlite3",
                 "-readonly", "-batch", "-bail", path, query]).splitlines()
    expected = 4 if kind == "tcp" else 6 if kind == "ssh" else 3
    if len(lines) != expected or lines[0] != "ok":
        raise ValueError(f"{kind} database quick check or schema check failed")
    counts = list(map(int, lines[1:]))
    result = {"quick_check": "ok", "retained_rows": counts[0], "already_sequenced": bool(counts[1])}
    if kind in ("tcp", "ssh"):
        result["outside_preview_network_scope"] = counts[2]
    if kind == "ssh":
        result["has_saved_cursor"] = bool(counts[3])
        result["distinct_target_hosts"] = counts[4]
    return result


def main():
    units = {}
    for unit in UNITS:
        fields = run(["systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "-p", "UnitFileState"])
        units[unit] = dict(line.split("=", 1) for line in fields.splitlines())
        if units[unit].get("LoadState") != "loaded":
            raise ValueError(f"expected installed unit: {unit}")
    subprocess.run(["/usr/bin/sudo", "-v"], timeout=120, check=True)
    databases = {kind: read_database(kind, *config) for kind, config in DATABASES.items()}
    result = {"status": "passed", "scope": "read-only installed inventory", "units": units,
              "databases": databases, "filesystem_free_mib": shutil.disk_usage("/var/lib").free // (1024 * 1024)}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit("Installed cutover inventory incomplete: " + (getattr(error, "stderr", "") or str(error)).strip()) from error
