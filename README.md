# Linux Intrusion Detection System

A Python prototype that monitors failed SSH logins and TCP connection attempts on Linux. It flags repeated login failures and connections to multiple ports, then links matching alerts into one incident. The local dashboard shows saved incidents and their evidence, traffic summaries, and sensor health.

## Try the offline demo

You need Python 3.11 or newer. Run these commands from the repository directory in a Bash shell. The demo uses synthetic data and requires neither sudo nor live packet capture.

```bash
python3 -B ssh_detector.py samples/ssh_events.jsonl
```

Expect one JSON alert containing five failed logins. Add `--threshold 6` and the output becomes an empty list.

To connect the SSH and network signals, use the second synthetic sample.

```bash
demo_dir=$(mktemp -d)
python3 -B tcp_connection_events.py samples/tcp_syn_capture.txt --interface lab > "$demo_dir/tcp.jsonl"
python3 -B port_scan_detector.py "$demo_dir/tcp.jsonl" > "$demo_dir/scans.json"
python3 -B ssh_detector.py samples/correlation_ssh_events.jsonl > "$demo_dir/ssh.json"
python3 -B incident_correlation.py --scans "$demo_dir/scans.json" \
  --ssh "$demo_dir/ssh.json" --host-map samples/correlation_hosts.json > "$demo_dir/incidents.json"
python3 -B incident_store.py --db "$demo_dir/incidents.sqlite3" save "$demo_dir/incidents.json"
python3 -B incident_store.py --db "$demo_dir/incidents.sqlite3" list
```

Expect one saved incident with evidence from both signals. To browse it locally, start the dashboard in the same terminal.

```bash
(umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$demo_dir/password")
cat "$demo_dir/password"
python3 -B incident_dashboard.py --db "$demo_dir/incidents.sqlite3" --password-file "$demo_dir/password"
```

Visit http://127.0.0.1:8080, sign in as `ids` with the generated password, and open the incident. Press Ctrl+C to stop the dashboard. Use another port with `--port` if necessary. The offline demo populates incidents only. Live traffic and sensor health depend on running collectors.

## Find your way around

| Area | Start here |
| --- | --- |
| SSH journal and login detection | `ssh_journal_collector.py`, `ssh_detector.py` |
| TCP metadata and scan detection | `tcp_connection_events.py`, `tcp_capture_spool.py`, `port_scan_detector.py` |
| Durable delivery and correlation | `durable_receipt_processor.py`, `incident_correlation.py`, `publish_receipt_incidents.py` |
| Dashboard and health | `incident_dashboard.py`, `sensor_health.py` |
| Linux service definitions | `deploy/` |
| Synthetic samples and evaluation protocols | `samples/`, `evaluation/` |

Live collection was developed on Kali Linux with systemd, OpenSSH, and tcpdump. Review the service definitions and account permissions before deploying to another environment. Detection is rule-based, and the thresholds can miss activity or flag legitimate traffic.

## Run tests

```bash
python3 -B -m unittest discover
```

The suite skips checks that require private recorded evaluation evidence when those files are absent. Keep real journal exports, captures, SQLite databases, and dashboard passwords outside the repository.
