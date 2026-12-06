# Linux Intrusion Detection System

Monitor failed SSH logins and TCP connection attempts on a Linux host. When a port-scan alert and a burst of failed SSH logins match by source, target, and time window, the system links them into one incident. Use the local dashboard to see what happened and inspect the evidence behind each alert.

## What you can do

| Dashboard view | What you’ll find |
| --- | --- |
| **Incidents** | Filter saved incidents by source IP, target host, and UTC time range. Open an incident to inspect the TCP and SSH evidence or download it as JSON. |
| **Hosts** | See which monitored hosts have saved incidents and open a host’s filtered incident list. |
| **Traffic and Analytics** | Review observed TCP connection attempts by source or destination port. Use the snapshot timestamp to see how current the data is. |
| **Sensor health** | Check collector and timer status, the latest job outcomes, and reported processing pauses. |

## Quick start

Use **Python 3.11 or newer**, Git, and a Bash shell. This demo uses the included synthetic samples. It needs no administrator privileges, live capture, or external Python packages.

### 1. Download it and try an SSH alert

```bash
git clone https://github.com/Senu2D/linux-intrusion-detection-system.git
cd linux-intrusion-detection-system
python3 -B ssh_detector.py samples/ssh_events.jsonl
```

You should see one alert containing five failed login attempts.

### 2. Create a sample incident

Run these commands in the repository directory. Each command after the first runs only if the previous one succeeds.

```bash
demo_dir=$(mktemp -d) &&
python3 -B tcp_connection_events.py samples/tcp_syn_capture.txt --interface lab > "$demo_dir/tcp.jsonl" &&
python3 -B port_scan_detector.py "$demo_dir/tcp.jsonl" > "$demo_dir/scans.json" &&
python3 -B ssh_detector.py samples/correlation_ssh_events.jsonl > "$demo_dir/ssh.json" &&
python3 -B incident_correlation.py \
  --scans "$demo_dir/scans.json" \
  --ssh "$demo_dir/ssh.json" \
  --host-map samples/correlation_hosts.json > "$demo_dir/incidents.json" &&
python3 -B incident_store.py --db "$demo_dir/incidents.sqlite3" save "$demo_dir/incidents.json"
```

The save command should report one new incident.

### 3. Open the dashboard

Run this in the same shell. The first command generates a password in the private demo directory.

```bash
(umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$demo_dir/password") &&
cat "$demo_dir/password" &&
python3 -B incident_dashboard.py \
  --db "$demo_dir/incidents.sqlite3" \
  --password-file "$demo_dir/password"
```

Open [the local dashboard](http://127.0.0.1:8080). Sign in as **`ids`** using the password printed in the terminal. Open the sample incident to see both evidence sections, then try the JSON download. Press **Ctrl+C** in the terminal to stop the server.

The sample populates the Incidents and Hosts views. Traffic and sensor status come from a running Linux installation.

## Before using live monitoring

Live monitoring was developed on **Kali Linux** with **systemd**, **OpenSSH**, and **tcpdump**. The [Linux service definitions](deploy/) describe the installed components. The dashboard listens on the local machine. Keep live journal exports, traffic records, incident databases, and passwords private.

Detection is rule-based. An alert is a reason to inspect the evidence. Legitimate activity can trigger a rule, and some suspicious activity can go undetected. An active sensor status confirms the service state. Check the latest observation and job timestamps to see whether data is still arriving.

## Troubleshooting

| If you see this | Try this |
| --- | --- |
| A script or sample file cannot be found | Run the commands from the cloned repository directory. |
| The dashboard reports that the address is already in use | Add `--port 8081` to the dashboard command and open `http://127.0.0.1:8081`. |
| Sign-in fails | Use `ids` as the username and the generated password from step 3. |
| The demo has no live traffic snapshot | Open **Incidents** to see the synthetic result. Live traffic requires the collector and exporter. |
