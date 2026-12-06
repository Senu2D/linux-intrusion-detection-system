# Linux Intrusion Detection System

**Linux host and network monitoring with evidence-linked incidents.**

Follow failed SSH logins and TCP connection attempts from the same source. When a port-scan alert and an SSH failure burst match by source, target, and time window, the system links both alerts into one incident you can investigate in a local dashboard.

[Quick start](#quick-start) · [Dashboard](#dashboard) · [How it works](#how-it-works) · [Live monitoring](#live-monitoring)

> **Start with the offline demo.** It uses synthetic data and takes you from a failed-login alert to a saved incident you can open in your browser.

## Dashboard

| View | What you can do |
| --- | --- |
| **Incidents** | Filter by source IP, target host, or UTC time range. Open an incident, inspect both sets of evidence, and download the incident as JSON. |
| **Hosts** | Find hosts with saved incidents and jump to each host’s incident history. |
| **Traffic & Analytics** | Explore TCP connection attempts by source or destination port. Check the snapshot timestamp to see how current the data is. |
| **Sensor health** | Check collector and timer states, recent job outcomes, and processing pauses. |

### Dashboard walkthrough

These screenshots show the IDS running in a local lab. Identifying fields and exact timestamps are masked for publication.

#### 1. Find a correlated incident

![Incidents page with filters and three saved incidents](docs/screenshots/incidents.webp)

The **Incidents** page lists saved alerts that link a port-scan pattern to a burst of SSH failures. Use the source, target host, and UTC time filters to narrow the list.

<details>
<summary>See incident evidence, hosts, health, and traffic views</summary>

#### 2. Inspect the evidence

![Incident overview with port-scan and SSH-failure evidence side by side](docs/screenshots/incident-evidence.webp)

Open an incident to see the configured correlation window and the two detector results side by side. In the live dashboard, the event references let you trace each alert back to its contributing observations.

#### 3. Review a host’s history

![Hosts page showing a host with three saved incidents](docs/screenshots/hosts.webp)

The **Hosts** view groups saved incidents by monitored host. Selecting a host opens the incident list filtered to that host.

#### 4. Check sensor health

![Sensor health cards for the SSH collector, TCP capture, and processing timers](docs/screenshots/sensor-health.webp)

The **Sensor health** view shows the SSH collector and TCP capture running, along with the timers that drain queued observations, receive them, and publish incidents. An active timer can be waiting for its next run.

#### 5. Read the traffic snapshot

![Traffic summary with retained TCP observations, source addresses, and destination ports](docs/screenshots/traffic-summary.webp)

The **Traffic** view shows a snapshot of retained TCP connection attempts. In this capture, all 21 observations came from loopback and targeted the dashboard port. The tables count observed SYN packets, which can include retransmissions.

#### 6. Configure the analytics panels

![Analytics view with a source-address bar chart and a destination-port table](docs/screenshots/traffic-analytics.webp)

**Analytics** lets you configure each panel’s grouping, display type, sort order, and row limit. This example compares a source-address bar chart with a destination-port table using a later snapshot.

</details>

## Quick start

Use **Python 3.11 or newer**, Git, and a Bash shell. This demo uses the included synthetic samples. It needs no administrator privileges, live capture, or external Python packages.

### 1. Clone and generate an SSH alert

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

Run this in the same shell. The password is generated inside the private demo directory.

```bash
(umask 077; python3 -c 'import secrets; print(secrets.token_urlsafe(24))' > "$demo_dir/password") &&
cat "$demo_dir/password" &&
python3 -B incident_dashboard.py \
  --db "$demo_dir/incidents.sqlite3" \
  --password-file "$demo_dir/password"
```

Open [the local dashboard](http://127.0.0.1:8080). Sign in as **`ids`** using the password printed in the terminal. Open the sample incident to see both evidence sections, then try the JSON download. Press **Ctrl+C** in the terminal to stop the server.

The sample populates the Incidents and Hosts views. Traffic and sensor status come from a running Linux installation.

## How it works

```mermaid
flowchart LR
    SSH["OpenSSH journal"] --> Auth["Failed-login events"]
    TCP["TCP SYN capture"] --> Net["Connection attempts"]
    Auth --> Delivery["Durable receipt processing"]
    Net --> Delivery
    Delivery --> Rules["SSH and port-scan rules"]
    Rules --> Correlate["Correlate by source, host, and time"]
    Correlate --> Store["SQLite incident store"]
    Store --> Dashboard["Local dashboard"]
```

A TCP SYN is the opening packet of a TCP connection. The collector records connection-attempt metadata, such as source address and destination port. The SSH collector records failed-login events. The dashboard links back to the events that led to each saved incident.

## Live monitoring

Live collection was developed on **Kali Linux** with **systemd**, **OpenSSH**, and **tcpdump**. Review the [service definitions](deploy/) before deployment. The dashboard listens on loopback. Keep live journal exports, traffic records, incident databases, and passwords private.

Detection is rule-based. Legitimate activity can trigger a rule, and some suspicious activity can go undetected. Check the latest observation and job timestamps alongside the service state to see whether data is still arriving.

<details>
<summary>Quick-start troubleshooting</summary>

| If you see this | Try this |
| --- | --- |
| A script or sample file cannot be found | Run the commands from the cloned repository directory. |
| The dashboard reports that the address is already in use | Add `--port 8081` to the dashboard command and open `http://127.0.0.1:8081`. |
| Sign-in fails | Use `ids` as the username and the generated password from step 3. |
| The demo has no live traffic snapshot | Open **Incidents** to see the synthetic result. Live traffic requires the collector and exporter. |

</details>
