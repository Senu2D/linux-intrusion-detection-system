<div align="center">

<a id="top"></a>

<h1>🛡️ Linux Intrusion Detection System</h1>

<h3>Linux host and network monitoring with evidence-linked incidents.</h3>

<p>Follow failed SSH logins and TCP connection attempts from the same source. When a port-scan alert and an SSH failure burst match by source, target, and time window, the system links both alerts into one incident you can investigate in a local dashboard.</p>

<p>
  <a href="#quick-start">Quick start</a> ·
  <a href="#dashboard">Dashboard</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#live-monitoring">Live monitoring</a> ·
  <a href="#version-information">Version information</a>
</p>

<p>
  <a href="#version-information"><img src="https://img.shields.io/badge/Version-Unreleased-f59e0b?style=flat-square&amp;labelColor=27272a" alt="Project version: Unreleased" /></a>
  <img src="https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&amp;logo=python&amp;logoColor=white&amp;labelColor=27272a" alt="Python 3.11 or newer" />
  <img src="https://img.shields.io/badge/Platform-Linux-FCC624?style=flat-square&amp;logo=linux&amp;logoColor=white&amp;labelColor=27272a" alt="Platform: Linux" />
  <img src="https://img.shields.io/badge/Storage-SQLite-38bdf8?style=flat-square&amp;logo=sqlite&amp;logoColor=white&amp;labelColor=27272a" alt="Storage: SQLite" />
  <img src="https://img.shields.io/badge/Detection-Rule--based-34d399?style=flat-square&amp;labelColor=27272a" alt="Rule-based detection" />
</p>

<br />

<a href="docs/screenshots/incidents.webp">
  <img src="docs/screenshots/incidents.webp" alt="Incidents page with filters and three saved incidents" width="100%" />
</a>

<p><sub>Dashboard walkthrough · Local lab · Identifying fields and exact timestamps are masked for publication.</sub></p>

<p>
  <a href="#quick-start"><img src="https://img.shields.io/badge/Quick%20start-0f766e?style=for-the-badge&amp;logo=gnubash&amp;logoColor=white" alt="Quick start" height="28" /></a>
  <a href="#dashboard"><img src="https://img.shields.io/badge/Explore%20the%20dashboard-27272a?style=for-the-badge" alt="Explore the dashboard" height="28" /></a>
  <a href="#how-it-works"><img src="https://img.shields.io/badge/How%20it%20works-27272a?style=for-the-badge" alt="How it works" height="28" /></a>
</p>

</div>

> **Start with the offline demo.** It uses synthetic data and takes you from a failed-login alert to a saved incident you can open in your browser.

---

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

The **Incidents** page lists saved alerts that link a port-scan pattern to a burst of SSH failures. Use the source, target host, and UTC time filters to narrow the list.

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/screenshots/incident-evidence.webp"><img src="docs/screenshots/incident-evidence.webp" alt="Incident overview with port-scan and SSH-failure evidence side by side" width="100%" /></a>
      <h3>2. Inspect the evidence</h3>
      <p>Open an incident to see the configured correlation window and the two detector results side by side. In the live dashboard, the event references let you trace each alert back to its contributing observations.</p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/screenshots/hosts.webp"><img src="docs/screenshots/hosts.webp" alt="Hosts page showing a host with three saved incidents" width="100%" /></a>
      <h3>3. Review a host’s history</h3>
      <p>The <strong>Hosts</strong> view groups saved incidents by monitored host. Selecting a host opens the incident list filtered to that host.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/screenshots/sensor-health.webp"><img src="docs/screenshots/sensor-health.webp" alt="Sensor health cards for the SSH collector, TCP capture, and processing timers" width="100%" /></a>
      <h3>4. Check sensor health</h3>
      <p>The <strong>Sensor health</strong> view shows the SSH collector and TCP capture running, along with the timers that drain queued observations, receive them, and publish incidents. An active timer can be waiting for its next run.</p>
    </td>
    <td width="50%" valign="top">
      <a href="docs/screenshots/traffic-analytics.webp"><img src="docs/screenshots/traffic-analytics.webp" alt="Analytics view with a source-address bar chart and a destination-port table" width="100%" /></a>
      <h3>5. Configure the analytics panels</h3>
      <p><strong>Analytics</strong> lets you configure each panel’s grouping, display type, sort order, and row limit. This example compares a source-address bar chart with a destination-port table using a later snapshot.</p>
    </td>
  </tr>
</table>

<details>
<summary><strong>6. Read the traffic snapshot</strong></summary>

<p align="center">
  <a href="docs/screenshots/traffic-summary.webp"><img src="docs/screenshots/traffic-summary.webp" alt="Traffic summary with retained TCP observations, source addresses, and destination ports" width="100%" /></a>
</p>

The **Traffic** view shows a snapshot of retained TCP connection attempts. In this capture, all 21 observations came from loopback and targeted the dashboard port. The tables count observed SYN packets, which can include retransmissions.

</details>

---

## Version information

| Component | Version / status |
| --- | --- |
| **Project** | **Unreleased** — development prototype; no published release or version tag yet. |
| **Source branch** | [`EA`](https://github.com/Senu2D/linux-intrusion-detection-system/tree/EA) |
| **Python** | **3.11 or newer** |
| **SQLite** | Uses Python’s bundled `sqlite3` module; the SQLite library version depends on the Python installation. |

To check the versions installed on your machine:

```bash
python3 --version
python3 -c 'import sqlite3; print("SQLite", sqlite3.sqlite_version)'
```

---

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

---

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

---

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

<p align="center"><a href="#top">Back to top ↑</a></p>
