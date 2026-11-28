# How to Use Sentinel SOC

## The two components

| Component | File | Role |
|---|---|---|
| Server | `app.py` | Web console, database, UDP listener for agent reports |
| Agent | `agent.py` | Runs on the monitored host: security scan + packet capture |

Both can run on the same machine (default) or on different machines — set
`AGENT_SERVER_IP` on the agent side to the server's IP.

## Dashboard

The Security Command Center shows:

- **Threat Score (0-100)** — a single health metric computed from vulnerabilities,
  dangerous packets, firewall/SMB state and active alerts.
- **Live Network Traffic** — packets per minute over the last 30 minutes.
- **Security Alerts** — unacknowledged alerts; click one to acknowledge it.
- **Security Timeline** — scans, alerts and dangerous packets in the last 48 hours.
- **Recommendations** — prioritized hardening advice from the latest scan.

## TAP 1 — Security Scans

Start a scan from **Agent Control → Start Scan** (or run `agent.py` and choose `1`).
Each scan stores: host info, open ports with services, vulnerabilities with severity,
firewall and SMB status, and a per-scan threat score. Open a scan for details,
network interfaces and tailored recommendations.

## TAP 2 — Network Traffic

Start monitoring from **Agent Control → Start Monitoring** (or `agent.py`, choice `2`).
Packets are classified **Danger / Medium / Normal** with an explanation, and can be
filtered by risk level, protocol and free text. External IPs get a GeoIP country label.

## Network Statistics

Protocol distribution, risk breakdown, top 10 sources and destinations, and a
7-day traffic heatmap.

## Response Center

- Left: high and medium vulnerabilities from scans. Select one to see its
  remediation playbook (explanation, steps, ready commands).
- Right: a remote shell that runs commands on the monitored host. Destructive
  commands (format, diskpart, shutdown, ...) are blocked.

## Attack Lab

Eight safe simulations that only target `127.0.0.1`:

| Simulation | What it tests |
|---|---|
| Port Scan | Exposed services detection |
| Brute Force | Failed-login alerting |
| SYN Flood (Light) | DDoS resilience |
| SMB Enumeration | EternalBlue-style exposure |
| DNS Query Flood | DNS anomaly monitoring |
| ARP Network Scan | Local network visibility |
| ICMP Ping Flood | ICMP flood detection |
| Cleartext Protocol Check | Unencrypted services (FTP/Telnet/HTTP) |

A detected simulation automatically raises a security alert.

## Alerts

New alerts appear as a badge on the bell, a toast popup and a short sound.
Use **Acknowledge All** in the bell dropdown to clear them.

## Data maintenance

`/debug/data` shows what the server received and lets you delete packet data
older than 7 days.

## Troubleshooting

- **Counts stay at 0:** the agent is not sending. Check that `agent.py` runs and
  that the server prints `[UDP] ✅ Received ...` lines.
- **No real packets:** install Scapy (`pip install scapy`) and Npcap on Windows,
  or let the agent run in simulation mode.
- **Port 5000 busy:** set `UDP_BIND_PORT` (server) and `AGENT_SERVER_PORT` (agent)
  to another port and use `flask --app app run --port XXXX` for the web UI.
