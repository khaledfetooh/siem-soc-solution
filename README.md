# Sentinel SOC — Security & Network Monitoring Platform

A complete security operations dashboard: a Python monitoring agent on the host machine
sends real-time reports to a Flask web console over UDP, where scans, packets, alerts
and remediation actions are managed from a Splunk-style interface.

> Graduation project — Delta University, Faculty of Artificial Intelligence, Cyber Security track.

## Features

- **Secure login** — session-based authentication (default `admin / admin123`).
- **Security Command Center** — threat score gauge, live traffic chart, alerts, security timeline and recommendations.
- **TAP 1 — Security Scans** — host asset inventory, open ports, vulnerabilities, firewall/SMB status, per-scan score.
- **TAP 2 — Network Traffic** — live packet capture with risk classification (Danger / Medium / Normal), protocol and text filters, GeoIP labels.
- **Network Statistics** — protocol distribution, risk levels, 7-day traffic heatmap, top talkers.
- **Response Center** — per-vulnerability remediation playbooks with ready commands, plus a remote shell on the host.
- **Attack Lab** — 8 safe, localhost-only attack simulations (port scan, brute force, SYN flood, SMB enum, DNS flood, ARP scan, ICMP flood, cleartext check) to test detection.
- **Agent Control** — start/stop scans and monitoring from the web UI.
- **Real-time alerts** — alert bell with toasts and a sound, deduplicated and ack-able alerts.

## Architecture

```
┌─────────────┐   UDP JSON reports    ┌──────────────────┐   HTTP(S)   ┌──────────┐
│  agent.py   │ ────────────────────▶ │  app.py (Flask)  │ ◀─────────▶ │ Browser  │
│  (on host)  │  port 5000            │  + SQLite store  │             └──────────┘
└─────────────┘                       └──────────────────┘
```

- `app.py` — web server, REST APIs, UDP listener, alert engine.
- `agent.py` — host agent: TAP 1 (asset + security checks) and TAP 2 (packet sniffer with Scapy, or simulation mode).
- `agent_service.py` — in-process agent control used by the web UI.
- `database.py` — SQLAlchemy models (scans, vulnerabilities, packets, alerts, command logs, attack runs).
- `security_utils.py` — threat scoring, port-scan detection, GeoIP, recommendations.
- `remediation.py` — remediation playbooks per vulnerability.
- `attack_lab.py` — safe attack simulations against localhost.

## Requirements

- Python 3.10+
- Windows (full scan/remediation commands) — the dashboard itself runs on any OS
- Optional: `scapy`, `netifaces` for real packet capture; Npcap on Windows

## Quick start

```bash
pip install -r requirements.txt
python app.py          # web console + UDP listener on port 5000
python agent.py        # host agent (in a second terminal)
```

Open http://127.0.0.1:5000 and sign in with `admin / admin123`.

Without Scapy, the agent automatically runs in **simulation mode**, generating
realistic traffic so the whole platform can be demonstrated on any machine.

## Configuration

| Environment variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | dev value | Flask session key — set a strong value in production |
| `UDP_BIND_IP` | `0.0.0.0` | UDP listener address for agent reports |
| `UDP_BIND_PORT` | `5000` | UDP listener port |
| `AGENT_SERVER_IP` | `127.0.0.1` | Where the agent sends reports |
| `AGENT_SERVER_PORT` | `5000` | Report destination port |
| `AGENT_SIMULATE` | `auto` | `1` forces simulated traffic, `0` requires Scapy |

## Security notes

- Change the default password before any real deployment.
- The remote shell in the Response Center executes commands on the host — it is
  protected by login and a blocklist of destructive commands, but treat it as
  privileged access.
- Attack Lab simulations are restricted to `127.0.0.1`.

---

## New in this version: AI detection, live push, auto IP blocking, C2 detection

**Docker (one command):** `docker compose up --build` then open http://localhost:5000 (agent reports go to UDP 5000).
**Run:** `pip install -r requirements.txt`, then `python app.py` (server, login admin / admin123) and `python agent.py` (agent, needs Scapy + Npcap/root for real capture).
**Demo without a network:** `python tools/simulate_attacks.py all` feeds attack traffic to the server over the same UDP channel as the agent.

### 1. AI attack detection (`sentinel/ml.py`, page: AI Detection)
- Live packets are grouped into flows. Each flow is scored by an **Isolation Forest** (unknown/anomalous traffic, trained on benign flows only) and a **Random Forest** classifier (benign, port scan, DDoS, SYN flood, brute force, other attack).
- Features follow the CICIDS2017 CSV columns (ports, duration, packet counts, bytes, SYN/ACK/RST counts, rates).
- **Trained on real data.** The shipped model is trained on real **CICIDS2017** flow CSVs (Monday benign, Tuesday FTP/SSH-Patator, Friday PortScan and DDoS): 333,832 flows. Held-out accuracy of the classifier is **99.95%** on a random 25% split. Be aware that a random split of CICIDS2017 is optimistic (flows from the same attack session end up on both sides), so real-world accuracy will be lower. Classes present in this training set: benign, port_scan, ddos, brute_force. There is no labelled SYN-flood class in these files, so SYN floods are caught by the rule detector.
- **Isolation Forest is weak on this data**: on the held-out split it flags almost none of the attack flows (recall ~0%), so it is only a secondary, high-threshold signal (`ML_ANOMALY_SCORE`, default 0.70). The Random Forest does the real work.
- **Dataset / license:** CICIDS2017, Canadian Institute for Cybersecurity, University of New Brunswick, https://www.unb.ca/cic/datasets/ids-2017.html . Free for research; cite: Sharafaldin, Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018. The CSVs are NOT included in this zip (about 700 MB used for training); only the trained model file `models/sentinel_model.joblib` is. Mirror used: https://huggingface.co/datasets/c01dsnap/CIC-IDS2017 . Retrain with `python tools/train_model.py --csv *.csv` (any CICIDS2017 MachineLearningCSV files; uses the same 13 columns).
- Live flows are built per connection (5-tuple) from the agent's packet summaries. They approximate CICFlowMeter's output, so there is some distribution shift between training flows and live flows. In the built-in simulation the classifier flags SSH/FTP brute-force flows; a single-source HTTP flood is not flagged by the AI (the rule detectors handle floods).
- Flows with fewer than 3 packets are not scored by the ML (scans/floods made of 1-packet flows are caught by the rule detectors below).

### 2. Live WebSocket push (Flask-SocketIO)
Alerts, AI detections, blocks and traffic counters are pushed to every open page instantly (Live Feed card on the dashboard, toasts, AI table, blocklist). The LIVE badge turns OFFLINE if the socket drops.

### 3. Automatic IP blocking (`sentinel/blocker.py`, page: IP Blocking)
- Critical/high alerts (port scan, DDoS, SYN flood, brute force, ARP spoof, C2 beaconing, AI attack) blacklist the source IP.
- Whitelisted IPs are never blocked; loopback and the server's own IPs are refused. Manual add/remove for both lists.
- **Safe by default:** `BLOCK_ENFORCE=0` means DRY-RUN (recorded and shown, no firewall change). Set `BLOCK_ENFORCE=1` and run as Administrator/root to apply real rules (`netsh advfirewall` on Windows, `iptables` on Linux). Turn auto-block off with `AUTO_BLOCK=0`.

### 4. Rule detectors with sliding windows (`sentinel/detectors.py`)
Port scan, SYN flood, DDoS, SSH/RDP/FTP/SMB brute force, ARP spoofing, and **C2 beaconing**. Thresholds are env vars (`DET_PORTSCAN_PORTS`, `DET_SYNFLOOD_COUNT`, ...).

### 5. C2 detection (defensive)
- **Beaconing:** a host calling the same destination at near-constant intervals (8+ callbacks, jitter under 30%, 1 to 900 s apart). 
- **Known C2 ports:** `9001, 19001, 9002, 19002, 4444, 1337, 31337, 8888` (override with `C2_PORTS`). On these ports, the detector also watches **long-lived connections**: a single connection whose data bursts repeat on a steady timer (idle WebSocket heartbeat, ~30 s) triggers after only 4 bursts.
- Limits: traffic that is encrypted still shows timing, but a C2 with large random jitter or very slow sleep times can evade the regularity check. Port 9001 is also used by Tor relays, so expect to whitelist legit cases.
- Test: `python tools/simulate_attacks.py c2 c2_ws`.

### Environment variables
`SECRET_KEY`, `ADMIN_PASSWORD`, `AUTO_BLOCK` (1), `BLOCK_ENFORCE` (0), `C2_PORTS`, `ML_MIN_CONFIDENCE` (0.55), `ML_MIN_PACKETS` (3), `DET_*` thresholds.

### 6. PCAP analysis (page: PCAP Analysis)
Upload a .pcap/.pcapng (max 50 MB). Packets are replayed through the same detectors and the AI classifier; results show attacks, MITRE IDs, AI findings, top talkers. Optionally push findings as live alerts. Sample file: `python tools/make_sample_pcap.py` creates `samples/sample_attacks.pcap` (normal traffic + port scan + SSH brute force + C2 beacon).

### 7. MITRE ATT&CK, user roles, reports
- **MITRE:** every alert type maps to a technique (T1046, T1110, T1498, T1499.002, T1557.002, T1071.001, ...). The MITRE page shows coverage by tactic with hit counts; IDs appear in alerts, reports and CSV.
- **Roles:** `admin` (everything, user management, command execution, attack lab), `analyst` (operate: block IPs, scans, PCAP, acknowledge), `viewer` (read only). Manage under Users & Roles. Default admin password comes from `ADMIN_PASSWORD` (default admin123, change it).
- **Reports:** PDF security report and CSV exports (alerts with MITRE, packets, AI detections, blocklist) for 1 to 90 days.

## Note on binary files

The trained model (`models/sentinel_model.joblib`) and the sample capture (`samples/sample_attacks.pcap`) are not stored in this repository. Regenerate them with:

```
python tools/train_model.py
python tools/make_sample_pcap.py
```

The default admin password and `SECRET_KEY` in the docs are development placeholders. Change them before any real use.
