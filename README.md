# CacheCat Defensive (Sentinel SOC)

A Splunk-style Security Operations dashboard for network monitoring: a Python agent captures traffic, a Flask console detects attacks (rules + machine learning), maps them to MITRE ATT&CK, and can block the attacker.

> Graduation project, Delta University, Faculty of Artificial Intelligence, Cyber Security track (SEC415).

![Dashboard](docs/screenshots/01-dashboard.svg)

| AI Detection | MITRE ATT&CK |
|---|---|
| ![AI Detection](docs/screenshots/02-ai-detection.svg) | ![MITRE](docs/screenshots/03-mitre.svg) |
| **PCAP Analysis** | **IP Blocking** |
| ![PCAP Analysis](docs/screenshots/04-pcap-analysis.svg) | ![IP Blocking](docs/screenshots/05-ip-blocking.svg) |

(Screenshots come from the built-in simulated traffic, not from a real attack. The real attack lab is described in [docs/LAB_GUIDE.md](docs/LAB_GUIDE.md).)

## Contents

1. [Quick start](#quick-start)
2. [Features](#features)
3. [Security defaults](#security-defaults)
4. [Configuration](#configuration)
5. [How detection works](#how-detection-works)
6. [Honest evaluation](#honest-evaluation)
7. [Tests](#tests)
8. [Real attack lab](#real-attack-lab)
9. [Project layout](#project-layout)
10. [Credits and license](#credits-and-license)

## Quick start

```bash
pip install -r requirements.txt
cp .env.example .env        # optional, then set the values you want
python app.py               # web console http://127.0.0.1:5000
python agent.py             # capture agent (second terminal; Scapy + Npcap/root for real capture)
```

**Login:** user `admin`. The password is `ADMIN_PASSWORD` if you set it. If you did not, a **random password is printed once** in the console on first start. There is no default password.

Without Scapy the agent runs in **simulation mode**, so everything can be demonstrated on any machine. To feed attack traffic without an agent:

```bash
python tools/simulate_attacks.py all        # port scan, brute force, SYN flood, DDoS, C2 beacon
```

**Docker:** `docker compose up --build`, then open http://localhost:5000 (the admin password is in `docker compose logs` unless you set `ADMIN_PASSWORD`).

Windows notes: use `python -m pip` if `pip` is not on PATH. Live capture needs Npcap and an Administrator terminal.

### Model file

The AI model is `models/sentinel_model.joblib`. If it is missing, the app **trains a model on synthetic CICIDS2017-style flows automatically** on first use, so a fresh clone still works. For the model trained on the real dataset, see [How detection works](#how-detection-works).

## Features

- **Security Command Center:** threat score, live traffic chart, alerts, timeline, recommendations.
- **Security Scans (TAP 1):** asset inventory, open ports, vulnerabilities, firewall/SMB status.
- **Network Traffic (TAP 2):** live packet capture with risk classification, filters, GeoIP labels.
- **AI Detection:** flow classifier (Random Forest) plus anomaly detector (Isolation Forest).
- **Rule detectors:** port scan, SYN flood, DDoS, brute force (SSH/RDP/FTP/SMB), ARP spoofing, C2 beaconing.
- **MITRE ATT&CK:** every alert type maps to a technique; coverage page.
- **IP blocking:** whitelist/blacklist, auto-block, dry run by default.
- **PCAP analysis:** upload a capture (max 50 MB) and replay it through the detectors and the classifier.
- **Live push:** Socket.IO updates alerts and counters without refreshing.
- **Roles:** `admin`, `analyst`, `viewer`.
- **Reports:** PDF report and CSV exports (1 to 90 days).
- **Response Center and Attack Lab:** remediation playbooks and safe localhost attack simulations.

## Security defaults

Safe out of the box. Each item can be relaxed with an environment variable for a lab.

| Area | Default | How to change |
|---|---|---|
| Admin password | Random, printed once on first start. `admin123` is refused. | `ADMIN_PASSWORD` |
| Flask `SECRET_KEY` | Random for each run (sessions reset on restart) | `SECRET_KEY` |
| Agent reports (UDP) | Listens on `127.0.0.1` only | `UDP_BIND_IP` (use `0.0.0.0` only with a token) |
| Agent authentication | Optional shared token. If `AGENT_TOKEN` is set, reports without it are dropped. | `AGENT_TOKEN` (same value for server and agent) |
| Remote shell (Response Center) | **Disabled** (HTTP 403). Admin-only when enabled. | `ENABLE_REMOTE_SHELL=1` |
| IP blocking | Dry run, no firewall change | `BLOCK_ENFORCE=1` + admin/root |
| Attack Lab | Targets `127.0.0.1` only | n/a |

Remaining limits, stated plainly: the web server uses Flask's development server, there is no HTTPS, and the remote shell (if you enable it) uses only a blocklist of destructive commands. Do not expose this to the internet.

Docker note: inside the container the UDP listener must bind `0.0.0.0` for the published port to work, so `docker-compose.yml` sets `UDP_BIND_IP=0.0.0.0`. **Set `AGENT_TOKEN` when you use Docker.**

## Configuration

Copy [`.env.example`](.env.example). Main variables:

| Variable | Default | Purpose |
|---|---|---|
| `ADMIN_PASSWORD` | random | Admin password for the first start |
| `SECRET_KEY` | random per run | Flask session key |
| `AGENT_TOKEN` | empty | Shared secret between agent and server |
| `UDP_BIND_IP` / `UDP_BIND_PORT` | `127.0.0.1` / `5000` | UDP listener |
| `AGENT_SERVER_IP` / `AGENT_SERVER_PORT` | `127.0.0.1` / `5000` | Where the agent sends reports |
| `AGENT_SIMULATE` | `auto` | `1` forces simulated traffic, `0` requires Scapy |
| `ENABLE_REMOTE_SHELL` | `0` | Remote shell in the Response Center |
| `AUTO_BLOCK` / `BLOCK_ENFORCE` | `1` / `0` | Auto-block on critical/high alerts / really apply firewall rules |
| `C2_PORTS` | `9001,19001,9002,19002,4444,1337,31337,8888` | Ports watched by the C2 detector |
| `ML_MIN_CONFIDENCE`, `ML_MIN_PACKETS`, `ML_ANOMALY_SCORE` | `0.55`, `3`, `0.70` | AI thresholds |
| `DET_*` | see `sentinel/detectors.py` | Detector thresholds |
| `DATABASE_URL` | `sqlite:///security_agent.db` | Database (tests use a temporary one) |

## How detection works

```
 agent.py ──UDP JSON (+AGENT_TOKEN)──▶ app.py (Flask + SQLite) ◀──HTTP/WebSocket──▶ Browser
 (on host)                              ├─ sentinel/detectors.py  rule detectors (sliding windows)
                                        ├─ sentinel/ml.py         flow classifier + anomaly model
                                        ├─ sentinel/blocker.py    allow/deny lists, firewall
                                        └─ sentinel/pcap.py       offline PCAP replay
```

1. **Rule detectors** work on packet summaries with time windows: port scan, SYN flood, DDoS, brute force, ARP spoof, **C2 beaconing** (regular callbacks, jitter under 30%, plus known C2 ports and idle-heartbeat bursts).
2. **AI:** packets are grouped into flows (5-tuple). A **Random Forest** classifies each flow (benign, port scan, DDoS, SYN flood, brute force, other) and an **Isolation Forest** (benign-only) adds a weak anomaly signal. Features follow the CICIDS2017 CSV columns.
3. **Response:** critical/high alerts blacklist the source (dry run unless `BLOCK_ENFORCE=1`). Whitelisted, loopback and the server's own IPs are never blocked.

**Real-data training:** the shipped model was trained on real CICIDS2017 flows (Monday benign, Tuesday FTP/SSH-Patator, Friday PortScan and DDoS). The CSVs (about 700 MB) are not in this repo. Mirror: https://huggingface.co/datasets/c01dsnap/CIC-IDS2017. Retrain:

```bash
python tools/train_model.py --csv Monday*.csv Tuesday*.csv Friday*PortScan*.csv Friday*DDos*.csv
```

Dataset: CICIDS2017, Canadian Institute for Cybersecurity, University of New Brunswick, https://www.unb.ca/cic/datasets/ids-2017.html (free for research). Cite: Sharafaldin, Lashkari, Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.

## Honest evaluation

Short version (details in [docs/EVALUATION.md](docs/EVALUATION.md)):

| Test | Accuracy |
|---|---|
| Random split (the old 99.95% figure; optimistic) | 99.95% |
| Time-block split (later part of each capture) | 99.92% |
| **Cross-day (attacks and traffic from other days)** | **80.98%, attack recall about 0** |

The classifier recognizes the attack tools it was trained on, but did not generalize to other days' attacks (Wednesday DoS tools, Thursday web attacks). The rule detectors carry real-world detection; the model is a second signal. Reproduce with `python tools/evaluate_model.py` (see the doc for the command).

## Tests

```bash
pip install -r requirements.txt pytest
python -m pytest -q tests
```

17 tests: each rule detector fires (port scan, brute force, SYN flood, DDoS, C2 beacon, ARP spoof), normal traffic and random timing stay quiet, login and role checks, remote shell disabled by default, no known default password, model training and scoring, and PCAP analysis end to end. GitHub Actions runs them on every push ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## Real attack lab

Everything above uses simulated traffic. The step-by-step VM lab (port scan, SSH brute force, the team's C2/RAT, PCAP capture) is in [docs/LAB_GUIDE.md](docs/LAB_GUIDE.md). Results go into [docs/ATTACK_VS_DETECTION_REPORT.md](docs/ATTACK_VS_DETECTION_REPORT.md) (template, to be filled after the lab run).

## Project layout

```
app.py, agent.py, agent_service.py   web console, capture agent, agent control
database.py, security_utils.py       models, scoring
remediation.py, attack_lab.py        playbooks, safe localhost attack simulations
sentinel/                            detectors, ml, blocker, pcap, mitre, reports, core (event pipeline)
tools/                               train_model.py, evaluate_model.py, simulate_attacks.py, make_sample_pcap.py
tests/                               pytest suite
docs/                                EVALUATION, LAB_GUIDE, ATTACK_VS_DETECTION_REPORT, screenshots
templates/, static/                  UI
```

More: [QUICKSTART.md](QUICKSTART.md), [HOW_TO_USE.md](HOW_TO_USE.md).

## Credits and license

Code: MIT, see [LICENSE](LICENSE). The CICIDS2017 dataset has its own terms. Attack Lab and simulations are for education on machines you own.

### Binary files

`models/sentinel_model.joblib` and `samples/sample_attacks.pcap` may not be in this repository. If the model is missing it is retrained on synthetic data automatically (or run `python tools/train_model.py`). Create the sample capture with `python tools/make_sample_pcap.py`.
