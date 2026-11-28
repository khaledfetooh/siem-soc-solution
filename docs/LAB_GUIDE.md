# Lab guide: real attack vs Sentinel detection

Goal: replace "simulated traffic" with evidence. You run a real attack (the team's C2/RAT, plus a port scan and brute force) inside an isolated lab, capture the traffic, and show what Sentinel detects. The result goes into [`ATTACK_VS_DETECTION_REPORT.md`](ATTACK_VS_DETECTION_REPORT.md).

> This guide is written from the project docs. The lab itself has **not** been run yet. Run it once, fix anything that differs on your machine, and record the real numbers.

## Safety rules (read first)

- Use only machines you own, on a **host-only / internal** virtual network with **no internet**.
- Never aim the RAT or scans at the university network, your home router or other people.
- Take a VM snapshot before the attack so you can reset.
- Keep `BLOCK_ENFORCE=0` (dry run) in Sentinel so it never changes your real firewall.

## What you need

| Item | Notes |
|---|---|
| Host: your Windows laptop (32 GB RAM is plenty) | Runs Sentinel |
| VirtualBox or VMware | Free |
| VM A "victim": Windows or Ubuntu | Runs the RAT agent (Bashar's project) |
| VM B "attacker": Kali or Ubuntu | Runs nmap, hydra and the RAT controller/C2 server |
| Wireshark (+ Npcap) on the host | To capture PCAPs |
| Python 3.10+ | To run Sentinel |

## Step 1. Build the isolated network

1. In VirtualBox: File > Tools > Network Manager > Host-only Networks > create one (example `192.168.56.0/24`, DHCP on).
2. Give VM A and VM B one adapter each, attached to that host-only network. Remove any NAT/bridged adapter.
3. Boot both. Write down their IPs (`ip a` / `ipconfig`). Example: attacker `192.168.56.20`, victim `192.168.56.30`, host `192.168.56.1`.
4. Check: from VM B, `ping 192.168.56.30` works, and `ping 8.8.8.8` fails (no internet is correct).

## Step 2. Start Sentinel on the host

Create `.env` from `.env.example` (set `ADMIN_PASSWORD`, `SECRET_KEY`), then in an **Administrator** terminal:

```bash
pip install -r requirements.txt
python app.py              # terminal 1: web console http://127.0.0.1:5000
python agent.py            # terminal 2: capture agent (needs Scapy + Npcap)
```

In the Agent Control page pick the **host-only adapter** (the one with `192.168.56.1`) as the capture interface. Add the host and VMs you own to the whitelist if you do not want them auto-blocked (dry run only records the block).

## Step 3. Start the packet capture (your evidence)

In Wireshark on the host, capture on the same host-only adapter. Save one file per scenario:
`01_baseline.pcapng`, `02_portscan.pcapng`, `03_bruteforce.pcapng`, `04_c2.pcapng`.
Write the start and stop time of each scenario in the report table.

## Step 4. Run the scenarios

| # | Scenario | Run on | Command / action | Sentinel should show |
|---|---|---|---|---|
| 1 | Baseline (10 min of normal use) | VM A, B | Browse, ping, copy files. No attacks. | No alerts (this proves the false-alarm rate) |
| 2 | Port scan | VM B | `nmap -sS -p 1-1000 192.168.56.30` | `port_scan` alert, MITRE T1046 |
| 3 | SSH brute force | VM B | `hydra -l test -P small_list.txt ssh://192.168.56.30` (enable SSH on VM A first, use a throwaway user) | `brute_force` alert, T1110 |
| 4 | C2 / RAT beaconing | VM A + VM B | Start the RAT controller on VM B, run the RAT agent on VM A, leave it idle 10 min. Check the RAT README for its ports (Sentinel watches `9001, 19001, 9002, 19002, 4444, 1337, 31337, 8888` by default; add yours with `C2_PORTS`). | `c2_beacon` alert, T1071.001 |

Keep each scenario separate, wait a minute between them, and screenshot the Dashboard, the Alerts list, AI Detection and MITRE pages after each one.

## Step 5. Offline check with the PCAPs

Open **PCAP Analysis** in Sentinel and upload each `.pcapng` (max 50 MB). This is the most repeatable proof: anyone can re-run the same file and get the same alerts. Compare it with what the live agent showed.

## Step 6. Fill in the report

Open [`ATTACK_VS_DETECTION_REPORT.md`](ATTACK_VS_DETECTION_REPORT.md) and fill every table with real values (times, alerts, MITRE IDs, detected yes/no, delay in seconds). Add your screenshots to `docs/screenshots/` and link them. Be honest about misses: a missed detection that you explain is worth more than a perfect-looking table.

## Troubleshooting

- **No packets in Sentinel:** run the terminal as Administrator, check Npcap is installed, check the right adapter is selected.
- **Everything is flagged or nothing is:** thresholds are env vars (`DET_PORTSCAN_PORTS`, `DET_BRUTE_ATTEMPTS`, `DET_BEACON_COUNT`, ...). See the README.
- **RAT not detected as C2:** check its real port and callback interval in Wireshark. If the port is not in the list add it to `C2_PORTS`. If the interval has large random jitter the beacon rule may not fire; write that down as a finding.
- **Cleanup:** restore the VM snapshots when finished.
