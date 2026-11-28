# Attack vs Detection report (template)

Fill this after running the lab in [`LAB_GUIDE.md`](LAB_GUIDE.md). Replace every `TODO`. Delete this line when done.

- **Author / team:** TODO
- **Date of lab run:** TODO
- **Sentinel version (commit):** TODO
- **Lab setup:** host-only network TODO/24, attacker VM TODO (OS, IP), victim VM TODO (OS, IP), Sentinel on host TODO (IP)
- **Capture tool and interface:** Wireshark on TODO

## 1. Summary (3 to 5 lines)

TODO: what was attacked, what Sentinel caught, what it missed, one sentence on why it matters.

## 2. Results table

| # | Attack (tool + command) | Start time | Sentinel alert type | Severity | MITRE ID | Detected? (yes/no) | Delay (s) | Source IP correct? | PCAP file |
|---|---|---|---|---|---|---|---|---|---|
| 1 | Baseline (no attack) | TODO | none expected | | | TODO (false alarms: TODO) | | | 01_baseline.pcapng |
| 2 | Port scan: `nmap -sS -p 1-1000 ...` | TODO | TODO | TODO | T1046 | TODO | TODO | TODO | 02_portscan.pcapng |
| 3 | SSH brute force: `hydra ...` | TODO | TODO | TODO | T1110 | TODO | TODO | TODO | 03_bruteforce.pcapng |
| 4 | C2 / RAT beaconing (team RAT) | TODO | TODO | TODO | T1071.001 | TODO | TODO | TODO | 04_c2.pcapng |

Delay = time from the attack start to the alert appearing in Sentinel.

## 3. Evidence

For each scenario add 2 or 3 screenshots (alert in the dashboard, the AI Detection or MITRE page, Wireshark showing the traffic):

- Scenario 2: `docs/screenshots/TODO.png`
- Scenario 3: `docs/screenshots/TODO.png`
- Scenario 4: `docs/screenshots/TODO.png`

## 4. PCAP re-analysis

| PCAP | Packets | Alerts found by PCAP Analysis | Same as live? |
|---|---|---|---|
| 02_portscan.pcapng | TODO | TODO | TODO |
| 03_bruteforce.pcapng | TODO | TODO | TODO |
| 04_c2.pcapng | TODO | TODO | TODO |

## 5. What Sentinel missed or got wrong

TODO: every miss and every false alarm, with the reason (threshold, port not in `C2_PORTS`, jitter too large, ...). Honest misses are expected.

## 6. Changes made after the lab

TODO: thresholds or code you changed because of what you saw, and the result when you re-ran the scenario.

## 7. Conclusion

TODO: 3 lines. What is proven, what is not, what you would do next.
