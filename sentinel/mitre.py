"""MITRE ATT&CK mapping for Sentinel SOC alert types."""

MITRE_MAP = {
    "port_scan":      {"id": "T1046",     "name": "Network Service Discovery",         "tactic": "Discovery"},
    "arp_spoof":      {"id": "T1557.002", "name": "ARP Cache Poisoning",               "tactic": "Credential Access"},
    "ddos":           {"id": "T1498",     "name": "Network Denial of Service",         "tactic": "Impact"},
    "syn_flood":      {"id": "T1499.002", "name": "Service Exhaustion Flood",          "tactic": "Impact"},
    "brute_force":    {"id": "T1110",     "name": "Brute Force",                       "tactic": "Credential Access"},
    "c2_beacon":      {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols (C2)", "tactic": "Command and Control"},
    "ml_anomaly":     {"id": "T1595",     "name": "Active Scanning (anomalous flow)",  "tactic": "Reconnaissance"},
    "ml_attack":      {"id": "T1595",     "name": "Active Scanning / Attack Traffic",  "tactic": "Reconnaissance"},
    "danger_packet":  {"id": "T1571",     "name": "Non-Standard Port / risky traffic", "tactic": "Command and Control"},
    "firewall_off":   {"id": "T1562.004", "name": "Disable or Modify System Firewall", "tactic": "Defense Evasion"},
    "high_vuln":      {"id": "T1190",     "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
}

TACTIC_ORDER = ["Reconnaissance", "Initial Access", "Defense Evasion", "Credential Access", "Discovery",
                "Command and Control", "Impact"]


def mitre_for(alert_type):
    m = MITRE_MAP.get(alert_type)
    if not m:
        return None
    d = dict(m)
    d["url"] = "https://attack.mitre.org/techniques/" + m["id"].replace(".", "/") + "/"
    return d
