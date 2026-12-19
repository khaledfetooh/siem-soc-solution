import json
import random
from datetime import datetime, timedelta

from app import app, db
from database import (
    SecurityScan,
    Vulnerability,
    OpenPort,
    NetworkPacket,
    SecurityAlert,
    AttackSimulation,
)
from sentinel.models import IPRule, AIDetection, PcapAnalysis

HOSTS = [
    {
        "hostname": "soc-workstation-01",
        "os": "Windows 11 Pro 23H2",
        "architecture": "x64",
        "processor": "Intel Core i7-1265U",
        "primary_ip": "192.168.1.24",
        "primary_mac": "A4:83:E7:11:22:33",
        "firewall": "Enabled",
        "smb": "Disabled",
    },
    {
        "hostname": "ubuntu-web-02",
        "os": "Ubuntu 22.04 LTS",
        "architecture": "x64",
        "processor": "AMD EPYC 7282",
        "primary_ip": "192.168.1.40",
        "primary_mac": "00:16:3E:AB:CD:EF",
        "firewall": "Disabled",
        "smb": "Enabled",
    },
    {
        "hostname": "finance-pc-07",
        "os": "Windows 10 Enterprise",
        "architecture": "x64",
        "processor": "Intel Core i5-10400",
        "primary_ip": "192.168.1.57",
        "primary_mac": "D8:BB:C1:45:67:89",
        "firewall": "Enabled",
        "smb": "Enabled",
    },
]

VULNS = [
    ("SMB Signing Disabled", "HIGH", "SMB signing is not required; vulnerable to relay/MITM attacks."),
    ("Outdated OpenSSL", "HIGH", "OpenSSL 1.0.2 is end-of-life and has known CVEs."),
    ("RDP Exposed", "MEDIUM", "Remote Desktop (3389) reachable on the local network."),
    ("Weak Password Policy", "MEDIUM", "No account lockout threshold configured."),
    ("Telnet Enabled", "HIGH", "Cleartext Telnet (23) service is running."),
    ("Unpatched Kernel", "MEDIUM", "Kernel is 3 minor versions behind."),
    ("Anonymous FTP", "LOW", "FTP (21) allows anonymous read access."),
    ("Verbose Server Banner", "LOW", "HTTP server advertises exact version."),
]

PORTS = [
    (22, "SSH", "open"),
    (80, "HTTP", "open"),
    (443, "HTTPS", "open"),
    (445, "SMB", "open"),
    (3389, "RDP", "filtered"),
    (21, "FTP", "open"),
]


def seed_scans():
    if SecurityScan.query.count() > 0:
        return 0
    created = 0
    for i, h in enumerate(HOSTS):
        chosen = random.sample(VULNS, k=random.randint(2, 4))
        scan = SecurityScan(
            hostname=h["hostname"],
            os=h["os"],
            architecture=h["architecture"],
            processor=h["processor"],
            primary_ip=h["primary_ip"],
            primary_mac=h["primary_mac"],
            firewall_status=h["firewall"],
            smb_status=h["smb"],
            total_vulnerabilities=len(chosen),
            asset_data=json.dumps({"hostname": h["hostname"], "os": h["os"], "ip": h["primary_ip"]}),
            checks_data=json.dumps({"firewall": h["firewall"], "smb": h["smb"], "open_ports": len(PORTS)}),
            timestamp=datetime.utcnow() - timedelta(hours=i * 6 + 1),
        )
        db.session.add(scan)
        db.session.flush()
        for name, sev, desc in chosen:
            db.session.add(Vulnerability(security_scan_id=scan.id, vuln_type=name, severity=sev, description=desc))
        for port, service, status in random.sample(PORTS, k=random.randint(3, 5)):
            db.session.add(OpenPort(security_scan_id=scan.id, port=port, service=service, description=f"{service} service", status=status))
        created += 1
    db.session.commit()
    return created


def seed_packets():
    if NetworkPacket.query.count() >= 50:
        return 0
    now = datetime.utcnow()
    protocols = ["TCP", "UDP", "ICMP", "TCP", "TCP"]
    externals = ["198.51.100.23", "203.0.113.77", "45.33.12.9", "142.250.180.14", "192.168.1.40"]
    internals = ["192.168.1.10", "192.168.1.24", "192.168.1.57"]
    created = 0
    n = 0
    for _ in range(140):
        proto = random.choice(protocols)
        roll = random.random()
        if roll < 0.12:
            risk, info = "Danger", "Repeated connection attempts to uncommon port"
        elif roll < 0.3:
            risk, info = "Medium", "Elevated traffic volume from single host"
        else:
            risk, info = "Normal", "Routine traffic"
        n += 1
        db.session.add(NetworkPacket(
            packet_number=n,
            timestamp=now - timedelta(minutes=random.randint(0, 29), seconds=random.randint(0, 59)),
            source=random.choice(externals),
            destination=random.choice(internals),
            protocol=proto,
            length=random.randint(54, 1480),
            risk_level=risk,
            info=info,
            site="",
            explanation=info,
        ))
        created += 1
    for d in range(1, 7):
        for _ in range(random.randint(8, 24)):
            n += 1
            db.session.add(NetworkPacket(
                packet_number=n,
                timestamp=now - timedelta(days=d, minutes=random.randint(0, 1439)),
                source=random.choice(externals),
                destination=random.choice(internals),
                protocol=random.choice(protocols),
                length=random.randint(54, 1480),
                risk_level=random.choice(["Normal", "Normal", "Medium", "Danger"]),
                info="Historical traffic",
                site="",
                explanation="Historical traffic",
            ))
            created += 1
    db.session.commit()
    return created


def seed_alerts():
    if SecurityAlert.query.count() > 0:
        return 0
    now = datetime.utcnow()
    rows = [
        ("c2_beacon", "critical", "C2 beaconing: 192.168.1.55 -> 203.0.113.50:4444", "12 callbacks every 5.0s (jitter 8%)", "192.168.1.55"),
        ("port_scan", "high", "Port scan from 198.51.100.23", "60 ports probed on 192.168.1.10 in 2s", "198.51.100.23"),
        ("brute_force", "high", "Brute force on SSH", "25 failed logins against 192.168.1.10:22", "198.51.100.99"),
        ("syn_flood", "medium", "SYN flood (light) on :80", "200 half-open connections", "203.0.113.77"),
        ("ddos", "critical", "Volumetric DDoS on :443", "400 flows from 45.33.0.0/16", "45.33.12.9"),
        ("smb_probe", "medium", "SMB enumeration on :445", "EternalBlue-style recon detected", "198.51.100.23"),
    ]
    created = 0
    for i, (atype, sev, title, desc, ip) in enumerate(rows):
        db.session.add(SecurityAlert(
            alert_type=atype,
            severity=sev,
            title=title,
            description=desc,
            source_ip=ip,
            acknowledged=(i >= 4),
            timestamp=now - timedelta(minutes=i * 7 + 2),
        ))
        created += 1
    db.session.commit()
    return created


def seed_attacks():
    if AttackSimulation.query.count() > 0:
        return 0
    now = datetime.utcnow()
    rows = [
        ("port_scan", True, "medium", "Scanned 60 common ports; 6 open."),
        ("brute_force", True, "low", "10 failed logins simulated; detection fired."),
        ("syn_flood", True, "medium", "50 rapid TCP connections; flood detected."),
        ("smb_probe", False, "low", "SMB 445 closed; no exposure."),
        ("icmp_flood", True, "low", "10 rapid pings; ICMP flood flagged."),
    ]
    created = 0
    for i, (atype, detected, risk, summary) in enumerate(rows):
        db.session.add(AttackSimulation(
            attack_type=atype,
            target="127.0.0.1",
            success=True,
            detected=detected,
            risk_level=risk,
            summary=summary,
            log_output=f"[*] {atype} simulation against 127.0.0.1\n[+] completed",
            recommendation="Review firewall and monitoring coverage.",
            username="demo",
            timestamp=now - timedelta(minutes=i * 11 + 3),
        ))
        created += 1
    db.session.commit()
    return created


def seed_ai_detections():
    if AIDetection.query.count() > 0:
        return 0
    now = datetime.utcnow()
    labels = [
        ("benign", 0.98, 0.1, False),
        ("port_scan", 0.94, 0.72, True),
        ("ddos", 0.97, 0.88, True),
        ("brute_force", 0.91, 0.65, True),
        ("syn_flood", 0.93, 0.7, True),
        ("benign", 0.99, 0.05, False),
        ("other_attack", 0.82, 0.58, True),
    ]
    externals = ["198.51.100.23", "203.0.113.77", "45.33.12.9", "192.168.1.55"]
    created = 0
    for i, (label, conf, anom, is_anom) in enumerate(labels * 4):
        db.session.add(AIDetection(
            src=random.choice(externals),
            dst="192.168.1.10",
            dport=random.choice([22, 80, 443, 445, 4444]),
            label=label,
            confidence=conf,
            anomaly_score=anom,
            is_anomaly=is_anom,
            features="{}",
            timestamp=now - timedelta(minutes=i * 9 + 1),
        ))
        created += 1
    db.session.commit()
    return created


def seed_blocklist():
    if IPRule.query.count() > 0:
        return 0
    now = datetime.utcnow()
    rows = [
        ("198.51.100.23", "black", "Port scan source", "auto", "logged (dry-run)"),
        ("203.0.113.77", "black", "SYN flood source", "auto", "logged (dry-run)"),
        ("45.33.12.9", "black", "DDoS participant", "manual", "logged (dry-run)"),
        ("192.168.1.0/24", "white", "Internal LAN", "manual", "n/a"),
        ("8.8.8.8", "white", "Trusted DNS", "manual", "n/a"),
    ]
    created = 0
    for i, (ip, kind, reason, source, enf) in enumerate(rows):
        db.session.add(IPRule(
            ip=ip, kind=kind, reason=reason, source=source, enforcement=enf,
            active=True, created_by="demo", created_at=now - timedelta(minutes=i * 13 + 4),
        ))
        created += 1
    db.session.commit()
    return created


def seed_pcap():
    if PcapAnalysis.query.count() > 0:
        return 0
    now = datetime.utcnow()
    rows = [
        ("capture-portscan.pcap", 1820, 42.5, 3),
        ("capture-c2-beacon.pcapng", 640, 310.0, 1),
        ("capture-normal-browsing.pcap", 5120, 120.0, 0),
    ]
    created = 0
    for i, (fn, pkts, dur, alerts) in enumerate(rows):
        result = {
            "packets": pkts, "duration": dur,
            "alerts": [], "ai": [],
            "protocols": {"TCP": int(pkts * 0.7), "UDP": int(pkts * 0.25), "ICMP": int(pkts * 0.05)},
            "top_talkers": [{"ip": "198.51.100.23", "count": int(pkts * 0.3)}],
        }
        db.session.add(PcapAnalysis(
            filename=fn, packets=pkts, duration=dur, alerts_found=alerts,
            result_json=json.dumps(result), username="demo",
            timestamp=now - timedelta(hours=i * 3 + 1),
        ))
        created += 1
    db.session.commit()
    return created


def clear_demo():
    Vulnerability.query.delete()
    OpenPort.query.delete()
    SecurityScan.query.delete()
    SecurityAlert.query.delete()
    NetworkPacket.query.delete()
    AttackSimulation.query.delete()
    AIDetection.query.delete()
    IPRule.query.delete()
    PcapAnalysis.query.delete()
    db.session.commit()


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        clear_demo()
        s = seed_scans()
        p = seed_packets()
        a = seed_alerts()
        k = seed_attacks()
        ai_n = seed_ai_detections()
        bl = seed_blocklist()
        pc = seed_pcap()
        print(f"seeded scans={s} packets={p} alerts={a} attacks={k} ai={ai_n} blocklist={bl} pcap={pc}")
        print(f"totals: scans={SecurityScan.query.count()} packets={NetworkPacket.query.count()} "
              f"alerts={SecurityAlert.query.count()} attacks={AttackSimulation.query.count()} "
              f"vulns={Vulnerability.query.count()} ai={AIDetection.query.count()} "
              f"blocklist={IPRule.query.count()} pcap={PcapAnalysis.query.count()}")
